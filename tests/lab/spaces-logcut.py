#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""spaces-logcut.py - crash cuts across the members of a Storage Spaces
mirror during ReFS writes (spec 056 T041, TR-002).

  spaces-logcut.py BZIMAGE POOLDIR WORK [CUTS]

The pool's members are laid back to back in one image; in a test VM a
dm-log-writes device over it logs every member write of the space in its
global order (tests/kernel/init.c spaces_logged(): the space set up
read-write with linux-storage-spaces, ten files written and fsynced with a
mark after each, three without a sync, unmount, removal). On the host the
log is cut: the first k writes laid on copies of the members, for every
mark and about CUTS (default 40) points spread over the log. Each cut is
then set up read-write once (sspaces-export --read-write: the resync of
the marks the cut left), and must give a volume that
`refs-info --check --strict --replay` finds clean and in which every file
fsynced before the cut (its mark is in the prefix) holds its 64 KiB.

SSPACES_DIR: the linux-storage-spaces build; REFS_MODULE for a module
kernel. Exit: 0 every cut passed, 1 a failure, 2 usage.
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile

MAGIC = 0x6a736677736872
FLUSH, FUA, DISCARD, MARK = 1, 2, 4, 8
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = os.path.join(REPO, 'userspace', 'build')
SS = os.environ.get('SSPACES_DIR',
                    os.path.expanduser('~/Projects/linux-storage-spaces-w20'))


def copy_sparse(src, dst, out_off=0, size=None):
    """the data extents of @src into @dst (at @out_off)"""
    # pread and pwrite only: lseek(SEEK_DATA) on the descriptor would
    # leave a buffered file object reading from the wrong place
    fd = os.open(src, os.O_RDONLY)
    gd = os.open(dst, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        if size is not None:
            os.ftruncate(gd, size)
        end, pos = os.fstat(fd).st_size, 0
        while pos < end:
            try:
                pos = os.lseek(fd, pos, os.SEEK_DATA)
            except OSError:
                break
            hole = os.lseek(fd, pos, os.SEEK_HOLE)
            while pos < hole:
                n = min(hole - pos, 1 << 22)
                os.pwrite(gd, os.pread(fd, n, pos), out_off + pos)
                pos += n
    finally:
        os.close(fd)
        os.close(gd)


def read_log(path):
    """[('w', (offset, data)), ('m', name)] in the log's order"""
    with open(path, 'rb') as f:
        magic, ver, n, ss = struct.unpack('<QQQI', f.read(28))
        if magic != MAGIC or ver != 1:
            sys.exit('spaces-logcut: not a dm-log-writes log')
        pos, out = ss, []
        for _ in range(n):
            f.seek(pos)
            hdr = f.read(ss)
            sector, nsec, flags, dlen = struct.unpack('<QQQQ', hdr[:32])
            pos += ss
            if flags & MARK:
                out.append(('m', hdr[32:32 + dlen].rstrip(b'\0').decode()))
                continue
            if nsec and not flags & DISCARD:
                f.seek(pos)
                out.append(('w', (sector * ss, f.read(nsec * ss))))
                pos += nsec * ss
    return out


def settle(members, sock):
    """one read-write setup and its clean release (the resync of the cut)"""
    if os.path.exists(sock):
        os.unlink(sock)
    p = subprocess.Popen([SS + '/build/sspaces-export', '--socket', sock,
                          '--once', '--read-write'] + members,
                         stderr=subprocess.PIPE)
    for _ in range(400):
        if os.path.exists(sock) or p.poll() is not None:
            break
        __import__('time').sleep(0.05)
    if p.poll() is not None:
        return 'the read-write setup ended %d: %s' % (
            p.returncode, p.stderr.read().decode().strip()[:160]), ''
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(120)

    def rd(n):
        b = b''
        while len(b) < n:
            got = s.recv(n - len(b))
            if not got:
                raise EOFError('the export closed the connection')
            b += got
        return b

    try:
        s.connect(sock)
        rd(18)
        s.sendall(struct.pack('>I', 3))
        s.sendall(struct.pack('>QII', 0x49484156454F5054, 7, 6) +
                  struct.pack('>IH', 0, 0))
        while True:
            _, _, typ, n = struct.unpack('>QIII', rd(20))
            rd(n)
            if typ & 0x80000000:
                raise EOFError('NBD_OPT_GO refused (%#x)' % typ)
            if typ == 1:
                break
    except (OSError, EOFError) as e:
        p.kill()
        p.wait()
        return 'the handshake failed: %s' % e, ''
    s.sendall(struct.pack('>IHHQQI', 0x25609513, 0, 2, 0, 0, 0))
    s.close()
    p.wait(120)
    err = p.stderr.read().decode()
    resync = ' '.join(l for l in err.splitlines() if 'resync' in l)
    return (None if p.returncode == 0 else
            'the release ended %d' % p.returncode), resync


def check_cut(members, work, done_marks):
    sock = os.path.join(tempfile.gettempdir() if not os.environ.get(
        'XDG_RUNTIME_DIR') else os.environ['XDG_RUNTIME_DIR'],
        'logcut-%d.sock' % os.getpid())
    why, resync = settle(members, sock)
    if why:
        return why, resync
    img = os.path.join(work, 'space.img')
    if os.path.exists(img):
        os.unlink(img)
    r = subprocess.run([SS + '/build/readspace', img] + members,
                       capture_output=True)
    if r.returncode:
        return 'readspace failed', resync
    r = subprocess.run([TOOLS + '/refs-info', '--check', '--strict',
                        '--replay', img], capture_output=True, text=True)
    res = [l for l in r.stdout.splitlines() if 'Result:' in l]
    if r.returncode or not res or '0 errors' not in res[-1]:
        return 'strict check: %s %s' % (
            res[-1].strip() if res else '', r.stderr.strip()[-200:]), resync
    for i in range(10):
        if 'f%d' % i not in done_marks:
            continue
        r = subprocess.run([TOOLS + '/refs-cat', '--replay', img,
                            'f%d.bin' % i], capture_output=True)
        if r.stdout != bytes([0x40 + i]) * 65536:
            return 'f%d.bin fsynced before the cut but %d bytes read' % (
                i, len(r.stdout)), resync
    os.unlink(img)
    return None, resync


def main():
    if len(sys.argv) not in (4, 5):
        print(__doc__, file=sys.stderr)
        return 2
    bz, pool, work = sys.argv[1:4]
    ncuts = int(sys.argv[4]) if len(sys.argv) == 5 else 40
    os.makedirs(work, exist_ok=True)
    base = sorted(os.path.join(pool, m) for m in os.listdir(pool)
                  if m.startswith('disk') and m.endswith('.raw'))
    msize = os.path.getsize(base[0])
    if any(os.path.getsize(m) != msize for m in base) or msize % 512:
        print('spaces-logcut: members of different sizes')
        return 2
    allimg, log = os.path.join(work, 'all.raw'), os.path.join(work, 'log.raw')
    for p in (allimg, log):
        if os.path.exists(p):
            os.unlink(p)
    for i, m in enumerate(base):
        copy_sparse(m, allimg, i * msize, len(base) * msize)
    with open(log, 'wb') as f:
        f.truncate(4 << 30)
    steps = os.path.join(work, 'steps')
    os.makedirs(steps, exist_ok=True)
    with open(os.path.join(steps, 'rwlwall0.ops'), 'w') as f:
        f.write('members %d %d\n' % (len(base), msize // 512))
    env = dict(os.environ, VM_TIMEOUT=os.environ.get('VM_TIMEOUT', '1500'),
               SSPACES_DIR=SS, REFS_STEP_DIR=steps,
               REFS_LOG_DIR=os.path.join(work, 'logs'))
    r = subprocess.run([os.path.join(REPO, 'tests/kernel/run.sh'), bz,
                        allimg + '::rw=lwall', log + '::rw=lwlog'],
                       env=env, capture_output=True, text=True)
    open(os.path.join(work, 'run.txt'), 'w').write(r.stdout + r.stderr)
    if r.returncode:
        print('spaces-logcut: the VM run failed:', (r.stdout + r.stderr)[-400:])
        return 1
    os.unlink(allimg)
    ent = read_log(log)
    writes = [e for e in ent if e[0] == 'w']
    marks = {}		# mark -> writes before it
    k = 0
    for e in ent:
        if e[0] == 'w':
            k += 1
        else:
            marks[e[1]] = k
    want = ['setup'] + ['f%d' % i for i in range(10)] + \
        ['unsynced', 'umount', 'released']
    missing = [m for m in want if m not in marks]
    if missing:
        print('spaces-logcut: marks missing:', missing)
        return 1
    cuts = sorted(set([marks[m] for m in want] +
                      [max(0, marks[m] - 1) for m in want] +
                      [round(i * len(writes) / ncuts) for i in range(ncuts + 1)]))
    print('spaces-logcut: %d writes logged, %d cuts; marks %s' % (
        len(writes), len(cuts), ' '.join('%s@%d' % (m, marks[m]) for m in want)))
    run = [os.path.join(work, 'run%d.raw' % i) for i in range(len(base))]
    for i, m in enumerate(base):
        if os.path.exists(run[i]):
            os.unlink(run[i])
        copy_sparse(m, run[i], 0, msize)
    applied, fails = 0, 0
    fds = [open(p, 'r+b') for p in run]
    for cut in cuts:
        while applied < cut:
            off, data = writes[applied][1]
            pos = 0
            while pos < len(data):
                mi, mo = divmod(off + pos, msize)
                n = min(len(data) - pos, msize - mo)
                fds[mi].seek(mo)
                fds[mi].write(data[pos:pos + n])
                pos += n
            applied += 1
        for f in fds:
            f.flush()
        chk = [os.path.join(work, 'cut%d.raw' % i) for i in range(len(base))]
        for i in range(len(base)):
            if os.path.exists(chk[i]):
                os.unlink(chk[i])
            copy_sparse(run[i], chk[i], 0, msize)
        done = {m for m in want if marks[m] <= cut}
        why, resync = check_cut(chk, work, done)
        label = max((m for m in want if marks[m] <= cut),
                    key=lambda m: marks[m], default='-')
        print('cut %d (%d writes; after mark %s): %s%s' % (
            cuts.index(cut) + 1, cut, label, why or 'ok',
            ('; ' + resync) if resync else ''))
        fails += bool(why)
        if not why:
            for c in chk:
                os.unlink(c)
    for f in fds:
        f.close()
    for p in run:
        os.unlink(p)
    print('spaces-logcut: %d cuts, %d failed' % (len(cuts), fails))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

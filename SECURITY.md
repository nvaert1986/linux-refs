# Security

## Reporting a problem

Please report security problems privately through GitHub's private
vulnerability reporting ("Report a vulnerability" on the repository's
Security tab), not in a public issue. Include the release or commit, the
kernel version for the kernel driver, and if possible the smallest volume
image that shows the problem (made from invented data, never from a disk
holding real data). You will get an answer as soon as possible; this is a
volunteer project without a fixed response time. Fixes are released
first, then the problem is described in the release notes.

## Supported releases

The 1.6 series is the long-term-support series: it receives security
fixes (1.6.x). It is read-only and reads everything 1.5 and older
releases read, so users of those move to 1.6.x for fixes. Until December
2026 this was the 1.5 series. Write support is developed in
the 2.x line. Older releases get no separate fix releases: a security
problem found in them is fixed in the supported series, so please use
it.

| Release | Security fixes |
|---|---|
| 1.6.x | yes, from 1.6.0 (long-term support) |
| 1.5.x | no: fixed in 1.6.x |
| 1.4.x | no: fixed in 1.6.x |
| 1.3.x | no: fixed in 1.6.x |
| 1.2.x | no |
| 1.1.x | no |
| 1.0.x | no |

## Threat model

linux-refs reads disks it cannot trust: a backup of an unknown machine, a
damaged volume, or an image crafted to attack the reader. The kernel
driver does this inside the kernel, so the bar is that no volume, however
malformed, may:

- crash, hang or panic the kernel, or make it loop or allocate without
  bound;
- read or write memory outside its buffers, leak kernel memory to user
  space, or trigger undefined behaviour;
- make the driver return data that is not on the volume (wrong data is a
  bug even without a crash);
- make anything write to the device or image.

The same holds for the FUSE driver and the tools in user space.

Out of scope: an attacker who can already load kernel modules or write to
the block device while it is mounted (ReFS volumes are mounted read-only;
a device that changes underneath a mount can make reads fail, which must
still not crash the kernel).

How the code is built against this and how it was tested: the read-only
design, checks on every on-disk value, sanitizers, fault injection and
fuzzing in user space and through the kernel driver, described in
[docs/TESTING.md](docs/TESTING.md).

## EFS keys and decrypted data

From release 1.3 the tools and `refs-fuse` can decrypt EFS-encrypted files
with a key you give them (a PFX file). The kernel driver never decrypts
and contains no cryptography. How the key is handled:

- the private key stays inside OpenSSL; file keys and buffers that held key
  material are kept in OpenSSL's secure heap where the system allows it
  and are wiped after use;
- no key material, password or decrypted data is ever logged, only the file
  and the reason;
- the PFX password is never read from a command-line argument or an
  environment variable: it comes from the terminal (without echo), a file
  (`--pfx-pass-file`) or a file descriptor (`--pfx-pass-fd`);
- decrypted data is written only where you ask: stdout, the extract
  destination, or the private mount. With `-o pfx=`, `refs-fuse` refuses
  `allow_other` and `allow_root`, and the key is wiped at unmount.

Protect the PFX file and your extract destination yourself: anyone who
can read them can read the decrypted data.

## Mounting volumes you do not trust

Even with this testing, prefer the FUSE driver or the tools for volumes of
unknown origin: a bug there stays in a user process. For the kernel
driver, mount such volumes in a disposable virtual machine where you can.

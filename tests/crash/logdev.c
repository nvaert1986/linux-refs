// SPDX-License-Identifier: GPL-2.0-only
/*
 * logdev - an NBD server that serves a disk image to a QEMU test VM and
 * records every write and flush, in order, into a write log (spec 029 part
 * F, T023). Userspace, no root. The log format is userspace/refs_wlog.h
 * (the consumer is tests/crash/replay.py).
 *
 * Usage: logdev --socket PATH [--sector 512|4096] [--once]
 *               [--fail-after N] IMAGE LOG
 *
 * QEMU connects over the Unix socket:
 *   -drive driver=nbd,server.type=unix,server.path=PATH,if=none,id=dN
 *
 * The protocol is the fixed newstyle handshake (NBD_OPT_EXPORT_NAME, LIST,
 * INFO, GO, ABORT) and the simple transmission phase (READ, WRITE, FLUSH,
 * DISC, flag FUA); trim, write zeroes and structured replies are not
 * offered, so a client sends none of them. One client at a time. The image
 * is changed in place: run it on a copy and keep the seed image for the
 * replay.
 *
 * Choices that are not spec text:
 *  - a write goes to the image first, then to the log, then the client
 *    gets its reply, so a record in the log is always a write the client
 *    has been told about, and every acknowledged write is in the log;
 *  - a flush, and a write with FUA, is an fdatasync() of the image before
 *    the reply and a flush (FUA: the flag on the write) record in the log;
 *  - SIGUSR1 appends a marker record "usr1 N" (for the harness, between
 *    two requests); SIGTERM and SIGINT end the server cleanly (the log is
 *    synced, the socket removed); --once ends it when the first client
 *    has gone;
 *  - --fail-after N (spec 038 T007, the poison path): after N writes every
 *    later write and flush fails with EIO, is not applied and not logged
 *    (a device that went bad).
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "refs_wlog.h"

#define NBD_MAGIC		0x4e42444d41474943ULL	/* NBDMAGIC */
#define NBD_IHAVEOPT		0x49484156454F5054ULL	/* IHAVEOPT */
#define NBD_REP_MAGIC		0x0003e889045565a9ULL
#define NBD_REQ_MAGIC		0x25609513U
#define NBD_SIMPLE_MAGIC	0x67446698U

#define NBD_FLAG_FIXED_NEWSTYLE	1
#define NBD_FLAG_NO_ZEROES	2
#define NBD_FLAG_C_NO_ZEROES	2

#define NBD_OPT_EXPORT_NAME	1
#define NBD_OPT_ABORT		2
#define NBD_OPT_LIST		3
#define NBD_OPT_INFO		6
#define NBD_OPT_GO		7

#define NBD_REP_ACK		1
#define NBD_REP_SERVER		2
#define NBD_REP_INFO		3
#define NBD_REP_ERR_UNSUP	0x80000001U
#define NBD_REP_ERR_INVALID	0x80000003U

#define NBD_INFO_EXPORT		0

#define NBD_FLAG_HAS_FLAGS	(1 << 0)
#define NBD_FLAG_SEND_FLUSH	(1 << 2)
#define NBD_FLAG_SEND_FUA	(1 << 3)

#define NBD_CMD_READ		0
#define NBD_CMD_WRITE		1
#define NBD_CMD_DISC		2
#define NBD_CMD_FLUSH		3
#define NBD_CMD_FLAG_FUA	(1 << 0)

/* the longest request payload accepted */
#define MAX_IO			(32U << 20)
#define MAX_OPT			(1U << 20)

static volatile sig_atomic_t stop_flag;
static volatile sig_atomic_t usr1_flag;

static void on_stop(int sig)
{
	stop_flag = 1;
}

static void on_usr1(int sig)
{
	usr1_flag = 1;
}

struct srv {
	int img;
	uint64_t size;
	struct refs_wlog *log;
	unsigned int marks;
	long fail_after;	/* --fail-after, -1: never */
	long writes;
};

static void check_signals(struct srv *s)
{
	char text[32];

	if (usr1_flag) {
		usr1_flag = 0;
		snprintf(text, sizeof(text), "usr1 %u", ++s->marks);
		refs_wlog_mark(s->log, text);
	}
}

/* Wait until @fd is readable; 0, or -1 when the server must stop */
static int wait_in(struct srv *s, int fd)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };

	for (;;) {
		int r;

		check_signals(s);
		if (stop_flag)
			return -1;
		r = poll(&p, 1, 100);
		if (r > 0)
			return 0;
		if (r < 0 && errno != EINTR)
			return -1;
	}
}

/* Read exactly @len bytes; 0, 1 at a clean end of input, -1 on error */
static int read_full(struct srv *s, int fd, void *buf, size_t len)
{
	uint8_t *p = buf;
	size_t done = 0;

	while (done < len) {
		ssize_t n;

		if (wait_in(s, fd))
			return -1;
		n = read(fd, p + done, len - done);
		if (n < 0) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			return -1;
		}
		if (n == 0)
			return done ? -1 : 1;
		done += (size_t)n;
	}
	return 0;
}

static int write_full(int fd, const void *buf, size_t len)
{
	const uint8_t *p = buf;

	while (len) {
		ssize_t n = write(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static uint16_t be16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
	       (uint32_t)p[2] << 8 | p[3];
}

static uint64_t be64(const uint8_t *p)
{
	return (uint64_t)be32(p) << 32 | be32(p + 4);
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

static void put64(uint8_t *p, uint64_t v)
{
	put32(p, (uint32_t)(v >> 32));
	put32(p + 4, (uint32_t)v);
}

static int opt_reply(int fd, uint32_t opt, uint32_t type, const void *data,
		     uint32_t len)
{
	uint8_t h[20];

	put64(h, NBD_REP_MAGIC);
	put32(h + 8, opt);
	put32(h + 12, type);
	put32(h + 16, len);
	if (write_full(fd, h, sizeof(h)))
		return -1;
	return len ? write_full(fd, data, len) : 0;
}

static uint16_t tflags(void)
{
	return NBD_FLAG_HAS_FLAGS | NBD_FLAG_SEND_FLUSH | NBD_FLAG_SEND_FUA;
}

/* Handshake; 0 when the transmission phase starts, -1 otherwise */
static int handshake(struct srv *s, int fd)
{
	uint8_t hello[18], cf[4], oh[16], buf[MAX_OPT];
	uint32_t cflags;
	int ret;

	put64(hello, NBD_MAGIC);
	put64(hello + 8, NBD_IHAVEOPT);
	hello[16] = 0;
	hello[17] = NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES;
	if (write_full(fd, hello, sizeof(hello)))
		return -1;
	if (read_full(s, fd, cf, 4))
		return -1;
	cflags = be32(cf);
	if (!(cflags & NBD_FLAG_FIXED_NEWSTYLE))
		return -1;
	for (;;) {
		uint32_t opt, len;

		ret = read_full(s, fd, oh, sizeof(oh));
		if (ret || be64(oh) != NBD_IHAVEOPT)
			return -1;
		opt = be32(oh + 8);
		len = be32(oh + 12);
		if (len > MAX_OPT || read_full(s, fd, buf, len))
			return -1;
		switch (opt) {
		case NBD_OPT_EXPORT_NAME: {
			uint8_t r[8 + 2 + 124];
			size_t n = 10;

			memset(r, 0, sizeof(r));
			put64(r, s->size);
			r[8] = tflags() >> 8;
			r[9] = tflags() & 0xFF;
			if (!(cflags & NBD_FLAG_C_NO_ZEROES))
				n = sizeof(r);
			return write_full(fd, r, n);
		}
		case NBD_OPT_ABORT:
			opt_reply(fd, opt, NBD_REP_ACK, NULL, 0);
			return -1;
		case NBD_OPT_LIST: {
			uint8_t r[4];

			put32(r, 0);
			if (opt_reply(fd, opt, NBD_REP_SERVER, r, 4) ||
			    opt_reply(fd, opt, NBD_REP_ACK, NULL, 0))
				return -1;
			break;
		}
		case NBD_OPT_INFO:
		case NBD_OPT_GO: {
			uint8_t r[12];

			if (len < 6 || (uint64_t)len < 4 + (uint64_t)be32(buf) + 2) {
				if (opt_reply(fd, opt, NBD_REP_ERR_INVALID,
					      NULL, 0))
					return -1;
				break;
			}
			r[0] = 0;
			r[1] = NBD_INFO_EXPORT;
			put64(r + 2, s->size);
			r[10] = tflags() >> 8;
			r[11] = tflags() & 0xFF;
			if (opt_reply(fd, opt, NBD_REP_INFO, r, 12) ||
			    opt_reply(fd, opt, NBD_REP_ACK, NULL, 0))
				return -1;
			if (opt == NBD_OPT_GO)
				return 0;
			break;
		}
		default:
			if (opt_reply(fd, opt, NBD_REP_ERR_UNSUP, NULL, 0))
				return -1;
		}
	}
}

static int reply(int fd, uint64_t handle, uint32_t err, const void *data,
		 uint32_t len)
{
	uint8_t h[16];

	put32(h, NBD_SIMPLE_MAGIC);
	put32(h + 4, err);
	put64(h + 8, handle);
	if (write_full(fd, h, sizeof(h)))
		return -1;
	return data && len ? write_full(fd, data, len) : 0;
}

static int pwrite_full(int fd, const void *buf, size_t len, uint64_t off)
{
	const uint8_t *p = buf;

	while (len) {
		ssize_t n = pwrite(fd, p, len, (off_t)off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += n;
		off += (uint64_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int pread_full(int fd, void *buf, size_t len, uint64_t off)
{
	uint8_t *p = buf;

	while (len) {
		ssize_t n = pread(fd, p, len, (off_t)off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0) {	/* past the end of a short file: zeros */
			memset(p, 0, len);
			return 0;
		}
		p += n;
		off += (uint64_t)n;
		len -= (size_t)n;
	}
	return 0;
}

/* Serve one client; returns 0 when it left, -1 when the server must stop */
static int serve(struct srv *s, int fd)
{
	uint8_t req[28];
	uint8_t *buf = malloc(MAX_IO);

	if (!buf)
		return -1;
	if (handshake(s, fd)) {
		free(buf);
		return stop_flag ? -1 : 0;
	}
	for (;;) {
		uint32_t magic, len;
		uint16_t cflags, type;
		uint64_t handle, off;
		uint32_t err = 0;
		int ret = read_full(s, fd, req, sizeof(req));

		if (ret)
			break;
		magic = be32(req);
		cflags = be16(req + 4);
		type = be16(req + 6);
		handle = be64(req + 8);
		off = be64(req + 16);
		len = be32(req + 24);
		if (magic != NBD_REQ_MAGIC || len > MAX_IO)
			break;
		if (type == NBD_CMD_DISC)
			break;
		switch (type) {
		case NBD_CMD_READ:
			if (off > s->size || len > s->size - off)
				err = 22;
			else if (pread_full(s->img, buf, len, off))
				err = 5;
			if (reply(fd, handle, err, err ? NULL : buf, len))
				goto out;
			break;
		case NBD_CMD_WRITE:
			if (len && read_full(s, fd, buf, len))
				goto out;
			if (s->fail_after >= 0 && s->writes++ >= s->fail_after)
				err = 5;
			else if (off > s->size || len > s->size - off)
				err = 22;
			else if (pwrite_full(s->img, buf, len, off))
				err = 5;
			else if ((cflags & NBD_CMD_FLAG_FUA) &&
				 fdatasync(s->img))
				err = 5;
			if (!err && refs_wlog_write(s->log, off, buf, len,
					(cflags & NBD_CMD_FLAG_FUA) ?
					REFS_WLOG_FUA : 0))
				err = 5;
			if (reply(fd, handle, err, NULL, 0))
				goto out;
			break;
		case NBD_CMD_FLUSH:
			if (s->fail_after >= 0 && s->writes > s->fail_after)
				err = 5;
			else if (fdatasync(s->img) || refs_wlog_flush(s->log))
				err = 5;
			if (reply(fd, handle, err, NULL, 0))
				goto out;
			break;
		default:
			err = 22;
			if (reply(fd, handle, err, NULL, 0))
				goto out;
		}
	}
out:
	free(buf);
	return stop_flag ? -1 : 0;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: logdev --socket PATH [--sector 512|4096] [--once] [--fail-after N] IMAGE LOG\n");
	exit(2);
}

int main(int argc, char **argv)
{
	const char *sock = NULL, *image = NULL, *logpath = NULL;
	u32 sector = 512;
	int once = 0, lfd, i, ret = 1;
	struct sockaddr_un sa;
	struct sigaction act;
	struct srv s = { .fail_after = -1 };
	struct stat st;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--socket") && i + 1 < argc)
			sock = argv[++i];
		else if (!strcmp(argv[i], "--sector") && i + 1 < argc)
			sector = (u32)strtoul(argv[++i], NULL, 10);
		else if (!strcmp(argv[i], "--fail-after") && i + 1 < argc)
			s.fail_after = strtol(argv[++i], NULL, 10);
		else if (!strcmp(argv[i], "--once"))
			once = 1;
		else if (argv[i][0] == '-')
			usage();
		else if (!image)
			image = argv[i];
		else if (!logpath)
			logpath = argv[i];
		else
			usage();
	}
	if (!sock || !image || !logpath || (sector != 512 && sector != 4096))
		usage();
	if (strlen(sock) >= sizeof(sa.sun_path)) {
		fprintf(stderr, "logdev: socket path too long (at most %zu bytes)\n",
			sizeof(sa.sun_path) - 1);
		return 2;
	}
	s.img = open(image, O_RDWR | O_CLOEXEC);
	if (s.img < 0 || fstat(s.img, &st) < 0) {
		fprintf(stderr, "logdev: %s: %s\n", image, strerror(errno));
		return 1;
	}
	s.size = S_ISBLK(st.st_mode) ? (uint64_t)lseek(s.img, 0, SEEK_END) :
				       (uint64_t)st.st_size;
	i = refs_wlog_open(logpath, s.size, sector, &s.log);
	if (i) {
		fprintf(stderr, "logdev: %s: %s\n", logpath, strerror(-i));
		return 1;
	}
	memset(&act, 0, sizeof(act));
	act.sa_handler = on_stop;
	sigaction(SIGTERM, &act, NULL);
	sigaction(SIGINT, &act, NULL);
	act.sa_handler = on_usr1;
	sigaction(SIGUSR1, &act, NULL);
	signal(SIGPIPE, SIG_IGN);

	lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strcpy(sa.sun_path, sock);
	if (lfd < 0 || bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) ||
	    listen(lfd, 1)) {
		fprintf(stderr, "logdev: %s: %s\n", sock, strerror(errno));
		goto done;
	}
	fprintf(stderr, "logdev: serving %s (%llu bytes) on %s, log %s\n",
		image, (unsigned long long)s.size, sock, logpath);
	while (!stop_flag) {
		int cfd;

		if (wait_in(&s, lfd))
			break;
		cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
		if (cfd < 0)
			continue;
		i = serve(&s, cfd);
		close(cfd);
		if (i || once)
			break;
	}
	ret = 0;
done:
	if (lfd >= 0)
		close(lfd);
	unlink(sock);
	if (refs_wlog_close(s.log))
		ret = 1;
	close(s.img);
	return ret;
}

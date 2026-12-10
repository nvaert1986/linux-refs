// SPDX-License-Identifier: GPL-2.0-only
/*
 * wbench-vm.c: the four write benchmarks of spec 039 FR-006 (the same as
 * tests/perf/wbench.py) for the test VM, which has no Python. Built static
 * by wbench.sh --kernel and run by the init as a soak command (run.sh
 * ::rw=soak, REFS_SOAK_ROOT). One JSON record per benchmark on stdout, the
 * same keys as wbench.py's records. Invented data only.
 *
 * Usage: wbench-vm DIR DRIVER VERSION IMAGE SIZE_MIB FILES BENCH_MAX CALL_MAX
 * Exit status: 0 no pathology, 1 a pathology, 2 usage.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char *dir, *driver, *version, *image;
static long size_mib, files;
static double bench_max, call_max, slowest, mark;
static char err[160];

static double now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* one timed call: start() before it, done() after it */
static void start(void)
{
	mark = now();
}

static int done(long r, const char *what)
{
	double t = now() - mark;

	if (t > slowest)
		slowest = t;
	if (r < 0) {
		if (!err[0])
			snprintf(err, sizeof(err), "%s: %s", what, strerror(errno));
		return -1;
	}
	return 0;
}

static void path(char *buf, size_t n, const char *fmt, long i)
{
	char name[64];

	snprintf(name, sizeof(name), fmt, i);
	snprintf(buf, n, "%s/%s", dir, name);
}

static int bench_seq(void)
{
	static char buf[1 << 20];
	char p[4096];
	long i;
	int fd;

	for (i = 0; i < (long)sizeof(buf); i++)
		buf[i] = (char)(i & 0xff);
	path(p, sizeof(p), "seq", 0);
	start();
	fd = open(p, O_CREAT | O_WRONLY, 0644);
	if (done(fd, "open"))
		return -1;
	for (i = 0; i < size_mib; i++) {
		start();
		if (done(write(fd, buf, sizeof(buf)) == (ssize_t)sizeof(buf) ? 0 : -1,
			 "write"))
			goto out;
	}
	start();
	done(fsync(fd), "fsync");
out:
	close(fd);
	return err[0] ? -1 : 0;
}

static int bench_small(void)
{
	char p[4096], buf[4096];
	long i;
	int fd;

	memset(buf, 'w', sizeof(buf));
	path(p, sizeof(p), "s", 0);
	if (mkdir(p, 0755)) {
		snprintf(err, sizeof(err), "mkdir: %s", strerror(errno));
		return -1;
	}
	for (i = 0; i < files; i++) {
		path(p, sizeof(p), "s/f%05ld", i);
		start();
		fd = open(p, O_CREAT | O_WRONLY, 0644);
		if (done(fd, "open"))
			return -1;
		start();
		if (done(write(fd, buf, sizeof(buf)) == (ssize_t)sizeof(buf) ? 0 : -1,
			 "write")) {
			close(fd);
			return -1;
		}
		close(fd);
	}
	start();
	sync();
	done(0, "sync");
	return 0;
}

static int bench_storm(void)
{
	char a[4096], b[4096];
	long i;

	for (i = 0; i < files; i++) {
		path(a, sizeof(a), "s/f%05ld", i);
		path(b, sizeof(b), "s/r%05ld", i);
		start();
		if (done(rename(a, b), "rename"))
			return -1;
	}
	for (i = 0; i < files; i++) {
		path(b, sizeof(b), "s/r%05ld", i);
		start();
		if (done(unlink(b), "unlink"))
			return -1;
	}
	path(a, sizeof(a), "s", 0);
	start();
	if (done(rmdir(a), "rmdir"))
		return -1;
	start();
	sync();
	done(0, "sync");
	return 0;
}

static int bench_fsync(void)
{
	char p[4096], line[16];
	long i, n = files < 500 ? files : 500;
	int fd, len;

	path(p, sizeof(p), "fs", 0);
	start();
	fd = open(p, O_CREAT | O_WRONLY, 0644);
	if (done(fd, "open"))
		return -1;
	for (i = 0; i < n; i++) {
		len = snprintf(line, sizeof(line), "%08ld\n", i);
		start();
		if (done(write(fd, line, len) == len ? 0 : -1, "write"))
			break;
		start();
		if (done(fsync(fd), "fsync"))
			break;
	}
	close(fd);
	return err[0] ? -1 : 0;
}

static void json_str(const char *s)
{
	putchar('"');
	for (; *s; s++) {
		if (*s == '"' || *s == '\\')
			putchar('\\');
		putchar(*s >= ' ' ? *s : '?');
	}
	putchar('"');
}

static int run(const char *name, int (*fn)(void))
{
	double t0, total;
	char why[128] = "";

	slowest = 0;
	err[0] = 0;
	t0 = now();
	fn();
	total = now() - t0;
	if (err[0])
		strcat(why, "error");
	if (total > bench_max)
		snprintf(why + strlen(why), sizeof(why) - strlen(why),
			 "%sbench over %gs", why[0] ? ", " : "", bench_max);
	if (slowest > call_max)
		snprintf(why + strlen(why), sizeof(why) - strlen(why),
			 "%scall over %gs", why[0] ? ", " : "", call_max);
	printf("{\"driver\": ");
	json_str(driver);
	printf(", \"version\": ");
	json_str(version);
	printf(", \"image\": ");
	json_str(image);
	printf(", \"size_mib\": %ld, \"files\": %ld", size_mib, files);
	printf(", \"bench\": \"%s\", \"seconds\": %.4f", name, total);
	printf(", \"slowest_call\": %.4f", slowest);
	if (err[0]) {
		printf(", \"error\": ");
		json_str(err);
	}
	printf(", \"pathology\": ");
	json_str(why);
	printf("}\n");
	fflush(stdout);
	return !why[0];
}

int main(int argc, char **argv)
{
	int ok = 1;

	if (argc != 9) {
		fputs("usage: wbench-vm DIR DRIVER VERSION IMAGE SIZE_MIB FILES\n"
		      "       BENCH_MAX CALL_MAX\n", stderr);
		return 2;
	}
	dir = argv[1];
	driver = argv[2];
	version = argv[3];
	image = argv[4];
	size_mib = atol(argv[5]);
	files = atol(argv[6]);
	bench_max = atof(argv[7]);
	call_max = atof(argv[8]);
	if (mkdir(dir, 0755) && errno != EEXIST) {
		perror(dir);
		return 2;
	}
	ok &= run("seq", bench_seq);
	ok &= run("small", bench_small);
	ok &= run("storm", bench_storm);
	ok &= run("fsync", bench_fsync);
	return ok ? 0 : 1;
}

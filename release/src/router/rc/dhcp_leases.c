/*
 * GT-BE98: keep the DHCP lease files across a reboot.
 *
 * dnsmasq keeps its leases in /var/lib/misc, which is RAM, so after a reboot
 * the client list has no names or addresses for devices that still hold a valid
 * lease, until they renew. Our dnsmasq is built with HAVE_LEASEFILE_EXPIRE: it
 * stores the seconds LEFT rather than a date, so a saved copy is usable before
 * the clock is set.
 *
 * The copy is written on reboot, and hourly if a lease was added or removed.
 * It is only put back when the live file does not exist yet (a fresh boot).
 *
 * Idea from AM-Reaper ("DHCP leases are kept across a restart"); independent,
 * smaller implementation.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>

#define LEASE_LIVE_DIR	"/var/lib/misc"
#define LEASE_SAVE_DIR	"/jffs/.dhcp_leases"
#define LEASE_MAX_SIZE	(96 * 1024)

/* dnsmasq.leases or dnsmasq-<digits>.leases */
static int lease_name_ok(const char *name)
{
	const char *p;

	if (!strcmp(name, "dnsmasq.leases"))
		return 1;
	if (strncmp(name, "dnsmasq-", 8) || strlen(name) > 32)
		return 0;
	p = name + 8;
	if (!isdigit((unsigned char)*p))
		return 0;
	while (isdigit((unsigned char)*p))
		p++;
	return !strcmp(p, ".leases");
}

/* Read a regular file; NULL if missing, too large or not a plain file */
static char *lease_read(const char *path, size_t *len)
{
	struct stat st;
	size_t got = 0;
	ssize_t r;
	char *buf;
	int fd;

	if ((fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)) < 0)
		return NULL;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > LEASE_MAX_SIZE ||
	    !(buf = malloc((size_t)st.st_size + 1))) {
		close(fd);
		return NULL;
	}
	while (got < (size_t)st.st_size) {
		r = read(fd, buf + got, (size_t)st.st_size - got);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			break;
		got += (size_t)r;
	}
	close(fd);
	buf[got] = '\0';
	*len = got;
	return buf;
}

/* Lines, as written by lease_update_file():
 *   <seconds> <hw> <addr> <name> <client-id>
 *   duid <hex>
 *   vendorclass <addr> <hex>	agent-info <addr> <hex>
 * dnsmasq can refuse to start on a damaged lease file, so check it all. */
static int lease_valid(const char *buf, size_t len)
{
	const char *p = buf, *end = buf + len, *nl, *q;
	int fields;

	while (p < end) {
		if (!(nl = memchr(p, '\n', (size_t)(end - p))) || nl == p || nl - p > 1000)
			return 0;
		for (q = p; q < nl; q++)
			if ((unsigned char)*q < 0x20 || (unsigned char)*q == 0x7f)
				return 0;
		if (strncmp(p, "duid ", 5) && strncmp(p, "vendorclass ", 12) &&
		    strncmp(p, "agent-info ", 11)) {
			for (q = p; q < nl && isdigit((unsigned char)*q); q++)
				;
			if (q == p || q - p > 10 || q == nl || *q != ' ')
				return 0;
			for (fields = 1; q < nl; q++) {
				if (*q != ' ')
					continue;
				if (q + 1 == nl || q[1] == ' ')
					return 0;
				fields++;
			}
			if (fields != 5)
				return 0;
		}
		p = nl + 1;
	}
	return 1;
}

/* Same set of leases, whatever time they have left? Both buffers are valid. */
static int lease_same(const char *a, const char *b)
{
	size_t la, lb;

	while (*a && *b) {
		while (isdigit((unsigned char)*a))
			a++;
		while (isdigit((unsigned char)*b))
			b++;
		la = strcspn(a, "\n");
		lb = strcspn(b, "\n");
		if (la != lb || memcmp(a, b, la))
			return 0;
		a += la + (a[la] == '\n');
		b += lb + (b[lb] == '\n');
	}
	return *a == *b;
}

/* Write to a temporary file and rename, so a power cut leaves a whole file */
static int lease_write(const char *path, const char *buf, size_t len, mode_t mode)
{
	char tmp[128];
	size_t put = 0;
	ssize_t w;
	int fd, ok;

	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	unlink(tmp);
	if ((fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)) < 0)
		return -1;
	while (put < len) {
		w = write(fd, buf + put, len - put);
		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			break;
		put += (size_t)w;
	}
	ok = (put == len) && !fsync(fd);
	if (close(fd))
		ok = 0;
	if (!ok || rename(tmp, path)) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

/* Call just before the dnsmasq that owns the file starts.
 * Returns 1 if a copy was put back, 0 if there was nothing to do, -1 on error. */
int dhcp_leases_restore(const char *name)
{
	char live[96], saved[96];
	struct stat st;
	size_t len;
	char *buf;
	int ret;

	if (!name || !lease_name_ok(name))
		return -1;
	snprintf(live, sizeof(live), "%s/%s", LEASE_LIVE_DIR, name);
	snprintf(saved, sizeof(saved), "%s/%s", LEASE_SAVE_DIR, name);
	if (!lstat(live, &st) || errno != ENOENT)
		return 0;
	if (!(buf = lease_read(saved, &len)))
		return 0;
	if (len == 0)
		ret = 0;
	else if (!lease_valid(buf, len))
		ret = -1;
	else {
		mkdir(LEASE_LIVE_DIR, 0755);
		ret = lease_write(live, buf, len, 0644) ? -1 : 1;
	}
	free(buf);
	return ret;
}

/* Copy every live lease file whose set of leases changed. Returns files written. */
int dhcp_leases_save(void)
{
	char live[96], saved[96];
	size_t len, slen;
	char *buf, *old;
	struct dirent *de;
	int count = 0;
	DIR *dir;

	if (!(dir = opendir(LEASE_LIVE_DIR)))
		return 0;
	mkdir(LEASE_SAVE_DIR, 0700);
	while ((de = readdir(dir))) {
		if (!lease_name_ok(de->d_name))
			continue;
		snprintf(live, sizeof(live), "%s/%s", LEASE_LIVE_DIR, de->d_name);
		snprintf(saved, sizeof(saved), "%s/%s", LEASE_SAVE_DIR, de->d_name);
		if (!(buf = lease_read(live, &len)))
			continue;
		if (lease_valid(buf, len)) {
			old = lease_read(saved, &slen);
			if (!old || !lease_valid(old, slen) || !lease_same(buf, old))
				count += !lease_write(saved, buf, len, 0600);
			free(old);
		}
		free(buf);
	}
	closedir(dir);
	return count;
}

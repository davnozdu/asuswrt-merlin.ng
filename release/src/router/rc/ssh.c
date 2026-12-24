/*

	Tomato Firmware
	Copyright (C) 2006-2009 Jonathan Zarate

*/

#include <shared.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "rc.h"

/* reaper 2026-12-11 (review 2026-12-10 F-3) REAPER-SSH-ECDSA-REKEY. dropbear before the ECDSA signing fix
 * (CVE-2026-146431) could give its ECDSA host key away to a host that timed enough key exchanges. A key made
 * by such a build is replaced ONCE: it is deleted and a new one is generated below; the mark beside the keys says
 * the key in place was made by a fixed build. An SSH client that stored the old ECDSA key asks once; a
 * client that stored the Ed25519 or RSA key sees nothing. Keys in RAM (no JFFS) are new at every boot.
 * REAPER-SSH-OLDKEY-GONE (owner, 2026-12-13): the old key is not kept. Test images of this fix set it aside as
 * <name>.pre-fix (never loaded: dropbear reads only the three default names). A key that someone else may know
 * has no use left, so it is deleted, and a copy a test image set aside is deleted with it - also with SSH switched
 * off (start_sshd), where no new key is made until SSH is switched on. The mark carries a generation: "1" came
 * from test images whose dropbear was linked without the libtomcrypt half of the fix, so a key under that mark is
 * replaced once more. */
#define SSH_ECDSA_KEY	"/jffs/.ssh/dropbear_ecdsa_host_key"
#define SSH_ECDSA_OLD	"/jffs/.ssh/dropbear_ecdsa_host_key.pre-fix"
#define SSH_ECDSA_MARK	"/jffs/.ssh/.reaper_ecdsa_rekey"
#define SSH_ECDSA_GEN	"2\n"	/* the mark's content for a key made by a build with the whole fix */
#define SSH_ECDSA_PUB	"/jffs/.ssh/dropbear_ecdsa_host_key.pub"	/* dropbearkey writes it beside a NEW key, never over one that is there */
#define SSH_ECDSA_PUBOLD	"/jffs/.ssh/dropbear_ecdsa_host_key.pub.pre-fix"

static int ssh_ecdsa_stuck;	/* the old key could not be removed: no mark is written for a key that is not new */

static int reaper_ssh_ecdsa_marked(void)
{
	char b[4] = "";

	return f_read_string(SSH_ECDSA_MARK, b, sizeof(b)) > 0 && b[0] == SSH_ECDSA_GEN[0];
}

static void reaper_ssh_ecdsa_rekey(void)
{
	int gone = 0;

	ssh_ecdsa_stuck = 0;
	/* a copy an earlier build set aside goes, whatever the state of the key in place */
	if (f_exists(SSH_ECDSA_OLD) && unlink(SSH_ECDSA_OLD) == 0)
		gone |= 1;
	if (f_exists(SSH_ECDSA_PUBOLD) && unlink(SSH_ECDSA_PUBOLD) == 0)
		gone |= 1;

	if (f_exists(SSH_ECDSA_KEY) && !reaper_ssh_ecdsa_marked()) {
		unlink(SSH_ECDSA_KEY);
		/* review 2026-12-13: on storage that cannot be written the call above fails, and the line below said
		 * "replaced" at every start while the old key stayed in use */
		if (f_exists(SSH_ECDSA_KEY)) {
			ssh_ecdsa_stuck = 1;
			logmessage("dropbear", "the ECDSA host key could not be replaced (the storage is not writable) - the old key stays in use");
			return;
		}
		/* the public-key file beside it names the OLD key, and dropbearkey (O_EXCL) will not write the new one over
		 * it: it goes with the key, so the .pub made with the new key is the one the router presents */
		if (f_exists(SSH_ECDSA_PUB))
			unlink(SSH_ECDSA_PUB);
		gone |= 2;
	}
	if (!gone)
		return;
	if (gone & 2)
		logmessage("dropbear", "ECDSA host key replaced once (signing fix), the old key deleted; an SSH client that stored the old key will ask to accept the new one");
	else
		logmessage("dropbear", "the old ECDSA host key that an earlier build had set aside was deleted");
}

static void check_host_keys()
{
	int nojffs = 0;

	if (!d_exists("/jffs/.ssh")) {
		if (mkdir("/jffs/.ssh", 0700)) {
			logmessage("dropbear", "JFFS unwritable - creating temporary keys in RAM");
			eval("dropbearkey", "-t", "rsa", "-f", "/etc/dropbear/dropbear_rsa_host_key");
			eval("dropbearkey", "-t", "ecdsa", "-f", "/etc/dropbear/dropbear_ecdsa_host_key");
			eval("dropbearkey", "-t", "ed25519", "-f", "/etc/dropbear/dropbear_ed25519_host_key");
			nojffs = 1;
		}
	}

	if (!nojffs) {
		if (!f_exists("/jffs/.ssh/dropbear_rsa_host_key"))
			eval("dropbearkey", "-t", "rsa", "-f", "/jffs/.ssh/dropbear_rsa_host_key");
		reaper_ssh_ecdsa_rekey();	/* REAPER-SSH-ECDSA-REKEY */
		if (!f_exists("/jffs/.ssh/dropbear_ecdsa_host_key"))
			eval("dropbearkey", "-t", "ecdsa", "-f", "/jffs/.ssh/dropbear_ecdsa_host_key");
		if (!ssh_ecdsa_stuck && !reaper_ssh_ecdsa_marked() && f_exists(SSH_ECDSA_KEY))
			f_write_string(SSH_ECDSA_MARK, SSH_ECDSA_GEN, 0, 0600);
		if (!f_exists("/jffs/.ssh/dropbear_ed25519_host_key"))
			eval("dropbearkey", "-t", "ed25519", "-f", "/jffs/.ssh/dropbear_ed25519_host_key");

		eval("ln", "-s", "/jffs/.ssh/dropbear_rsa_host_key", "/etc/dropbear/dropbear_rsa_host_key");
		eval("ln", "-s", "/jffs/.ssh/dropbear_ecdsa_host_key", "/etc/dropbear/dropbear_ecdsa_host_key");
		eval("ln", "-s", "/jffs/.ssh/dropbear_ed25519_host_key", "/etc/dropbear/dropbear_ed25519_host_key");
	}
}

int start_sshd(void)
{
	char buf[3500], *port;
	char *dropbear_argv[] = { "dropbear",
		"-p", buf,	/* -p [address:]port */
		NULL,		/* -s */
		NULL, NULL,	/* -W receive_window_buffer */
		NULL, NULL,	/* -a or -j -k */
		NULL };
	int index = 3;

	if (nvram_get_int("sshd_port") <= 0 || nvram_get_int("sshd_port") > 65535) {
		nvram_set_int("sshd_enable", 0);
		nvram_set("sshd_port", nvram_default_get("sshd_port"));
	}

	if (!nvram_get_int("sshd_enable")) {
		/* REAPER-SSH-OLDKEY-GONE: with SSH off no key is made, and an old one is not left lying either */
		reaper_ssh_ecdsa_rekey();
		return 0;
	}

	if (getpid() != 1) {
		notify_rc("start_sshd");
		return 0;
	}

	mkdir("/etc/dropbear", 0700);
	mkdir("/root/.ssh", 0700);

	strlcpy(buf, nvram_safe_get("sshd_authkeys"), sizeof(buf));
	replace_char(buf, '>', '\n');

	f_write_string("/root/.ssh/authorized_keys", buf, 0, 0700);

	check_host_keys();

	port = buf;
	/*if (is_routing_enabled() && nvram_get_int("sshd_enable") != 1)
		port += snprintf(buf, sizeof(buf), "%s:", nvram_safe_get("lan_ipaddr"));*/
	snprintf(port, sizeof(buf) - (port - buf), "%d", nvram_get_int("sshd_port") ? : 22);

	if (!nvram_get_int("sshd_pass"))
		dropbear_argv[index++] = "-s";

	if (nvram_get_int("sshd_rwb")) {
		dropbear_argv[index++] = "-W";
		dropbear_argv[index++] = nvram_safe_get("sshd_rwb");
	}

	if (nvram_get_int("sshd_forwarding")) {
		dropbear_argv[index++] = "-a";
	} else {
		dropbear_argv[index++] = "-j";
		dropbear_argv[index++] = "-k";
	}

	return _eval(dropbear_argv, NULL, 0, NULL);
}

void stop_sshd(void)
{
	if (getpid() != 1) {
		notify_rc("stop_sshd");
		return;
	}

	if (pids("dropbear"))
		killall_tk("dropbear");
}

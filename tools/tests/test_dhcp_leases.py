#!/usr/bin/env python3
"""Run release/src/router/rc/dhcp_leases.c natively under ASan/UBSan."""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CASES = r'''
#include <assert.h>
static void put(const char*p,const char*s){FILE*f=fopen(p,"w");fputs(s,f);fclose(f);}
static char*get(const char*p){size_t n;return lease_read(p,&n);}
int main(void){
 const char*A="86000 aa:bb:cc:dd:ee:ff 192.168.1.10 phone 01:aa:bb:cc:dd:ee:ff\n0 aa:bb:cc:dd:ee:01 192.168.1.11 * *\nvendorclass 192.168.1.10 61:6e\nagent-info 192.168.1.10 01\nduid 00:01:00\n400 T123 fd00::1 pc 00:01\n";
 const char*B="100 aa:bb:cc:dd:ee:ff 192.168.1.10 phone 01:aa:bb:cc:dd:ee:ff\n0 aa:bb:cc:dd:ee:01 192.168.1.11 * *\nvendorclass 192.168.1.10 61:6e\nagent-info 192.168.1.10 01\nduid 00:01:00\n9 T123 fd00::1 pc 00:01\n";
 char*s;
 assert(lease_valid(A,strlen(A))); assert(lease_valid("",0)); assert(lease_same(A,B)); assert(!lease_same(A,"")); assert(!lease_same("1 a b c d\n","1 a b c e\n")); assert(!lease_same("1 a b c d\n","1 a b c d\n2 a b c d\n"));
 assert(!lease_valid(A,strlen(A)-1)); assert(!lease_valid("abc\n",4)); assert(!lease_valid("12 a b c\n",9)); assert(!lease_valid("12 a  c d\n",10)); assert(!lease_valid("\n",1)); assert(!lease_valid("12\n",3)); assert(!lease_valid("1 a\x01 b c d\n",11));
 assert(lease_name_ok("dnsmasq.leases")&&lease_name_ok("dnsmasq-12.leases")); assert(!lease_name_ok("dnsmasq-.leases")&&!lease_name_ok("../x")&&!lease_name_ok("dnsmasq-1.leases.tmp")&&!lease_name_ok("dnsmasq-1a.leases"));
 assert(dhcp_leases_restore("dnsmasq.leases")==0);
 put(LEASE_LIVE_DIR"/dnsmasq.leases",A); put(LEASE_LIVE_DIR"/dnsmasq-3.leases","5 a b c d\n"); put(LEASE_LIVE_DIR"/other","x");
 assert(dhcp_leases_save()==2); assert(dhcp_leases_save()==0);
 put(LEASE_LIVE_DIR"/dnsmasq.leases",B); assert(dhcp_leases_save()==0);
 assert(dhcp_leases_restore("dnsmasq.leases")==0);
 unlink(LEASE_LIVE_DIR"/dnsmasq.leases"); assert(dhcp_leases_restore("dnsmasq.leases")==1); s=get(LEASE_LIVE_DIR"/dnsmasq.leases"); assert(!strcmp(s,A)); free(s);
 unlink(LEASE_LIVE_DIR"/dnsmasq.leases"); put(LEASE_SAVE_DIR"/dnsmasq.leases","garbage"); assert(dhcp_leases_restore("dnsmasq.leases")==-1); assert(access(LEASE_LIVE_DIR"/dnsmasq.leases",F_OK));
 puts("lease tests OK"); return 0;}
'''


def main():
    source = (ROOT / 'release/src/router/rc/dhcp_leases.c').read_text()
    for old, new in (('"/var/lib/misc"', '"live"'), ('"/jffs/.dhcp_leases"', '"save"')):
        assert source.count(old) == 1, old
        source = source.replace(old, new)
    with tempfile.TemporaryDirectory(prefix='dhcp-leases-') as tmp:
        (Path(tmp) / 'live').mkdir()
        (Path(tmp) / 't.c').write_text('#define LEASE_TEST\n' + source + CASES)
        subprocess.run([os.environ.get('CC', 'cc'), '-Wall', '-Wextra', '-Wno-sign-compare',
                        '-fsanitize=address,undefined', '-g', 't.c', '-o', 't'], cwd=tmp, check=True)
        subprocess.run(['./t'], cwd=tmp, check=True)


if __name__ == '__main__':
    main()

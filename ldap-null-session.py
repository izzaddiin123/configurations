#!/usr/bin/env python3
"""
CTF LAB ONLY: LDAP anonymous bind (Kali/Debian/Ubuntu). Use a separate VM.
  sudo python3 ldap_nullsession_ctf.py setup
  sudo python3 ldap_nullsession_ctf.py cleanup
"""
import os, shutil, signal, subprocess, sys, time

FLAG = "ARM{70u_4R3_G01NG_S0_F4R}"
CONF = "/etc/ldap/ctf_slapd.conf"
DATA = "/var/lib/ldap/ctf"
PID = DATA + "/slapd.pid"

SLAPD = f"""include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
modulepath /usr/lib/ldap
moduleload back_mdb
pidfile {PID}
database mdb
suffix "dc=arm,dc=lab"
directory {DATA}
access to * by * read
"""

LDIF = f"""dn: dc=arm,dc=lab
objectClass: dcObject
objectClass: organization
o: ARM Lab
dc: arm

dn: ou=staff,dc=arm,dc=lab
objectClass: organizationalUnit
ou: staff

dn: uid=jdoe,ou=staff,dc=arm,dc=lab
objectClass: inetOrgPerson
uid: jdoe
cn: John Doe
sn: Doe
description: Helpdesk technician

dn: uid=svc_backup,ou=staff,dc=arm,dc=lab
objectClass: inetOrgPerson
uid: svc_backup
cn: Backup Service
sn: Service
description: {FLAG}
"""

def run(cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, **kw)

def stop():
    if os.path.exists(PID):
        try:
            with open(PID) as f:
                os.kill(int(f.read()), signal.SIGTERM)
            time.sleep(2)
        except (ProcessLookupError, ValueError):
            pass

def setup():
    if not shutil.which("slapd") and not os.path.exists("/usr/sbin/slapd"):
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        run(["apt-get", "install", "-y", "slapd", "ldap-utils"], env=env)
    stop()
    run(["systemctl", "stop", "slapd"], False)  # frees port 389
    shutil.rmtree(DATA, ignore_errors=True)
    os.makedirs(DATA)
    with open(CONF, "w") as f:
        f.write(SLAPD)
    run(["/usr/sbin/slapadd", "-f", CONF], input=LDIF, text=True)
    run(["/usr/sbin/slapd", "-f", CONF, "-h", "ldap://0.0.0.0:389/"])

def cleanup():
    stop()
    shutil.rmtree(DATA, ignore_errors=True)
    if os.path.exists(CONF):
        os.remove(CONF)
    run(["systemctl", "start", "slapd"], False)

if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    if action not in ("setup", "cleanup") or os.name != "posix":
        sys.exit(__doc__)
    if os.geteuid() != 0:
        sys.exit("[!] Run with sudo")
    setup() if action == "setup" else cleanup()
    print(f"[+] {action} complete")

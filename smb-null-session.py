#!/usr/bin/env python3
"""
CTF LAB ONLY: deliberately vulnerable SMB null session share.
Run on an isolated VM, as root (Linux) or Administrator (Windows).

  python3 configuration.py setup
  python3 configuration.py cleanup
"""
import json, os, platform, shutil, subprocess, sys

FLAG = "ARM{W3LL_D0N3_M7_M4N}"
SHARE = "public"

# ---------------- Linux (Samba) ----------------
L_DIR = "/srv/ctf_public"
CONF = "/etc/samba/smb.conf"
BACKUP = CONF + ".ctfbak"

SMB_CONF = f"""[global]
   workgroup = WORKGROUP
   server string = CTF File Server
   server role = standalone server
   map to guest = Bad User
   guest account = nobody
   restrict anonymous = 0

[{SHARE}]
   comment = Public files
   path = {L_DIR}
   browseable = yes
   guest ok = yes
   read only = yes
"""

def run(cmd, check=True):
    return subprocess.run(cmd, check=check)

def linux_services(action):
    for name in ("smbd", "smb"):  # Debian uses smbd, RHEL/Arch use smb
        if run(["systemctl", action, name], check=False).returncode == 0:
            return
    print(f"[!] Could not {action} Samba, do it manually")

def linux_setup():
    if not shutil.which("smbd"):
        for pm in (["apt-get", "install", "-y", "samba"],
                   ["dnf", "install", "-y", "samba"],
                   ["pacman", "-S", "--noconfirm", "samba"]):
            if shutil.which(pm[0]):
                run(pm)
                break
    os.makedirs(L_DIR, exist_ok=True)
    with open(f"{L_DIR}/flag.txt", "w") as f:
        f.write(FLAG + "\n")
    os.chmod(L_DIR, 0o755)
    os.chmod(f"{L_DIR}/flag.txt", 0o644)
    if os.path.exists(CONF) and not os.path.exists(BACKUP):
        shutil.copy2(CONF, BACKUP)
    os.makedirs("/etc/samba", exist_ok=True)
    with open(CONF, "w") as f:
        f.write(SMB_CONF)
    if shutil.which("chcon"):  # SELinux label
        run(["chcon", "-R", "-t", "samba_share_t", L_DIR], check=False)
    linux_services("restart")

def linux_cleanup():
    linux_services("stop")
    if os.path.exists(BACKUP):
        shutil.move(BACKUP, CONF)
    shutil.rmtree(L_DIR, ignore_errors=True)

# ---------------- Windows ----------------
W_DIR = r"C:\ctf_public"
STATE = r"C:\ProgramData\ctf_smb_backup.json"
LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
SRV = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"

def settings():
    import winreg as w
    return [
        (LSA, "EveryoneIncludesAnonymous", w.REG_DWORD, 1),
        (LSA, "RestrictAnonymous", w.REG_DWORD, 0),
        (LSA, "RestrictAnonymousSAM", w.REG_DWORD, 0),
        (SRV, "RestrictNullSessAccess", w.REG_DWORD, 0),
        (SRV, "NullSessionShares", w.REG_MULTI_SZ, [SHARE]),
        (SRV, "NullSessionPipes", w.REG_MULTI_SZ, ["srvsvc", "lsarpc", "samr"]),
        (SRV, "RequireSecuritySignature", w.REG_DWORD, 0),
    ]

def reg_get(key, name):
    import winreg as w
    try:
        with w.OpenKey(w.HKEY_LOCAL_MACHINE, key) as k:
            value, kind = w.QueryValueEx(k, name)
            return [kind, value]
    except FileNotFoundError:
        return None

def reg_set(key, name, kind, value):
    import winreg as w
    with w.OpenKey(w.HKEY_LOCAL_MACHINE, key, 0, w.KEY_SET_VALUE) as k:
        if kind is None:
            try:
                w.DeleteValue(k, name)
            except FileNotFoundError:
                pass
        else:
            w.SetValueEx(k, name, 0, kind, value)

def ps(cmd, check=True):
    run(["powershell", "-NoProfile", "-Command", cmd], check=check)

def windows_setup():
    if not os.path.exists(STATE):  # keep the original values only
        with open(STATE, "w") as f:
            json.dump([[k, n, reg_get(k, n)] for k, n, _, _ in settings()], f)
    os.makedirs(W_DIR, exist_ok=True)
    with open(os.path.join(W_DIR, "flag.txt"), "w") as f:
        f.write(FLAG + "\n")
    # S-1-1-0 = Everyone, S-1-5-7 = Anonymous Logon
    run(["icacls", W_DIR, "/grant", "*S-1-1-0:(OI)(CI)RX",
         "*S-1-5-7:(OI)(CI)RX"])
    for item in settings():
        reg_set(*item)
    names = ",".join(
        f"(New-Object Security.Principal.SecurityIdentifier '{s}')"
        ".Translate([Security.Principal.NTAccount]).Value"
        for s in ("S-1-1-0", "S-1-5-7"))
    ps(f"Remove-SmbShare -Name {SHARE} -Force -ErrorAction SilentlyContinue; "
       f"New-SmbShare -Name {SHARE} -Path '{W_DIR}' -ReadAccess @({names})")
    ps("Remove-NetFirewallRule -DisplayName 'CTF SMB' -ErrorAction SilentlyContinue; "
       "New-NetFirewallRule -DisplayName 'CTF SMB' -Direction Inbound "
       "-Protocol TCP -LocalPort 445 -RemoteAddress LocalSubnet -Action Allow")
    ps("Restart-Service LanmanServer -Force")
    print("[*] Reboot Windows so the LSA changes fully apply")

def windows_cleanup():
    ps(f"Remove-SmbShare -Name {SHARE} -Force -ErrorAction SilentlyContinue", False)
    ps("Remove-NetFirewallRule -DisplayName 'CTF SMB' -ErrorAction SilentlyContinue", False)
    if os.path.exists(STATE):
        with open(STATE) as f:
            for key, name, old in json.load(f):
                reg_set(key, name, *(old or [None, None]))
        os.remove(STATE)
    shutil.rmtree(W_DIR, ignore_errors=True)
    print("[*] Reboot to finish restoring settings")

# ---------------- Main ----------------
def is_admin():
    if os.name == "nt":
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0

if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    system = platform.system()
    if action not in ("setup", "cleanup") or system not in ("Linux", "Windows"):
        sys.exit(__doc__)
    if not is_admin():
        sys.exit("[!] Run as root / Administrator")
    if action == "setup":
        if input("This makes the machine vulnerable. Type LAB to continue: ") != "LAB":
            sys.exit("Aborted")
        linux_setup() if system == "Linux" else windows_setup()
    else:
        linux_cleanup() if system == "Linux" else windows_cleanup()
    print(f"[+] {action} complete")

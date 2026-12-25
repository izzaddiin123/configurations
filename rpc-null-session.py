#!/usr/bin/env python3
"""
CTF LAB ONLY: deliberately vulnerable RPC null session.
Use a separate isolated VM. Run as root (Linux) or Administrator (Windows).

  python3 rpc_nullsession_ctf.py setup
  python3 rpc_nullsession_ctf.py cleanup
"""
import json, os, platform, secrets, shutil, subprocess, sys

FLAG = "ARM{70U_4R3_D1GG1NG_1N}"
SHARE = "vault$"            # hidden share, leaked through RPC
USER = "svc_ctfbackup"      # account that exists only for this challenge
HINT = r"Backups kept in share vault$"

# ---------------- Linux ----------------
L_DIR = "/srv/ctf_vault"
CONF = "/etc/samba/smb.conf"
BACKUP = CONF + ".rpcbak"
SMB_CONF = f"""[global]
   workgroup = WORKGROUP
   server string = {HINT}
   server role = standalone server
   map to guest = Bad User
   guest account = nobody
   restrict anonymous = 0

[{SHARE}]
   path = {L_DIR}
   browseable = no
   guest ok = yes
   read only = yes
"""

def run(cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, **kw)

def service(action):
    for name in ("smbd", "smb"):
        if run(["systemctl", action, name], False).returncode == 0:
            return
    print(f"[!] Could not {action} Samba, do it manually")

def write_flag(folder):
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "flag.txt"), "w") as f:
        f.write(FLAG + "\n")

def linux_setup():
    if not shutil.which("smbd"):
        for pm in (["apt-get", "install", "-y", "samba"],
                   ["dnf", "install", "-y", "samba"],
                   ["pacman", "-S", "--noconfirm", "samba"]):
            if shutil.which(pm[0]):
                run(pm)
                break
    write_flag(L_DIR)
    os.chmod(L_DIR, 0o755)
    os.chmod(f"{L_DIR}/flag.txt", 0o644)
    if os.path.exists(CONF) and not os.path.exists(BACKUP):
        shutil.copy2(CONF, BACKUP)
    os.makedirs("/etc/samba", exist_ok=True)
    with open(CONF, "w") as f:
        f.write(SMB_CONF)
    if os.path.exists("/sys/fs/selinux/enforce"):
        run(["chcon", "-R", "-t", "samba_share_t", L_DIR], False)
    if run(["id", USER], False, capture_output=True).returncode != 0:
        run(["useradd", "-M", "-s", "/usr/sbin/nologin", USER])
    password = secrets.token_urlsafe(24)
    run(["smbpasswd", "-s", "-a", USER], input=f"{password}\n{password}\n", text=True)
    run(["pdbedit", "-r", "-u", USER, "--account-desc", HINT])
    service("restart")

def linux_cleanup():
    service("stop")
    run(["pdbedit", "-x", "-u", USER], False)
    run(["userdel", USER], False)
    if os.path.exists(BACKUP):
        shutil.move(BACKUP, CONF)
    shutil.rmtree(L_DIR, ignore_errors=True)

# ---------------- Windows ----------------
W_DIR = r"C:\ctf_vault"
STATE = r"C:\ProgramData\ctf_rpc_backup.json"
LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
SRV = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"

def settings():
    import winreg as w
    return [
        (LSA, "EveryoneIncludesAnonymous", w.REG_DWORD, 1),
        (LSA, "RestrictAnonymous", w.REG_DWORD, 0),
        (LSA, "RestrictAnonymousSAM", w.REG_DWORD, 0),
        (LSA, "RestrictRemoteSam", w.REG_SZ,
         "O:BAG:BAD:(A;;RC;;;BA)(A;;RC;;;WD)(A;;RC;;;AN)"),
        (SRV, "RestrictNullSessAccess", w.REG_DWORD, 0),
        (SRV, "NullSessionShares", w.REG_MULTI_SZ, [SHARE]),
        (SRV, "NullSessionPipes", w.REG_MULTI_SZ, ["srvsvc", "lsarpc", "samr"]),
        (SRV, "RequireSecuritySignature", w.REG_DWORD, 0),
        (SRV, "srvcomment", w.REG_SZ, HINT),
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
    run(["powershell", "-NoProfile", "-Command",
         "$ErrorActionPreference='Stop'; " + cmd], check)

def windows_setup():
    if not os.path.exists(STATE):
        with open(STATE, "w") as f:
            json.dump([[k, n, reg_get(k, n)] for k, n, _, _ in settings()], f)
    write_flag(W_DIR)
    run(["icacls", W_DIR, "/grant", "*S-1-1-0:(OI)(CI)RX",
         "*S-1-5-7:(OI)(CI)RX"])
    for item in settings():
        reg_set(*item)
    os.environ["CTF_PW"] = secrets.token_urlsafe(16) + "aA1!"
    ps(f"if (-not (Get-LocalUser '{USER}' -ErrorAction SilentlyContinue)) {{ "
       f"New-LocalUser '{USER}' -Description '{HINT}' "
       "-Password (ConvertTo-SecureString $env:CTF_PW -AsPlainText -Force); "
       f"Disable-LocalUser '{USER}' }}")
    names = ",".join(
        f"(New-Object Security.Principal.SecurityIdentifier '{s}')"
        ".Translate([Security.Principal.NTAccount]).Value"
        for s in ("S-1-1-0", "S-1-5-7"))
    ps(f"if (-not (Get-SmbShare '{SHARE}' -ErrorAction SilentlyContinue)) {{ "
       f"New-SmbShare -Name '{SHARE}' -Path '{W_DIR}' -ReadAccess @({names}) }}")
    ps("if (-not (Get-NetFirewallRule -DisplayName 'CTF RPC' -ErrorAction SilentlyContinue)) { "
       "New-NetFirewallRule -DisplayName 'CTF RPC' -Direction Inbound "
       "-Protocol TCP -LocalPort 445 -RemoteAddress LocalSubnet -Action Allow }")
    print("[*] Reboot Windows to apply the changes")

def windows_cleanup():
    ps(f"Remove-SmbShare -Name '{SHARE}' -Force", False)
    ps(f"Remove-LocalUser '{USER}'", False)
    ps("Remove-NetFirewallRule -DisplayName 'CTF RPC'", False)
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

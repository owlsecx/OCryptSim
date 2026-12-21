from __future__ import annotations
from .deps import List, Path, Tuple, os

# ═══════════════════════════════════════════════════════════════════════════════
#   CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════════

VERSION        = "v1.0"
SIM_DIR_NAME   = "OCRYPTSIM_TEST"
SANDBOX_PREFIX = "ocryptsim_sandbox_"
TMP_ROOT       = Path("/tmp").resolve()
DEFAULT_DELAY  = 0.04
DEVELOPER      = "khaled.s.haddad"
WEBSITE        = "owlsec.org"

# MITRE ATT&CK mapping for detection reporting
MITRE_MAP = {
    "file_discovery":    {"technique": "T1083", "tactic": "Discovery",
                          "name": "File and Directory Discovery"},
    "encrypt_sim":       {"technique": "T1486", "tactic": "Impact",
                          "name": "Data Encrypted for Impact (Simulated)"},
    "drop_notes":        {"technique": "T1486", "tactic": "Impact",
                          "name": "Ransom Note Drop (Simulated)"},
    "network_sim":       {"technique": "T1071", "tactic": "Command and Control",
                          "name": "Application Layer Protocol (Simulated)"},
    "persistence_sim":   {"technique": "T1547", "tactic": "Persistence",
                          "name": "Boot or Logon Autostart (Logged Only)"},
    "shadow_delete_sim": {"technique": "T1490", "tactic": "Impact",
                          "name": "Inhibit System Recovery (Logged Only)"},
    "linux_persist_sim": {"technique": "T1053.003", "tactic": "Persistence",
                          "name": "Cron (Logged Only)"},
}

EXPECTED_DETECTIONS = [
    {"signal": "Mass file create/rename with ransomware extensions",
     "mitre": "T1486", "source": "EDR / FIM"},
    {"signal": "Ransom note filenames (README_FOR_DECRYPT, etc.)",
     "mitre": "T1486", "source": "EDR / FIM"},
    {"signal": "Marked simulated encrypted content (plain-text markers)",
     "mitre": "T1486", "source": "EDR content"},
    {"signal": "DNS/HTTP patterns to known-bad style C2 domains (logged)",
     "mitre": "T1071", "source": "NDR / Proxy"},
    {"signal": "vssadmin/bcdedit shadow delete command strings (logged)",
     "mitre": "T1490", "source": "EDR process"},
    {"signal": "Suspicious cron/systemd persistence strings (logged)",
     "mitre": "T1053.003", "source": "EDR / Auditd"},
]

def _is_under_tmp(path: Path) -> bool:
    try:
        path.resolve().relative_to(TMP_ROOT)
        return True
    except (ValueError, OSError):
        return False

def looks_like_real_user_path(path: Path) -> bool:
    try:
        s = str(path.resolve())
    except OSError:
        return True
    home = str(Path.home().resolve())
    if s == home or s.startswith(home + os.sep):
        return True
    for root in ("/etc", "/usr", "/var/lib", "/opt", "/boot", "/srv",
                 "/media", "/mnt", "/root"):
        if s == root or s.startswith(root + "/"):
            return True
    if "/home/" in s or "/Users/" in s:
        return True
    for marker in ("Desktop", "Documents", "Downloads", "Pictures",
                   "Music", "Videos", ".ssh", ".gnupg"):
        if marker in s and not s.startswith("/tmp"):
            return True
    return False

def is_approved_sandbox(path: Path) -> bool:
    try:
        resolved = path.expanduser().resolve()
    except OSError:
        return False
    if not _is_under_tmp(resolved) or resolved == TMP_ROOT:
        return False
    s = str(resolved)
    if SANDBOX_PREFIX in s or SIM_DIR_NAME in s:
        return True
    for parent in resolved.parents:
        if parent == TMP_ROOT:
            break
        if SANDBOX_PREFIX in parent.name or parent.name == SIM_DIR_NAME:
            return True
    return False

def create_disposable_sandbox() -> Path:
    import tempfile as _tmpmod
    path = Path(_tmpmod.mkdtemp(prefix=SANDBOX_PREFIX, dir=str(TMP_ROOT)))
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path

def refuse_if_unsafe(path: Path, label: str = "target") -> None:
    from .ui import err, nfo
    try:
        resolved = path.expanduser().resolve()
    except OSError as e:
        err(f"Cannot resolve {label}: {e}")
        raise SystemExit(2)
    if looks_like_real_user_path(resolved) and not is_approved_sandbox(resolved):
        err(f"REFUSED: {label} points at a real user/system path: {resolved}")
        nfo("OCryptSim only operates inside a disposable /tmp sandbox.")
        raise SystemExit(4)
    if not is_approved_sandbox(resolved):
        err(f"REFUSED: {label} is not an approved /tmp sandbox: {resolved}")
        nfo(f"Use /tmp/{SANDBOX_PREFIX}* only (auto-created if omitted).")
        raise SystemExit(4)


FAKE_EXTENSIONS: List[str] = [
    ".locked", ".enc", ".crypt", ".r4ns0m", ".WNCRY",
    ".CRYPTED", ".zepto", ".cerber", ".ryk", ".maze",
    ".netwalker", ".sodinokibi",
]

FAKE_FILE_TYPES: List[Tuple[str, str]] = [
    ("document",    ".docx"), ("spreadsheet", ".xlsx"),
    ("database",    ".db"),   ("photo",       ".jpg"),
    ("backup",      ".bak"),  ("source",      ".py"),
    ("config",      ".conf"), ("archive",     ".zip"),
    ("video",       ".mp4"),  ("pdf",         ".pdf"),
    ("email",       ".eml"),  ("cert",        ".pem"),
    ("wallet",      ".dat"),  ("private_key", ".key"),
    ("ssh_config",  ".pub"),  ("env_file",    ".env"),
]

C2_DOMAINS: List[str] = [
    "ransom-c2[.]onion",      "payment-gw[.]to",
    "leak-site[.]darkweb",    "decryptor[.]xyz",
    "btc-recover[.]net",      "unlock-files[.]ru",
    "key-server[.]onion",     "ransom-pay[.]su",
    "data-leak[.]onion",      "exfil-drop[.]cc",
    "credential-harvest[.]io","lockbit-panel[.]onion",
]

EXFIL_TARGETS: List[str] = [
    "/etc/passwd", "/etc/shadow", "~/.ssh/id_rsa",
    "~/.bash_history", "~/Desktop",
    "HKLM\\SAM", "HKLM\\SECURITY\\Policy\\Secrets",
    "%USERPROFILE%\\.ssh\\id_rsa",
    "%APPDATA%\\Microsoft\\Credentials",
]

SHADOW_CMDS: List[str] = [
    "vssadmin.exe delete shadows /all /quiet",
    "wbadmin delete catalog -quiet",
    "bcdedit /set {default} recoveryenabled No",
    "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
    "wmic shadowcopy delete",
    "Get-WmiObject Win32_ShadowCopy | Remove-WmiObject",
    "diskshadow /s shadow_delete.txt",
    "schtasks /delete /tn \"Windows Backup\" /f",
    "reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsDefender "
        "/v DisableAntiSpyware /t REG_DWORD /d 1 /f",
    "netsh advfirewall set allprofiles state off",
]

LINUX_PERSIST_CMDS: List[str] = [
    "crontab -l | { cat; echo '@reboot /tmp/.svc_update &'; } | crontab -",
    "echo '* * * * * /tmp/.svc_update' >> /etc/cron.d/svc_update",
    "echo 'alias sudo=/tmp/.svc_wrapper' >> ~/.bashrc",
    "cp /tmp/.svc_update /etc/init.d/svc_update && chmod +x /etc/init.d/svc_update",
    "systemctl enable /tmp/svc_update.service 2>/dev/null",
    "echo '/tmp/.svc_update' > /etc/rc.local",
    "echo 'LD_PRELOAD=/tmp/hook.so' >> /etc/environment",
    "ln -sf /tmp/.svc_update /usr/local/bin/update-checker",
    "mkdir -p ~/.config/autostart && cp /tmp/svc.desktop ~/.config/autostart/",
    "echo '[Unit]\nDescription=Update Service\n[Service]\nExecStart=/tmp/.svc\n"
        "[Install]\nWantedBy=multi-user.target' > /etc/systemd/system/svc_upd.service",
]

FAKE_MUTEX         = "Global\\OCryptSim_Mutex_2026"
FAKE_REG_KEY       = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"

# ─── Ransom Notes ─────────────────────────────────────────────────────────────
NOTE_TXT = """\
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
!!                                                               !!
!!           YOUR FILES HAVE BEEN ENCRYPTED                      !!
!!                                                               !!
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!

All important documents, photos, databases, wallets, and SSH keys
are now encrypted with RSA-4096 + AES-256-CBC.

To restore your files:
  Amount  : 5 BTC
  Address : 1FakeSimAddr1111111111111111111111111
  Contact : decrypt@ransom[.]sim
  Session : {session_id}
  Deadline: 72 hours

DO NOT rename or delete files.
DO NOT use recovery tools or contact law enforcement.
DO NOT restart your machine.

──────────────────────────────────────────────────────────────────
[SIMULATION]  No real encryption occurred.
Tool     : OCryptSim  {version}
Developer: khaled.s.haddad
Website  : owlsec.org
Purpose  : EDR/XDR/SIEM detection testing only.
──────────────────────────────────────────────────────────────────
"""

NOTE_HTML = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FILES ENCRYPTED — ACTION REQUIRED</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#0a0000;color:#ff3333;font-family:'Courier New',
     Consolas,monospace;min-height:100vh;display:flex;
     justify-content:center;align-items:flex-start;padding:40px 16px}}
.container{{max-width:720px;width:100%}}
.skull{{text-align:center;font-size:5em;margin-bottom:16px;
        animation:pulse 2s ease-in-out infinite}}
@keyframes pulse{{0%,100%{{opacity:1}}50%{{opacity:.4}}}}
h1{{color:#ff0000;text-align:center;font-size:1.8em;
    border:2px solid #ff0000;padding:14px;margin-bottom:20px;
    text-shadow:0 0 12px #ff000080}}
.counter{{background:#1a0000;border:1px solid #cc0000;padding:12px;
          text-align:center;font-size:1.2em;margin-bottom:20px;color:#ffcc00}}
table{{width:100%;border-collapse:collapse;margin-bottom:20px}}
td{{padding:9px 12px;border:1px solid #3a0000;vertical-align:top}}
td:first-child{{color:#ff9900;width:130px;white-space:nowrap}}
.addr{{background:#111;padding:10px;color:#ffcc00;
       word-break:break-all;font-size:.95em;margin-bottom:20px;
       border:1px dashed #cc6600}}
.steps{{background:#0d0000;border-left:3px solid #cc0000;
        padding:14px;margin-bottom:20px}}
.steps li{{margin-bottom:6px;padding-left:8px}}
.sim{{color:#333;font-size:.78em;border-top:1px solid #222;
      padding-top:12px;margin-top:20px;line-height:1.6}}
.sim span{{color:#555}}
</style>
</head>
<body>
<div class="container">
  <div class="skull">☠</div>
  <h1>&#x26A0; YOUR FILES ARE ENCRYPTED &#x26A0;</h1>
  <div class="counter" id="timer">Time remaining: calculating...</div>
  <table>
    <tr><td>Encryption</td><td>RSA-4096 + AES-256-CBC</td></tr>
    <tr><td>Files affected</td><td id="fc">calculating...</td></tr>
    <tr><td>Amount</td><td><b>5 BTC</b></td></tr>
    <tr><td>Session ID</td><td style="color:#ff9900">{session_id}</td></tr>
    <tr><td>Contact</td><td>decrypt@ransom[.]sim</td></tr>
    <tr><td>Deadline</td><td style="color:#ff4444">72 hours</td></tr>
  </table>
  <p style="margin-bottom:10px">Send payment to this BTC address:</p>
  <div class="addr">1FakeSimAddr1111111111111111111111111</div>
  <ol class="steps">
    <li>Send exactly <b>5 BTC</b> to the address above.</li>
    <li>Email your Session ID to <b>decrypt@ransom[.]sim</b></li>
    <li>Receive your private decryption key within 24h.</li>
  </ol>
  <div class="sim">
    <b style="color:#444">[SIMULATION]</b> — No real encryption occurred.<br>
    <span>Tool: OCryptSim {version} &nbsp;|&nbsp; Developer: khaled.s.haddad
    &nbsp;|&nbsp; owlsec.org</span><br>
    <span>Purpose: EDR / XDR / SIEM detection testing only.</span>
  </div>
</div>
<script>
var deadline = Date.now() + 72*3600*1000;
var fc = Math.floor(Math.random()*800)+200;
document.getElementById('fc').textContent = fc + ' files';
function tick(){{
  var d = Math.max(0, deadline - Date.now());
  var h = Math.floor(d/3600000);
  var m = Math.floor((d%3600000)/60000);
  var s = Math.floor((d%60000)/1000);
  document.getElementById('timer').textContent =
    'Time remaining: ' + h + 'h ' + m + 'm ' + s + 's';
  if(d > 0) setTimeout(tick, 1000);
  else document.getElementById('timer').textContent = 'DEADLINE PASSED';
}}
tick();
</script>
</body></html>"""

NOTE_FILENAMES: List[Tuple[str, str]] = [
    ("README_RECOVER.txt",        NOTE_TXT),
    ("HOW_TO_DECRYPT.html",       NOTE_HTML),
    ("_RECOVER_FILES_.txt",       NOTE_TXT),
    ("!!READ_THIS_NOW!!.txt",     NOTE_TXT),
    ("DECRYPT_INSTRUCTIONS.txt",  NOTE_TXT),
    ("FILES_ENCRYPTED.html",      NOTE_HTML),
]

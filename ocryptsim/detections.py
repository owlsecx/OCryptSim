from __future__ import annotations
from .deps import List, Tuple
from .constants import VERSION
from .ui import C, banner, clear, color, print_header

# ═══════════════════════════════════════════════════════════════════════════════
#   DETECTION REFERENCE
# ═══════════════════════════════════════════════════════════════════════════════

DETECTIONS: List[Tuple[str, List[Tuple[str, str]]]] = [
    ("FILE SYSTEM INDICATORS", [
        ("Mass file access",
         "Single process reads hundreds of files rapidly"),
        ("Rapid file renaming",
         "*.docx.locked · *.pdf.enc · *.jpg.crypt"),
        ("Suspicious file creation",
         "README_RECOVER.txt / HOW_TO_DECRYPT.html in dirs"),
        ("Sim directory",
         "OCRYPTSIM_TEST/ with many .locked files created"),
        ("Entropy spike",
         "High-entropy file content after encryption"),
    ]),
    ("NETWORK INDICATORS", [
        ("Suspicious DNS queries",
         "ransom-c2[.]onion · decryptor[.]xyz"),
        ("Unusual outbound TCP",
         "Connections to unknown IPs on :443/:8443"),
        ("Data exfiltration",
         "Large outbound transfer after file enumeration"),
        ("Tor / SOCKS5 proxy",
         ".onion DNS or SOCKS5 127.0.0.1:9050"),
        ("C2 beacon",
         "Periodic heartbeat to remote IP"),
    ]),
    ("PROCESS & REGISTRY INDICATORS", [
        ("Registry run key",
         r"HKCU\...\CurrentVersion\Run — new value"),
        ("Named mutex",
         "Global\\OCryptSim_Mutex_2026"),
        ("Scheduled task",
         "schtasks /create /ru SYSTEM /sc onlogon"),
        ("Service install",
         "sc create — unusual binary path"),
        ("WMI subscription",
         "CommandLineEventConsumer — OCryptTrigger"),
        ("Defender tamper",
         "Set-MpPreference -DisableRealtimeMonitoring $true"),
        ("Firewall disable",
         "netsh advfirewall set allprofiles state off"),
    ]),
    ("BACKUP DESTRUCTION INDICATORS", [
        ("VSS deletion",
         "vssadmin delete shadows /all /quiet"),
        ("bcdedit modification",
         "bcdedit /set {default} recoveryenabled No"),
        ("WMI shadow delete",
         "wmic shadowcopy delete"),
        ("Backup catalog",
         "wbadmin delete catalog -quiet"),
        ("DiskShadow abuse",
         "diskshadow /s shadow_delete.txt"),
    ]),
    ("LINUX PERSISTENCE INDICATORS", [
        ("Crontab injection",
         "@reboot entry added via crontab -l | crontab -"),
        ("Bashrc/profile hook",
         "alias sudo=wrapper or malicious function"),
        ("Systemd unit drop",
         "New .service file in /etc/systemd/system/"),
        ("rc.local persistence",
         "Binary path appended to /etc/rc.local"),
        ("LD_PRELOAD hook",
         "Library path injected via /etc/environment"),
        ("Autostart entry",
         ".desktop file in ~/.config/autostart/"),
    ]),
]

def show_detections() -> None:
    clear(); banner()
    print_header("Expected Detections — What Your EDR/XDR/SIEM Should Alert On")
    print()
    for hdr, items in DETECTIONS:
        print()
        print("  " + color("╔══ ", C.CYAN) +
              color(hdr, C.YELLOW + C.BOLD))
        for item, desc in items:
            print("  " + color("║  ▶ ", C.CYAN) +
                  color(item.ljust(30), C.WHITE) +
                  color(desc[:45], C.DIM))
    print()
    print("  " + color("╚══ ", C.CYAN) +
          color(f"owlsec.org  —  khaled.s.haddad  —  OCryptSim {VERSION}", C.DIM))

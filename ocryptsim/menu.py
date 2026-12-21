from __future__ import annotations
from .deps import sys
from .config import _CFG
from .constants import VERSION
from .detections import show_detections
from .modules import module_cleanup, module_detections, module_discovery, module_drop_notes, module_encrypt_sim, module_full_chain, module_linux_persist, module_mitre_export, module_network_sim, module_persistence_sim, module_settings, module_shadow_sim
from .ui import C, banner, clear, color, err, now_str, pause, show_help

# ═══════════════════════════════════════════════════════════════════════════════
#   MAIN MENU
# ═══════════════════════════════════════════════════════════════════════════════

def main_menu() -> None:
    while True:
        clear()
        banner()
        print(color("  " + now_str(), C.DIM))

        cfg = _CFG
        print("  " + color("Target : ", C.DIM) +
              color(str(cfg.target_dir)[:65], C.YELLOW))
        print("  " + color("Speed  : ", C.DIM) +
              color(cfg.speed, C.GREEN))
        print()

        # Safety reminder + mode
        mode = "EXECUTE" if cfg.writes_enabled else "DRY-RUN"
        mclr = C.RED if cfg.writes_enabled else C.GREEN
        print("  " + color(f"[{mode}]", mclr + C.BOLD) + "  " +
              color(str(cfg.target_dir or "/tmp/ocryptsim_sandbox_*")[:48], C.YELLOW))
        print("  " + color("⚠", C.RED + C.BOLD) + "  " +
              color("AUTHORISED DETECTION TESTING ONLY — "
                    "/tmp sandbox · dry-run default · no real encryption.", C.DIM))
        print()

        items = [
            ("1", "File Discovery      ",
             "Enumerate + stat + hash files (recon)", C.GREEN),
            ("2", "Encryption Sim      ",
             f"Create {cfg.file_count} fake .locked files", C.YELLOW),
            ("3", "Ransom Note Drop    ",
             "Drop HTML + TXT ransom notes", C.ORANGE),
            ("4", "C2 / Network Sim    ",
             "DNS + exfil + Tor (logged, no real traffic)", C.MAGENTA),
            ("5", "Persistence Sim     ",
             "Registry + mutex + schtask (logged)", C.CYAN),
            ("6", "Shadow Delete Sim   ",
             "vssadmin/bcdedit commands (logged)", C.RED),
            ("7", "Linux Persist Sim   ",
             "cron/systemd/bashrc (logged)", C.GREEN),
            ("8", "Full Chain          ",
             "All 7 modules in sequence", C.RED + C.BOLD),
            ("9", "Cleanup             ",
             "Remove all simulation artifacts", C.BLUE),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) +
                  color("─ " + desc, C.DIM))
        print()
        print(color("  [D]", C.CYAN)    +
              color("  Detections   ", C.WHITE) +
              color("─ Expected EDR/XDR/SIEM alert reference", C.DIM))
        print(color("  [S]", C.DIM)     +
              color("  Settings     ", C.WHITE) +
              color("─ Target dir, file count, speed, output", C.DIM))
        print(color("  [D]", C.CYAN)   +
              color("  Detections   ", C.WHITE) +
              color("─ Expected EDR/SIEM signals + MITRE", C.DIM))
        print(color("  [M]", C.CYAN)   +
              color("  MITRE Export ", C.WHITE) +
              color("─ JSON/CSV technique coverage", C.DIM))
        print(color("  [H]", C.YELLOW)  +
              color("  Help         ", C.WHITE) +
              color("─ Modules, detections, CLI flags, safety", C.DIM))
        print(color("  [0]", C.RED)     + color("  Exit", C.WHITE))
        print()
        print(color("─" * 72, C.CYAN))

        try:
            choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(
                f"\n  [✔] Goodbye — owlsec.org  🦉  "
                f"[OCryptSim {VERSION}]\n", C.GREEN))
            sys.exit(0)

        dispatch = {
            "0": lambda: (print(color(
                f"\n  [✔] Goodbye — owlsec.org  🦉  "
                f"[OCryptSim {VERSION}]\n", C.GREEN)),
                sys.exit(0)),
            "H": lambda: (clear(), banner(), show_help(), pause()),
            "D": lambda: (show_detections(), pause()),
            "S": lambda: (module_settings(), pause()),
            "1": lambda: (module_discovery(),       pause()),
            "2": lambda: (module_encrypt_sim(),     pause()),
            "3": lambda: (module_drop_notes(),      pause()),
            "4": lambda: (module_network_sim(),     pause()),
            "5": lambda: (module_persistence_sim(), pause()),
            "6": lambda: (module_shadow_sim(),      pause()),
            "7": lambda: (module_linux_persist(),   pause()),
            "8": lambda: (module_full_chain(),      pause()),
            "9": lambda: (module_cleanup(),         pause()),
            "D": lambda: (module_detections(),      pause()),
            "M": lambda: (module_mitre_export(),    pause()),
        }
        action = dispatch.get(choice)
        if action:
            action()
        else:
            err(f"Invalid option: {choice!r}")
            pause()

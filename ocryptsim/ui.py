from __future__ import annotations
from .deps import Optional, datetime, hashlib, logging, os, platform, random, string, sys
from .constants import VERSION

# ─── TERMINAL CAPABILITY DETECTION ───────────────────────────────────────────
def _supports_color() -> bool:
    """Detect if terminal supports ANSI colors."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes
            kernel = ctypes.windll.kernel32  # type: ignore
            kernel.SetConsoleMode(kernel.GetStdHandle(-11), 7)
            return True
        except Exception:
            return False
    return True

_COLOR_ENABLED = _supports_color()

# ─── COLORS ──────────────────────────────────────────────────────────────────
class C:
    RED     = "\033[91m"     if _COLOR_ENABLED else ""
    GREEN   = "\033[92m"     if _COLOR_ENABLED else ""
    YELLOW  = "\033[93m"     if _COLOR_ENABLED else ""
    CYAN    = "\033[96m"     if _COLOR_ENABLED else ""
    WHITE   = "\033[97m"     if _COLOR_ENABLED else ""
    BOLD    = "\033[1m"      if _COLOR_ENABLED else ""
    RESET   = "\033[0m"      if _COLOR_ENABLED else ""
    MAGENTA = "\033[95m"     if _COLOR_ENABLED else ""
    BLUE    = "\033[94m"     if _COLOR_ENABLED else ""
    DIM     = "\033[2m"      if _COLOR_ENABLED else ""
    ORANGE  = "\033[38;5;208m" if _COLOR_ENABLED else ""
    ITALIC  = "\033[3m"      if _COLOR_ENABLED else ""

def color(text: object, clr: str) -> str:
    if not _COLOR_ENABLED:
        return str(text)
    return clr + str(text) + C.RESET


# ─── LOGGING SETUP ───────────────────────────────────────────────────────────
class _SimFormatter(logging.Formatter):
    LEVEL_COLORS = {
        logging.DEBUG:    C.DIM,
        logging.INFO:     C.CYAN,
        logging.WARNING:  C.YELLOW,
        logging.ERROR:    C.RED,
        logging.CRITICAL: C.RED + C.BOLD,
    }
    def format(self, record: logging.LogRecord) -> str:
        clr = self.LEVEL_COLORS.get(record.levelno, C.WHITE)
        ts  = datetime.fromtimestamp(record.created).strftime("%H:%M:%S")
        return (f"  {color(f'[{ts}]', C.DIM)}  "
                f"{color(record.levelname[:4].ljust(4), clr)}  "
                f"{record.getMessage()}")

def _build_logger(name: str = "ocryptsim",
                  log_file: Optional[str] = None) -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    logger.setLevel(logging.DEBUG)
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.DEBUG)
    ch.setFormatter(_SimFormatter())
    logger.addHandler(ch)
    if log_file:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter(
            "%(asctime)s  %(levelname)-8s  %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"))
        logger.addHandler(fh)
    logger.propagate = False
    return logger

log = _build_logger()


# ─── BANNER ──────────────────────────────────────────────────────────────────
_BANNER_ART = r"""
  ██████╗  ██████╗██████╗ ██╗   ██╗██████╗ ████████╗███████╗██╗███╗   ███╗
 ██╔═══██╗██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝██╔════╝██║████╗ ████║
 ██║   ██║██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   ███████╗██║██╔████╔██║
 ██║   ██║██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ╚════██║██║██║╚██╔╝██║
 ╚██████╔╝╚██████╗██║  ██║   ██║   ██║        ██║   ███████║██║██║ ╚═╝ ██║
  ╚═════╝  ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝   ╚══════╝╚═╝╚═╝     ╚═╝
"""

def banner() -> None:
    print(color(_BANNER_ART, C.RED))
    print(color(f"        Ransomware Behavior Simulator  {VERSION}", C.MAGENTA + C.BOLD))
    print(color("        Dry-run default · /tmp sandbox only · EDR/XDR/SIEM Detection Testing", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM) + color("owlsec.org", C.CYAN) +
          color("   |   Platform : ", C.DIM) + color(platform.system(), C.YELLOW))
    print(color("─" * 72, C.CYAN))
    print()


# ─── HELP ────────────────────────────────────────────────────────────────────
def show_help() -> None:
    W = 70
    _box_top(W)
    _box_row("  OCryptSim v1.0 — Help & Usage", W, C.BOLD + C.WHITE)
    _box_sep(W)
    sections = [
        ("DESCRIPTION", [
            "Safe ransomware chain emulation for authorised security testing.",
            "NO real encryption. NO real destructive commands executed.",
            "All artifacts contained in OCRYPTSIM_TEST/ sub-directory.",
        ]),
        ("MODULES", [
            "[1] File Discovery     — enumerate, stat, hash (recon phase)",
            "[2] Encryption Sim     — fake .locked/.enc/.crypt files",
            "[3] Ransom Note Drop   — HTML + TXT notes across target dirs",
            "[4] C2 / Network Sim   — DNS + exfil + Tor indicators (logged)",
            "[5] Persistence Sim    — registry + mutex + schtask (logged)",
            "[6] Shadow Delete Sim  — vssadmin/bcdedit (log only, safe)",
            "[7] Linux Persist Sim  — cron/systemd/bashrc (logged only)",
            "[8] Full Chain         — all 7 modules in sequence",
            "[9] Cleanup            — remove all simulation artifacts",
        ]),
        ("CLI FLAGS", [
            "--target DIR       Override target directory",
            "--count N          Number of simulated encrypted files",
            "--no-color         Disable ANSI color output",
            "--log-file FILE    Write log to file in addition to stdout",
            "--report-dir DIR   Directory for JSON / CSV reports",
            "--auto-cleanup     Cleanup artifacts after full chain",
            "--quiet            Suppress non-essential output",
            "--module N         Run a single module and exit (non-interactive)",
        ]),
        ("EXPECTED DETECTIONS", [
            color("File System : ", C.YELLOW) +
                "mass access, .locked renames, notes",
            color("Network     : ", C.CYAN) +
                "C2 DNS, outbound :443, exfil, Tor",
            color("Process     : ", C.ORANGE) +
                "registry run keys, mutex, schtask",
            color("Backup      : ", C.RED) +
                "vssadmin, bcdedit, wmic shadow",
            color("Linux       : ", C.GREEN) +
                "cron, systemd units, bashrc hooks",
        ]),
        ("SAFETY GUARANTEES", [
            "All .locked files contain plain-text simulation markers only",
            "Shadow/registry/cron commands written to log files — not run",
            "No network connections — DNS/TCP purely simulated in memory",
            "Every artifact tracks a SHA-256 checksum for audit",
            "Interrupt (Ctrl-C) safely aborts any running module",
        ]),
    ]
    import re as _re
    for title, lines in sections:
        hline = f"  ┌─ {title}"
        _box_row(hline, W, C.YELLOW)
        for line in lines:
            raw  = _re.sub(r'\033\[[0-9;]*m', '', line)
            body = f"  │  {raw}"
            pad  = W - len(body)
            print(color("║", C.CYAN) + "  │  " + line + " " * max(pad, 0) +
                  color("║", C.CYAN))
        _box_row("", W)
    _box_bot(W)
    print()


def _box_top(w: int) -> None:
    print(color("╔" + "═" * w + "╗", C.CYAN))

def _box_bot(w: int) -> None:
    print(color("╚" + "═" * w + "╝", C.CYAN))

def _box_sep(w: int) -> None:
    print(color("╠" + "═" * w + "╣", C.CYAN))

def _box_row(text: str, w: int, clr: str = C.WHITE) -> None:
    import re as _re
    raw = _re.sub(r'\033\[[0-9;]*m', '', text)
    pad = w - len(raw)
    print(color("║", C.CYAN) + color(text, clr) + " " * max(pad, 0) +
          color("║", C.CYAN))


# ─── UI HELPERS ──────────────────────────────────────────────────────────────
_QUIET = False

def set_quiet(q: bool) -> None:
    global _QUIET
    _QUIET = q

def clear() -> None:
    os.system("cls" if os.name == "nt" else "clear")

def pause() -> None:
    input(color("\n  [↩] Press Enter to continue...", C.YELLOW))

def print_header(title: str) -> None:
    print()
    print(color("─" * 72, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * 72, C.CYAN))

def section(title: str) -> None:
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))

def row(key: str, val: object, width: int = 24, val_color: str = "") -> None:
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))

def ok(msg: str) -> None:
    if not _QUIET:
        print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))

def err(msg: str) -> None:
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))

def warn(msg: str) -> None:
    if not _QUIET:
        print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))

def nfo(msg: str) -> None:
    if not _QUIET:
        print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))

def sim(msg: str) -> None:
    if not _QUIET:
        print("  " + color("[SIM]", C.MAGENTA) + "  " + color(msg, C.WHITE))

def progress_bar(current: int, total: int, width: int = 40,
                 label: str = "") -> None:
    if _QUIET or total == 0:
        return
    pct  = current / total
    done = int(pct * width)
    bar  = color("█" * done, C.GREEN) + color("░" * (width - done), C.DIM)
    pstr = f"{pct * 100:5.1f}%"
    sys.stdout.write(
        f"\r  {color('[PROG]', C.CYAN)}  [{bar}] "
        f"{color(pstr, C.YELLOW)}  {label[:20]:<20}"
    )
    sys.stdout.flush()
    if current >= total:
        print()

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    val  = input(color("  [»] ", C.YELLOW) +
                 color(f"{label}{hint}: ", C.WHITE)).strip()
    return val if val else default

def _prompt_int(label: str, default: int,
                lo: int = 1, hi: int = 9999) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default

def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    raw = input(color("  [»] ", C.YELLOW) +
                color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")

def _rnd_hex(n: int = 32) -> str:
    return "".join(random.choices("0123456789abcdef", k=n))

def _rnd_str(n: int = 512) -> str:
    chars = string.ascii_letters + string.digits + "!@#$%^&*()"
    return "".join(random.choices(chars, k=n))

def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()

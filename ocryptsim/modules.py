from __future__ import annotations
from .deps import Optional, Path, time
from .config import _CFG
from .constants import C2_DOMAINS, EXFIL_TARGETS, NOTE_FILENAMES, SIM_DIR_NAME, is_approved_sandbox, refuse_if_unsafe
from .engine import SimEngine
from .ui import C, _build_logger, _prompt, _prompt_bool, _prompt_int, banner, clear, color, nfo, ok, print_header, row, section, warn

# ═══════════════════════════════════════════════════════════════════════════════
#   INTERACTIVE MODULE WRAPPERS
# ═══════════════════════════════════════════════════════════════════════════════

def _require_confirm(module: str) -> bool:
    print()
    warn(f"About to run: {module}")
    warn("Simulation artifacts will be created on disk.")
    return _prompt_bool("Proceed?", True)

def _get_engine() -> Optional[SimEngine]:
    cfg = _CFG
    if cfg.target_dir and not is_approved_sandbox(Path(cfg.target_dir)):
        try:
            refuse_if_unsafe(Path(cfg.target_dir), "sandbox")
        except SystemExit:
            return None
    return SimEngine(cfg)

def _post(engine: SimEngine, module_name: str) -> None:
    if _CFG.save_report:
        engine.save_report()

def module_discovery() -> None:
    clear(); banner()
    print_header("Module 1 — File Discovery")
    cfg = _CFG
    print()
    row("Target",  cfg.target_dir)
    row("Limit",   cfg.disc_limit)
    if not _require_confirm("File Discovery"):
        return
    engine = _get_engine()
    if not engine: return
    found = engine.file_discovery(cfg.disc_limit)
    print()
    row("Files found", found, val_color=C.GREEN)
    _post(engine, "discovery")

def module_encrypt_sim() -> None:
    clear(); banner()
    print_header("Module 2 — Encryption Simulation")
    cfg = _CFG
    print()
    row("Target",     cfg.target_dir)
    row("File count", cfg.file_count)
    row("Extensions", ", ".join(cfg.extensions[:4]) + "…")
    row("Sim dir",    f"{SIM_DIR_NAME}/")
    if not _require_confirm("Encryption Simulation"):
        return
    engine = _get_engine()
    if not engine: return
    created = engine.encrypt_sim(cfg.file_count, cfg.extensions)
    print()
    row("Files created", created, val_color=C.YELLOW)
    _post(engine, "encrypt_sim")

def module_drop_notes() -> None:
    clear(); banner()
    print_header("Module 3 — Ransom Note Drop")
    cfg = _CFG
    print()
    row("Target", cfg.target_dir)
    row("Notes",  len(NOTE_FILENAMES))
    if not _require_confirm("Ransom Note Drop"):
        return
    engine = _get_engine()
    if not engine: return
    dropped = engine.drop_notes()
    print()
    row("Notes dropped", dropped, val_color=C.ORANGE)
    _post(engine, "drop_notes")

def module_network_sim() -> None:
    clear(); banner()
    print_header("Module 4 — C2 / Network Simulation")
    print()
    nfo("No real network connections — simulation only")
    row("C2 domains",   len(C2_DOMAINS))
    row("Exfil targets", len(EXFIL_TARGETS))
    if not _require_confirm("Network Simulation"):
        return
    engine = _get_engine()
    if not engine: return
    engine.network_sim()
    _post(engine, "network_sim")

def module_persistence_sim() -> None:
    clear(); banner()
    print_header("Module 5 — Persistence Simulation")
    print()
    nfo("Registry/task/mutex commands logged — NOT executed")
    if not _require_confirm("Persistence Simulation"):
        return
    engine = _get_engine()
    if not engine: return
    engine.persistence_sim()
    _post(engine, "persistence_sim")

def module_shadow_sim() -> None:
    clear(); banner()
    print_header("Module 6 — Shadow Delete Simulation")
    print()
    nfo("VSS/bcdedit commands logged — NOT executed")
    if not _require_confirm("Shadow Delete Simulation"):
        return
    engine = _get_engine()
    if not engine: return
    engine.shadow_delete_sim()
    _post(engine, "shadow_sim")

def module_linux_persist() -> None:
    clear(); banner()
    print_header("Module 7 — Linux Persistence Simulation")
    print()
    nfo("cron/systemd/bashrc commands logged — NOT executed")
    if not _require_confirm("Linux Persistence Simulation"):
        return
    engine = _get_engine()
    if not engine: return
    engine.linux_persist_sim()
    _post(engine, "linux_persist")

def module_full_chain() -> None:
    clear(); banner()
    print_header("Module 8 — Full Ransomware Chain")
    cfg = _CFG
    print()
    section("Chain Configuration")
    row("Target dir",   cfg.target_dir)
    row("File count",   cfg.file_count)
    row("Disc limit",   cfg.disc_limit)
    row("Extensions",   ", ".join(cfg.extensions[:3]) + "…")
    row("Speed",        cfg.speed)
    row("Auto-cleanup", cfg.auto_cleanup)
    print()
    warn("This will run ALL 7 modules in sequence.")
    warn("Simulation artifacts will be created on disk.")
    if not _prompt_bool("Run full chain?", False):
        return

    engine = _get_engine()
    if not engine: return

    t0      = time.time()
    report  = engine.full_chain()
    elapsed = time.time() - t0

    print()
    print(color("  ══ FULL CHAIN COMPLETE ══", C.CYAN + C.BOLD))
    nfo("Check your EDR/XDR/SIEM for alerts!")
    print()
    section("Summary")
    stats = report.get("stats", {})
    row("Duration",      f"{elapsed:.1f}s")
    row("Discovered",    stats.get("discovered",       "—"))
    row("Encrypted",     stats.get("encrypted",        "—"), val_color=C.YELLOW)
    row("Notes",         stats.get("notes",            "—"), val_color=C.ORANGE)
    row("C2 domains",    stats.get("c2_domains",       "—"), val_color=C.MAGENTA)
    row("Exfil KB",      stats.get("exfil_kb",         "—"), val_color=C.RED)
    row("Shadow cmds",   stats.get("shadow_cmds",      "—"), val_color=C.RED)
    row("Persist indic", stats.get("persist_indicators","—"),val_color=C.CYAN)
    row("Linux persist", stats.get("linux_persist",    "—"), val_color=C.GREEN)
    row("Artifacts",     len(report.get("artifacts",  [])))

    if cfg.auto_cleanup:
        print()
        nfo("Auto-cleanup running…")
        engine.cleanup()

    _post(engine, "full_chain")


def module_detections() -> None:
    print_header("Expected Detections (Purple Team Checklist)")
    engine = _get_engine()
    if not engine:
        return
    engine.build_detection_report()
    if _CFG.save_report:
        engine.save_report()


def module_mitre_export() -> None:
    print_header("MITRE ATT&CK Coverage Export")
    engine = _get_engine()
    if not engine:
        return
    engine.export_mitre()


def module_cleanup() -> None:
    clear(); banner()
    print_header("Module 9 — Cleanup")
    cfg = _CFG
    print()
    row("Target",  cfg.target_dir)
    row("Sim dir", f"{SIM_DIR_NAME}/")
    row("Notes",   len(NOTE_FILENAMES))
    print()
    if not _prompt_bool("Remove all simulation artifacts?", True):
        return
    engine = _get_engine()
    if not engine: return
    removed = engine.cleanup()
    print()
    row("Items removed", removed, val_color=C.GREEN)

def module_settings() -> None:
    clear(); banner()
    print_header("Settings")
    cfg = _CFG
    print()
    section("Simulation")
    row("Target directory",  cfg.target_dir)
    row("File count",        cfg.file_count)
    row("Discovery limit",   cfg.disc_limit)
    row("File delay (s)",    cfg.delay)
    row("Speed profile",     cfg.speed)
    row("Auto-cleanup",      cfg.auto_cleanup)

    section("Extensions")
    for i, ext in enumerate(cfg.extensions):
        row(f"  [{i+1}]", ext, val_color=C.YELLOW)

    section("Output")
    row("Output dir",   cfg.output_dir)
    row("Save JSON",    cfg.save_report)
    row("Save CSV",     cfg.save_csv)
    row("Log file",     cfg.log_file or "(none)")

    print()
    if not _prompt_bool("Edit settings?"):
        return

    section("Simulation")
    new_target = _prompt("Sandbox directory (blank=auto /tmp)", cfg.target_dir or "")
    if not new_target:
        cfg.target_dir = ""
        ok("Sandbox will be auto-created under /tmp on next run.")
    else:
        try:
            refuse_if_unsafe(Path(new_target), "sandbox")
            cfg.target_dir = str(Path(new_target).expanduser().resolve())
        except SystemExit:
            warn(f"Path refused — keeping: {cfg.target_dir or '(auto)'}")
    if _prompt_bool("Enable EXECUTE mode (write sandbox artifacts)?", False):
        confirm = input(color("  [»] Type EXECUTE to enable writes: ", C.RED)).strip()
        if confirm == "EXECUTE":
            cfg.execute = True
            cfg.dry_run = False
            warn("EXECUTE mode ON — writes limited to /tmp sandbox only.")
        else:
            cfg.execute = False
            cfg.dry_run = True
            ok("Staying in DRY-RUN mode.")
    else:
        cfg.execute = False
        cfg.dry_run = True

    cfg.file_count   = _prompt_int("File count",       cfg.file_count,  1, 500)
    cfg.disc_limit   = _prompt_int("Discovery limit",  cfg.disc_limit,  10, 50000)
    cfg.delay        = float(_prompt("Step delay (s)", str(cfg.delay)))
    speeds = ["slow","normal","fast","turbo"]
    sp = _prompt(f"Speed ({'/'.join(speeds)})", cfg.speed).lower()
    cfg.speed = sp if sp in speeds else cfg.speed
    cfg.auto_cleanup = _prompt_bool("Auto-cleanup after full chain?", cfg.auto_cleanup)

    section("Output")
    cfg.output_dir  = _prompt("Output directory",  cfg.output_dir)
    cfg.save_report = _prompt_bool("Save JSON report?", cfg.save_report)
    cfg.save_csv    = _prompt_bool("Save CSV report?",  cfg.save_csv)
    lf = _prompt("Log file (leave blank to skip)", cfg.log_file)
    if lf:
        cfg.log_file = lf
        _build_logger(log_file=lf)

    if _prompt_bool("Save config to file?", False):
        cfg.save()
    print()
    ok("Settings updated.")

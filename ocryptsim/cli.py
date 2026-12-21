from __future__ import annotations
from .deps import Callable, Dict, Path, argparse, sys, traceback
from .config import OCryptSimConfig, _CFG
from .constants import VERSION, refuse_if_unsafe
from .engine import SimEngine
from .ui import C, _build_logger, banner, err, ok, print_header, set_quiet

# ═══════════════════════════════════════════════════════════════════════════════
#   CLI — NON-INTERACTIVE MODE
# ═══════════════════════════════════════════════════════════════════════════════

def _build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OCryptSim",
        description=f"OCryptSim {VERSION} — Sandboxed ransomware behavior simulator "
                     "(dry-run default, /tmp sandbox only)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modules:
  1  file_discovery      5  persistence_sim
  2  encrypt_sim         6  shadow_delete_sim
  3  drop_notes          7  linux_persist_sim
  4  network_sim         8  full_chain
                         9  cleanup

Examples:
  OCryptSim --help
  OCryptSim --module 8
  OCryptSim --module 2 --execute --count 10
  OCryptSim --detections
  OCryptSim --mitre-export /tmp/ocryptsim_mitre.json
        """)
    p.add_argument("--target",      metavar="DIR",
                   help="Approved /tmp sandbox only (auto-created if omitted)")
    p.add_argument("--count",       metavar="N",    type=int, help="File count (max 200)")
    p.add_argument("--module",      metavar="N",    type=int,
                   choices=range(1, 10), help="Run single module (1-9) and exit")
    p.add_argument("--speed",       metavar="S",
                   choices=["slow","normal","fast","turbo"], default="normal")
    p.add_argument("--no-color",    action="store_true", help="Disable ANSI color")
    p.add_argument("--quiet",       action="store_true", help="Suppress output")
    p.add_argument("--log-file",    metavar="FILE", help="Log file (must be under /tmp)")
    p.add_argument("--report-dir",  metavar="DIR",  help="Report dir under sandbox")
    p.add_argument("--auto-cleanup",action="store_true",
                   help="Cleanup after full chain")
    p.add_argument("--dry-run",     action="store_true",
                   help="Force dry-run/monitor mode (default unless --execute)")
    p.add_argument("--execute",     action="store_true",
                   help="Allow writing reversible artifacts inside /tmp sandbox")
    p.add_argument("--detections",  action="store_true",
                   help="Print expected detection checklist and exit")
    p.add_argument("--mitre-export", metavar="FILE",
                   help="Export MITRE coverage JSON (+CSV) and exit")
    p.add_argument("--save-config", metavar="FILE",
                   help="Save resulting config to JSON file")
    p.add_argument("--load-config", metavar="FILE",
                   help="Load config from JSON file")
    p.add_argument("--version", action="version",
                   version=f"OCryptSim {VERSION} — owlsec.org")
    return p


def run_cli(args: argparse.Namespace) -> None:
    global _COLOR_ENABLED
    cfg = _CFG

    if args.load_config:
        try:
            loaded = OCryptSimConfig.load(args.load_config)
            cfg.__dict__.update(loaded.__dict__)
            ok(f"Config loaded from {args.load_config}")
        except Exception as e:
            err(f"Could not load config: {e}")

    if args.no_color:
        _COLOR_ENABLED = False
        for attr in vars(C):
            if not attr.startswith("_"):
                setattr(C, attr, "")

    if args.quiet:
        set_quiet(True)
        cfg.quiet = True

    # Safety mode: dry-run unless --execute
    if getattr(args, "execute", False):
        cfg.execute = True
        cfg.dry_run = False
    else:
        cfg.execute = False
        cfg.dry_run = True
    if getattr(args, "dry_run", False):
        cfg.execute = False
        cfg.dry_run = True

    if args.target:
        refuse_if_unsafe(Path(args.target), "--target")
        cfg.target_dir = str(Path(args.target).expanduser().resolve())

    if args.count:
        cfg.file_count = max(1, min(args.count, 200))

    if args.speed:
        cfg.speed = args.speed

    if args.report_dir:
        cfg.output_dir  = args.report_dir
        cfg.save_report = True

    if args.log_file:
        cfg.log_file = args.log_file
        _build_logger(log_file=args.log_file)

    if args.auto_cleanup:
        cfg.auto_cleanup = True

    if args.save_config:
        cfg.save(args.save_config)

    if getattr(args, "detections", False):
        banner()
        engine = SimEngine(cfg)
        engine.build_detection_report()
        if cfg.save_report:
            engine.save_report()
        sys.exit(0)

    if getattr(args, "mitre_export", None):
        banner()
        engine = SimEngine(cfg)
        engine.export_mitre(args.mitre_export)
        sys.exit(0)

    if args.module is None:
        return  # fall through to interactive menu

    banner()
    engine = SimEngine(cfg)

    module_map: Dict[int, Callable] = {
        1: lambda: engine.file_discovery(cfg.disc_limit),
        2: lambda: engine.encrypt_sim(cfg.file_count, cfg.extensions),
        3: engine.drop_notes,
        4: engine.network_sim,
        5: engine.persistence_sim,
        6: engine.shadow_delete_sim,
        7: engine.linux_persist_sim,
        8: engine.full_chain,
        9: engine.cleanup,
    }
    fn = module_map.get(args.module)
    if fn:
        print_header(f"Module {args.module} — non-interactive")
        try:
            fn()
        except Exception as e:
            err(f"Module {args.module} failed: {e}")
            traceback.print_exc()
            sys.exit(1)
        if cfg.save_report and args.module != 9:
            engine.save_report()
        if cfg.auto_cleanup and args.module == 8:
            engine.cleanup()
    else:
        err(f"Unknown module: {args.module}")
        sys.exit(1)

    sys.exit(0)

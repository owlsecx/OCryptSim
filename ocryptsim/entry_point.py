from __future__ import annotations
from .deps import signal, sys, traceback
from .cli import _build_argparser, run_cli
from .constants import VERSION
from .menu import main_menu
from .ui import C, _QUIET, color

# ═══════════════════════════════════════════════════════════════════════════════
#   ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

def _sigint_handler(sig: int, frame: object) -> None:
    print(color("\n\n  [!]", C.ORANGE) +
          color(f" Interrupted — owlsec.org  🦉  [OCryptSim {VERSION}]\n",
                C.YELLOW))
    sys.exit(0)

def main() -> None:
    signal.signal(signal.SIGINT, _sigint_handler)
    try:
        signal.signal(signal.SIGTERM, _sigint_handler)
    except (AttributeError, OSError):
        pass

    parser = _build_argparser()
    args   = parser.parse_args()

    run_cli(args)   # may sys.exit if --module was given

    try:
        main_menu()
    except KeyboardInterrupt:
        print(color(f"\n\n  [✔] Terminated — owlsec.org  🦉  "
                    f"[OCryptSim {VERSION}]\n", C.YELLOW))
    except SystemExit:
        pass
    except EOFError:
        print(color(
            f"\n\n  [✔] Goodbye — owlsec.org  🦉  "
            f"[OCryptSim {VERSION}]\n", C.GREEN))
        sys.exit(0)
    except Exception as e:
        print(color(f"\n  [✘] Fatal error: {e}", C.RED))
        if not _QUIET:
            traceback.print_exc()
        sys.exit(1)

from __future__ import annotations
from .deps import List, asdict, dataclass, field, json
from .constants import DEFAULT_DELAY, FAKE_EXTENSIONS
from .ui import ok

# ═══════════════════════════════════════════════════════════════════════════════
#   CONFIG  (dataclass — serialisable)
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class OCryptSimConfig:
    # Empty => engine creates disposable /tmp/ocryptsim_sandbox_* (SAFE DEFAULT)
    target_dir:   str        = ""
    file_count:   int        = 25
    disc_limit:   int        = 200
    extensions:   List[str]  = field(default_factory=lambda: list(FAKE_EXTENSIONS))
    delay:        float      = DEFAULT_DELAY
    output_dir:   str        = ""  # set under sandbox/reports
    save_report:  bool       = True
    save_csv:     bool       = True
    auto_cleanup: bool       = True   # safer default
    log_file:     str        = ""
    quiet:        bool       = False
    speed:        str        = "normal"   # slow | normal | fast | turbo
    dry_run:      bool       = True       # SAFE DEFAULT: monitor only
    execute:      bool       = False      # must opt-in to write sandbox artifacts

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "OCryptSimConfig":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})

    def save(self, path: str = "ocryptsim_config.json") -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)
        ok(f"Config saved → {path}")

    @classmethod
    def load(cls, path: str = "ocryptsim_config.json") -> "OCryptSimConfig":
        with open(path, encoding="utf-8") as f:
            return cls.from_dict(json.load(f))

    @property
    def step_delay(self) -> float:
        return {"slow": 0.15, "normal": self.delay,
                "fast": 0.01, "turbo": 0.0}.get(self.speed, self.delay)

    @property
    def writes_enabled(self) -> bool:
        return bool(getattr(self, "execute", False)) and not bool(getattr(self, "dry_run", True))


_CFG = OCryptSimConfig()

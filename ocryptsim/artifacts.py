from __future__ import annotations
from .deps import List, asdict, dataclass, field, hashlib, os, threading
from .ui import now_str

# ═══════════════════════════════════════════════════════════════════════════════
#   ARTIFACT REGISTRY
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class Artifact:
    path:     str
    kind:     str        # file | dir | log
    module:   str
    created:  str        = field(default_factory=now_str)
    checksum: str        = ""

    def to_dict(self) -> dict:
        return asdict(self)


class ArtifactRegistry:
    def __init__(self) -> None:
        self._items: List[Artifact] = []
        self._lock  = threading.Lock()

    def add(self, path: str, kind: str, module: str) -> Artifact:
        chk = ""
        if kind == "file" and os.path.isfile(path):
            try:
                with open(path, "rb") as f:
                    chk = hashlib.sha256(f.read()).hexdigest()[:16]
            except Exception:
                pass
        art = Artifact(path=path, kind=kind, module=module, checksum=chk)
        with self._lock:
            self._items.append(art)
        return art

    def all(self) -> List[Artifact]:
        with self._lock:
            return list(self._items)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def as_dicts(self) -> List[dict]:
        return [a.to_dict() for a in self.all()]

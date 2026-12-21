from __future__ import annotations
from .deps import Callable, Dict, List, Optional, Path, Tuple, csv, datetime, hashlib, json, os, platform, random, shutil, socket, threading, time, traceback
from .artifacts import ArtifactRegistry
from .config import OCryptSimConfig
from .constants import C2_DOMAINS, EXFIL_TARGETS, EXPECTED_DETECTIONS, FAKE_EXTENSIONS, FAKE_FILE_TYPES, FAKE_MUTEX, FAKE_REG_KEY, LINUX_PERSIST_CMDS, MITRE_MAP, NOTE_FILENAMES, SHADOW_CMDS, SIM_DIR_NAME, TMP_ROOT, VERSION, _is_under_tmp, create_disposable_sandbox, is_approved_sandbox, refuse_if_unsafe
from .ui import C, _QUIET, _rnd_hex, _rnd_str, _sha256_text, color, err, nfo, now_str, ok, progress_bar, row, section, ts_compact, warn

# ═══════════════════════════════════════════════════════════════════════════════
#   SIMULATION ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class SimEngine:
    """Core simulation engine — all modules are methods here."""

    def __init__(self, cfg: OCryptSimConfig) -> None:
        self.cfg        = cfg
        # SAFE: auto-create disposable /tmp sandbox; refuse real paths
        if not cfg.target_dir or not is_approved_sandbox(Path(cfg.target_dir)):
            if cfg.target_dir:
                refuse_if_unsafe(Path(cfg.target_dir), "target")
            sandbox = create_disposable_sandbox()
            cfg.target_dir = str(sandbox)
            nfo(f"Created disposable sandbox: {sandbox}")
        refuse_if_unsafe(Path(cfg.target_dir), "sandbox")
        self.target     = Path(cfg.target_dir).expanduser().resolve()
        self.sim_dir    = self.target / SIM_DIR_NAME
        if not cfg.output_dir or not _is_under_tmp(Path(cfg.output_dir)):
            cfg.output_dir = str(self.target / "reports")
        self.stop_evt   = threading.Event()
        self._reg       = ArtifactRegistry()
        self._session   = _rnd_hex(8).upper()
        self._events: List[Dict] = []
        mode = "EXECUTE (sandbox writes)" if cfg.writes_enabled else "DRY-RUN (monitor)"
        nfo(f"Mode: {mode}")
        self._report: Dict = {
            "tool":       "OCryptSim",
            "version":    VERSION,
            "developer":  "khaled.s.haddad",
            "website":    "owlsec.org",
            "session_id": self._session,
            "started":    now_str(),
            "platform":   platform.system(),
            "target":     str(self.target),
            "sandbox":    str(self.target),
            "dry_run":    not cfg.writes_enabled,
            "modules_run":[],
            "stats":      {},
            "mitre_coverage": [],
            "expected_detections": EXPECTED_DETECTIONS,
            "artifacts":  [],
            "events":     [],
        }

    # ── stop / interrupt ──────────────────────────────────────────────────────
    def stop(self) -> None:
        self.stop_evt.set()

    def _stopped(self) -> bool:
        return self.stop_evt.is_set()

    # ── internal log helper ───────────────────────────────────────────────────
    def _ls(self, step: str, detail: str) -> None:
        if _QUIET:
            return
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"  {color(f'[{ts}]', C.DIM)}  "
              f"{color(step.ljust(10), C.MAGENTA)}  "
              f"{color(detail[:68], C.WHITE)}")

    def _fmt_note(self, template: str) -> str:
        return template.replace("{session_id}", self._session) \
                       .replace("{version}", VERSION)

    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 1 — FILE DISCOVERY
    # ─────────────────────────────────────────────────────────────────────────
    def file_discovery(self, limit: int = 500) -> int:
        """Enumerate files ONLY inside the /tmp sandbox (never real user trees)."""
        refuse_if_unsafe(self.target, "sandbox")
        nfo(f"File discovery  sandbox={self.target}  limit={limit}")
        # Seed benign samples so discovery has something safe to scan
        if self.cfg.writes_enabled and not self.sim_dir.exists():
            self.sim_dir.mkdir(parents=True, exist_ok=True)
            samples = self.sim_dir / "samples"
            samples.mkdir(exist_ok=True)
            for i in range(min(15, limit)):
                ftype, fext = random.choice(FAKE_FILE_TYPES)
                fp = samples / f"sample_{ftype}_{i+1:03d}{fext}"
                fp.write_text(f"[OCryptSim benign sample]\nindex={i+1}\n",
                              encoding="utf-8")
                self._reg.add(str(fp), "file", "seed")
            ok(f"Seeded benign samples under {samples}")
        elif not self.cfg.writes_enabled and not self.sim_dir.exists():
            for i in range(min(10, limit)):
                self._ls("DRY", f"would scan sample_{i+1:03d}.docx")
            ok(f"DRY-RUN discovery  ·  {min(10, limit)} synthetic entries")
            self._report["stats"]["discovered"] = min(10, limit)
            self._report["modules_run"].append("file_discovery")
            return min(10, limit)

        found     = 0
        skipped   = 0
        type_hits: Dict[str, int] = {}

        try:
            for root, dirs, files in os.walk(str(self.target)):
                # Never escape sandbox
                try:
                    Path(root).resolve().relative_to(self.target)
                except ValueError:
                    dirs.clear()
                    continue
                # Skip hidden and system dirs
                dirs[:] = [d for d in dirs
                            if not d.startswith(".")
                            and d not in ("proc", "sys", "dev")]
                if self._stopped():
                    warn("Discovery stopped by user."); break

                for fn in files:
                    if self._stopped():
                        break
                    fp = os.path.join(root, fn)
                    ext = Path(fn).suffix.lower()
                    try:
                        st = os.stat(fp)
                        with open(fp, "rb") as fh:
                            chunk = fh.read(4096)
                        h = hashlib.sha256(chunk).hexdigest()
                        found += 1
                        type_hits[ext] = type_hits.get(ext, 0) + 1
                        if found % 50 == 0:
                            self._ls("SCAN",
                                     f"{found} files  "
                                     f"sha256={h[:12]}…  "
                                     f"size={st.st_size}B")
                        progress_bar(found, limit,
                                     label=fn[:18])
                    except (PermissionError, OSError):
                        skipped += 1
                    except Exception:
                        skipped += 1

                    if limit and found >= limit:
                        break
                if limit and found >= limit:
                    break
        except Exception as e:
            err(f"Discovery error: {e}")

        progress_bar(limit, limit)
        ok(f"Discovery done  ·  {found} files scanned  ·  {skipped} skipped")

        # Top-5 file types found
        if type_hits and not _QUIET:
            top = sorted(type_hits.items(), key=lambda x: x[1], reverse=True)[:5]
            section("Top file types discovered")
            for ext, cnt in top:
                row(ext or "(no ext)", cnt, val_color=C.YELLOW)

        self._report["stats"]["discovered"]  = found
        self._report["stats"]["disc_skipped"]= skipped
        self._report["stats"]["type_hits"]   = type_hits
        self._report["modules_run"].append("file_discovery")
        return found

    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 2 — ENCRYPTION SIMULATION
    # ─────────────────────────────────────────────────────────────────────────
    def encrypt_sim(self, count: int = 25,
                    extensions: Optional[List[str]] = None) -> int:
        """Create harmless plain-text fake-encrypted files inside sandbox only."""
        refuse_if_unsafe(self.target, "sandbox")
        if not extensions:
            extensions = self.cfg.extensions or FAKE_EXTENSIONS

        key_id = _rnd_hex(16)
        iv     = _rnd_hex(16)
        nfo(f"Encryption sim  ·  {count} files  ·  "
            f"{'DRY-RUN' if not self.cfg.writes_enabled else 'EXECUTE'}  "
            f"ext={extensions[0] if len(extensions)==1 else 'random'}")
        self._ls("KEY",  f"RSA-4096 fingerprint : {key_id}  (FAKE)")
        self._ls("IV",   f"AES-256-CBC IV       : {iv}  (FAKE)")

        if not self.cfg.writes_enabled:
            for i in range(count):
                if self._stopped():
                    warn("Encryption sim stopped."); break
                ftype, fext = random.choice(FAKE_FILE_TYPES)
                ext_locked  = random.choice(extensions)
                fname = f"{ftype}_{i+1:04d}{fext}{ext_locked}"
                self._ls("DRY", fname[:65])
                progress_bar(i + 1, count, label=fname[:18])
                time.sleep(self.cfg.step_delay)
            ok(f"DRY-RUN encryption sim  ·  {count} files would be created")
            self._report["stats"]["encrypted"] = 0
            self._report["stats"]["encrypted_planned"] = count
            self._report["modules_run"].append("encrypt_sim")
            return 0

        self.sim_dir.mkdir(parents=True, exist_ok=True)
        refuse_if_unsafe(self.sim_dir, "sim_dir")
        created = 0
        for i in range(count):
            if self._stopped():
                warn("Encryption sim stopped."); break
            ftype, fext = random.choice(FAKE_FILE_TYPES)
            ext_locked  = random.choice(extensions)
            ransom_id   = _rnd_hex(8).upper()
            fname = f"{ftype}_{i+1:04d}{fext}{ext_locked}"
            fpath = self.sim_dir / fname
            payload_blob = _rnd_str(512)
            content = (
                f"[SIMULATED ENCRYPTED FILE]\n"
                f"{'─'*60}\n"
                f"Original   : {ftype}_{i+1:04d}{fext}\n"
                f"Ransom-ID  : {ransom_id}\n"
                f"Session-ID : {self._session}\n"
                f"Key-ID     : {_rnd_hex(8)}\n"
                f"AES-IV     : {_rnd_hex(16)}\n"
                f"Timestamp  : {now_str()}\n"
                f"{'─'*60}\n"
                f"Payload    :\n{payload_blob}\n\n"
                f"[SIMULATION — No real encryption occurred]\n"
                f"Checksum   : {_sha256_text(payload_blob)[:32]}\n"
                f"Tool: OCryptSim {VERSION}  |  owlsec.org\n"
            )
            try:
                fpath.write_text(content, encoding="utf-8")
                self._reg.add(str(fpath), "file", "encrypt_sim")
                self._ls("ENC", fname[:65])
                created += 1
                progress_bar(created, count, label=fname[:18])
                time.sleep(self.cfg.step_delay)
            except OSError as e:
                err(f"{fname}: {e}")

        progress_bar(count, count)
        ok(f"Encryption sim done  ·  {created} files created  →  {self.sim_dir}")
        self._report["stats"]["encrypted"] = created
        self._report["modules_run"].append("encrypt_sim")
        return created

    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 3 — RANSOM NOTE DROP
    # ─────────────────────────────────────────────────────────────────────────
    def drop_notes(self) -> int:
        """Drop TXT/HTML notes ONLY inside sandbox sim_dir (never real paths)."""
        refuse_if_unsafe(self.target, "sandbox")
        nfo("Dropping ransom notes (sandbox sim_dir ONLY)…")
        if not self.cfg.writes_enabled:
            for fname, _ in NOTE_FILENAMES:
                self._ls("DRY", str(self.sim_dir / fname)[:65])
            ok(f"DRY-RUN: would drop {len(NOTE_FILENAMES)} notes in sandbox")
            self._report["stats"]["notes"] = 0
            self._report["modules_run"].append("drop_notes")
            return 0

        self.sim_dir.mkdir(parents=True, exist_ok=True)
        refuse_if_unsafe(self.sim_dir, "sim_dir")
        dropped = 0
        # ONLY sim_dir — never write notes to arbitrary target roots
        for fname, template in NOTE_FILENAMES:
            if self._stopped():
                break
            content = self._fmt_note(template)
            fp = self.sim_dir / fname
            try:
                fp.write_text(content, encoding="utf-8")
                self._reg.add(str(fp), "file", "drop_notes")
                self._ls("NOTE", str(fp)[:65])
                dropped += 1
                time.sleep(0.05)
            except OSError as e:
                err(f"{fname}: {e}")

        ok(f"Notes dropped  ·  {dropped} files (sandbox only)")
        self._report["stats"]["notes"] = dropped
        self._report["modules_run"].append("drop_notes")
        return dropped

    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 4 — C2 / NETWORK SIMULATION
    # ─────────────────────────────────────────────────────────────────────────
    def network_sim(self) -> None:
        """Simulate C2 DNS, beacon, exfil, and Tor connections (no real traffic)."""
        nfo("C2 / network simulation  (no real connections made)")

        for domain in C2_DOMAINS:
            if self._stopped():
                break
            self._ls("DNS",   f"Resolving  {domain}")
            time.sleep(random.uniform(0.08, 0.25))

            ip = (f"185.{random.randint(1,254)}."
                  f"{random.randint(1,254)}."
                  f"{random.randint(1,254)}")
            port = random.choice([443, 8443, 8080, 4444, 1337])
            self._ls("CONN",  f"TCP → {ip}:{port}  (TLS 1.3 channel)")
            time.sleep(0.12)

            if random.random() < 0.35:
                self._ls("BEACON", f"Heartbeat sent  session={self._session}")
                time.sleep(0.08)

        kb = random.randint(512, 8192)
        target_exfil = random.choice(EXFIL_TARGETS)
        self._ls("EXFIL",  f"Staging: {target_exfil}")
        time.sleep(0.25)
        self._ls("EXFIL",  f"Sending {kb} KB archive → C2 …")
        time.sleep(0.4)
        self._ls("TOR",    f"SOCKS5 → 127.0.0.1:9050  (Tor circuit)")
        time.sleep(0.3)
        self._ls("TOR",    f"Hidden service: key-server[.]onion")
        time.sleep(0.2)
        self._ls("DROP",   f"Public key received  fingerprint={_rnd_hex(8)}")

        ok("Network sim complete")
        self._report["stats"]["c2_domains"] = len(C2_DOMAINS)
        self._report["stats"]["exfil_kb"]   = kb
        self._report["modules_run"].append("network_sim")

    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 5 — PERSISTENCE SIMULATION
    # ─────────────────────────────────────────────────────────────────────────
    def persistence_sim(self) -> None:
        """Log Windows-style persistence commands (not executed)."""
        nfo("Persistence simulation  (logged — NOT executed)")
        self.sim_dir.mkdir(parents=True, exist_ok=True)
        log_fp  = self.sim_dir / "persistence_sim.txt"
        ts_name = f"OCryptSim_SysUpdate_{_rnd_hex(4).upper()}"
        svc_bin = r"C:\Windows\Temp\svchost_sim.exe"

        lines = [
            "[SIMULATION — COMMANDS LOGGED, NOT EXECUTED]\n",
            f"Session-ID : {self._session}\n",
            f"Timestamp  : {now_str()}\n",
            "─" * 60 + "\n",
            "\nRegistry Run Key:\n",
            f"  Key   : {FAKE_REG_KEY}\n",
            f"  Value : OCryptSimSvc\n",
            f"  Data  : {svc_bin} /silent\n",
            "\nGlobal Mutex:\n",
            f"  Name  : {FAKE_MUTEX}\n",
            "\nScheduled Task:\n",
            f"  Name  : {ts_name}\n",
            f"  Cmd   : schtasks /create /tn {ts_name}\n",
            f"          /tr \"{svc_bin}\" /sc onlogon /ru SYSTEM /f\n",
            "\nService Install:\n",
            f"  Name  : OCryptSimSvc\n",
            f"  Cmd   : sc create OCryptSimSvc binPath={svc_bin} start=auto\n",
            "\nWMI Subscription:\n",
            "  Filter  : __EventFilter.Name='OCryptTrigger'\n",
            "  Consumer: CommandLineEventConsumer → svchost_sim.exe\n",
            "\nDefender Tamper:\n",
            "  Cmd : Set-MpPreference -DisableRealtimeMonitoring $true\n",
            "\nFirewall Disable:\n",
            "  Cmd : netsh advfirewall set allprofiles state off\n",
            "\nTool: OCryptSim  |  owlsec.org\n",
        ]
        log_fp.write_text("".join(lines), encoding="utf-8")
        self._reg.add(str(log_fp), "log", "persistence_sim")

        steps = [
            ("REG",    f"{FAKE_REG_KEY}"),
            ("MUTEX",  FAKE_MUTEX),
            ("TASK",   f"Scheduled task: {ts_name}"),
            ("SVC",    "Service: OCryptSimSvc  start=auto"),
            ("WMI",    "WMI subscription: OCryptTrigger"),
            ("AV",     "Defender realtime monitoring disabled"),
            ("FW",     "Firewall disabled on all profiles"),
            ("LOG",    str(log_fp)[:65]),
        ]
        for step, detail in steps:
            if self._stopped(): break
            self._ls(step, detail)
            time.sleep(0.18)

        ok("Persistence sim complete")
        self._report["stats"]["persist_indicators"] = len(steps)
        self._report["modules_run"].append("persistence_sim")

    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 6 — SHADOW DELETE SIMULATION
    # ─────────────────────────────────────────────────────────────────────────
    def shadow_delete_sim(self) -> None:
        """Log VSS + backup destruction commands (not executed)."""
        nfo("Shadow delete sim  (commands logged — NOT executed)")
        self.sim_dir.mkdir(parents=True, exist_ok=True)
        log_fp = self.sim_dir / "shadow_delete_sim.txt"
        lines  = [
            "[SIMULATION — COMMANDS LOGGED, NOT EXECUTED]\n",
            f"Session-ID : {self._session}\n",
            f"Timestamp  : {now_str()}\n",
            "─" * 60 + "\n\n",
            "Simulated shadow / backup destruction commands:\n\n",
        ]
        for cmd in SHADOW_CMDS:
            lines.append(f"  $ {cmd}\n")
        lines += [
            f"\nTool: OCryptSim {VERSION}  |  owlsec.org\n"
        ]
        log_fp.write_text("".join(lines), encoding="utf-8")
        self._reg.add(str(log_fp), "log", "shadow_delete_sim")

        for cmd in SHADOW_CMDS:
            if self._stopped(): break
            self._ls("CMD", cmd[:68])
            time.sleep(0.28)
        self._ls("LOG", str(log_fp)[:65])

        ok("Shadow delete sim complete")
        self._report["stats"]["shadow_cmds"] = len(SHADOW_CMDS)
        self._report["modules_run"].append("shadow_delete_sim")

    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 7 — LINUX PERSISTENCE SIMULATION
    # ─────────────────────────────────────────────────────────────────────────
    def linux_persist_sim(self) -> None:
        """Log Linux-specific persistence commands (not executed)."""
        nfo("Linux persistence sim  (commands logged — NOT executed)")
        self.sim_dir.mkdir(parents=True, exist_ok=True)
        log_fp = self.sim_dir / "linux_persist_sim.txt"
        lines  = [
            "[SIMULATION — COMMANDS LOGGED, NOT EXECUTED]\n",
            f"Session-ID : {self._session}\n",
            f"Timestamp  : {now_str()}\n",
            f"Hostname   : {socket.gethostname()}\n",
            "─" * 60 + "\n\n",
            "Simulated Linux persistence techniques:\n\n",
        ]
        for cmd in LINUX_PERSIST_CMDS:
            lines.append(f"  $ {cmd}\n")
        lines += [
            f"\nTool: OCryptSim {VERSION}  |  owlsec.org\n"
        ]
        log_fp.write_text("".join(lines), encoding="utf-8")
        self._reg.add(str(log_fp), "log", "linux_persist_sim")

        techniques = [
            ("CRON",     "User crontab injection (@reboot)"),
            ("CRON",     "System cron.d entry"),
            ("BASHRC",   "Shell alias poisoning → ~/.bashrc"),
            ("INITD",    "SysV init script install"),
            ("SYSTEMD",  "Systemd service unit drop"),
            ("RCLOCAL",  "rc.local persistence"),
            ("LDPRELOAD","LD_PRELOAD environment hook"),
            ("SYMLINK",  "PATH hijack via symlink"),
            ("AUTOSTART","Desktop autostart .desktop entry"),
            ("UNIT",     "Systemd service: svc_upd.service"),
            ("LOG",      str(log_fp)[:65]),
        ]
        for step, detail in techniques:
            if self._stopped(): break
            self._ls(step, detail)
            time.sleep(0.18)

        ok("Linux persistence sim complete")
        self._report["stats"]["linux_persist"] = len(LINUX_PERSIST_CMDS)
        self._report["modules_run"].append("linux_persist_sim")

    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 8 — FULL CHAIN
    # ─────────────────────────────────────────────────────────────────────────
    def full_chain(self) -> Dict:
        """Execute all simulation modules in sequence."""
        t0 = time.time()
        steps: List[Tuple[str, str, Callable]] = [
            ("1", "File Discovery",          lambda: self.file_discovery(self.cfg.disc_limit)),
            ("2", "Encryption Simulation",   lambda: self.encrypt_sim(self.cfg.file_count,
                                                                       self.cfg.extensions)),
            ("3", "Ransom Note Drop",         lambda: self.drop_notes()),
            ("4", "C2 / Network Sim",         lambda: self.network_sim()),
            ("5", "Persistence Sim",          lambda: self.persistence_sim()),
            ("6", "Shadow Delete Sim",        lambda: self.shadow_delete_sim()),
            ("7", "Linux Persistence Sim",    lambda: self.linux_persist_sim()),
        ]
        results: Dict[str, object] = {}
        for num, label, fn in steps:
            if self._stopped():
                warn("Full chain aborted by user."); break
            print()
            print(color(f"  ══ Step {num}: {label} ══", C.CYAN + C.BOLD))
            print(color("─" * 72, C.DIM))
            try:
                results[label] = fn()
            except Exception as e:
                err(f"Step {num} failed: {e}")
                if not _QUIET:
                    traceback.print_exc()
            time.sleep(0.35)

        elapsed = time.time() - t0
        self._report["completed"]  = now_str()
        self._report["elapsed_s"]  = round(elapsed, 2)
        self._report["artifacts"]  = self._reg.as_dicts()
        return self._report

    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 9 — CLEANUP
    # ─────────────────────────────────────────────────────────────────────────
    def cleanup(self) -> int:
        """Remove all simulation artifacts from disk (sandbox only)."""
        refuse_if_unsafe(self.target, "sandbox")
        nfo("Cleanup started (sandbox only)…")
        removed = 0

        # Remove the simulation directory tree
        if self.sim_dir.exists():
            try:
                shutil.rmtree(str(self.sim_dir))
                self._ls("DEL", str(self.sim_dir)[:65])
                removed += 1
            except OSError as e:
                err(f"Cannot remove sim_dir: {e}")

        # Notes now live only under sim_dir (already removed via rmtree above).
        # Refuse to touch anything outside approved sandbox.
        refuse_if_unsafe(self.target, "sandbox")

        self._reg.clear()
        ok(f"Cleanup done  ·  {removed} items removed")
        self._report["modules_run"].append("cleanup")
        return removed

    # ─────────────────────────────────────────────────────────────────────────
    # REPORT EXPORT
    # ─────────────────────────────────────────────────────────────────────────
    def save_report(self) -> str:
        """Save JSON report; return path (sandbox/reports only)."""
        self._report["artifacts"] = self._reg.as_dicts()
        if hasattr(self, "_events"):
            self._report["events"] = self._events
        cov = []
        for mod in self._report.get("modules_run", []):
            m = MITRE_MAP.get(mod)
            if m:
                cov.append({"module": mod, **m})
        if cov:
            self._report["mitre_coverage"] = cov
        out = Path(self.cfg.output_dir or str(self.target / "reports"))
        if not _is_under_tmp(out):
            out = self.target / "reports"
        out.mkdir(parents=True, exist_ok=True)
        ts   = ts_compact()
        path = str(out / f"ocryptsim_{ts}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self._report, f, indent=2, ensure_ascii=False)
        ok(f"JSON report  → {path}")

        if self.cfg.save_csv:
            csv_path = str(out / f"ocryptsim_{ts}_artifacts.csv")
            arts = self._reg.all()
            if arts:
                with open(csv_path, "w", newline="", encoding="utf-8") as cf:
                    w = csv.DictWriter(cf,
                        fieldnames=["path","kind","module","created","checksum"])
                    w.writeheader()
                    w.writerows(a.to_dict() for a in arts)
                ok(f"CSV report   → {csv_path}")

        return path

    def build_detection_report(self) -> Dict:
        """Expected-detection checklist mapped to MITRE (purple team)."""
        section("Detection Validation Report (defensive)")
        coverage = []
        mods = self._report.get("modules_run", []) or list(MITRE_MAP.keys())
        seen = set()
        for mod in mods:
            m = MITRE_MAP.get(mod)
            if m and mod not in seen:
                seen.add(mod)
                coverage.append({"module": mod, **m})
                row(m["technique"], f"{m['tactic']} — {m['name']}", val_color=C.YELLOW)
        if not coverage:
            for mod, m in MITRE_MAP.items():
                coverage.append({"module": mod, **m})
                row(m["technique"], f"{m['tactic']} — {m['name']}", val_color=C.YELLOW)
        self._report["mitre_coverage"] = coverage
        print()
        section("Expected EDR / SIEM Signals")
        for det in EXPECTED_DETECTIONS:
            print(color("  • ", C.GREEN) + color(det["signal"], C.WHITE) +
                  color(f"  [{det['mitre']} / {det['source']}]", C.DIM))
        self._report["expected_detections"] = EXPECTED_DETECTIONS
        if "detection_report" not in self._report["modules_run"]:
            self._report["modules_run"].append("detection_report")
        ok("Detection report ready")
        return self._report

    def export_mitre(self, out_path: Optional[str] = None) -> str:
        """Export MITRE coverage as JSON + CSV under sandbox/reports or /tmp."""
        coverage = [{"module": k, **v} for k, v in MITRE_MAP.items()]
        payload = {
            "tool": "OCryptSim", "version": VERSION,
            "generated": now_str(),
            "mitre_map": coverage,
            "expected_detections": EXPECTED_DETECTIONS,
        }
        if out_path:
            p = Path(out_path).expanduser()
        else:
            p = Path(self.cfg.output_dir or str(self.target / "reports")) / f"ocryptsim_mitre_{ts_compact()}.json"
        if not _is_under_tmp(p if p.is_absolute() else TMP_ROOT / p.name):
            p = Path(self.cfg.output_dir or str(self.target / "reports")) / p.name
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        csv_path = str(p).rsplit(".", 1)[0] + ".csv"
        with open(csv_path, "w", newline="", encoding="utf-8") as cf:
            w = csv.DictWriter(cf, fieldnames=["module", "technique", "tactic", "name"])
            w.writeheader()
            w.writerows(coverage)
        ok(f"MITRE JSON → {p}")
        ok(f"MITRE CSV  → {csv_path}")
        return str(p)

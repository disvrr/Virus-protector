"""File scanner and coordinator for all detection methods.

The GUI calls scan_folder(); this module orchestrates signature, heuristic,
integrity and process checks while the individual algorithms remain in their
own modules.
"""

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterator, Optional

import quarantine
from logger import LOG_FILE, get_logger

log = get_logger()

SIGNATURES_FILE = Path(__file__).resolve().parent / "signatures.json"
BASELINE_DIR = Path(__file__).resolve().parent / ".baselines"
MAX_CONTENT_SCAN = 1024 * 1024


@dataclass
class Detection:
    path: Path
    reason: str
    sha256: str


@dataclass
class ScanFinding:
    """One file/path with one or more detection methods."""

    path: str
    methods: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)

    def add(self, method: str, detail: str) -> None:
        if method not in self.methods:
            self.methods.append(method)
        if detail and detail not in self.details:
            self.details.append(detail)


@dataclass
class ScanSummary:
    files_scanned: int = 0
    detections: dict[str, ScanFinding] = field(default_factory=dict)
    baseline_created: bool = False
    stopped: bool = False
    warnings: list[str] = field(default_factory=list)

    def add(self, path, method: str, detail: str) -> ScanFinding:
        key = str(Path(path).resolve()) if path else "Unknown process"
        finding = self.detections.setdefault(key, ScanFinding(key))
        finding.add(method, detail)
        return finding


def file_hash(path, algo: str = "sha256") -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_signatures(db_path=SIGNATURES_FILE) -> dict:
    """Load the signature database: hashes and byte patterns."""
    with open(db_path, encoding="utf-8") as f:
        data = json.load(f)
    hashes = {h.lower(): name for h, name in data.get("hashes", {}).items()}
    patterns = [(p["name"], bytes.fromhex(p["hex"])) for p in data.get("patterns", [])]
    return {"hashes": hashes, "patterns": patterns}


def add_signature(file_path, name: str, db_path=SIGNATURES_FILE) -> str:
    digest = file_hash(file_path)
    with open(db_path, encoding="utf-8") as f:
        data = json.load(f)
    data.setdefault("hashes", {})[digest] = name
    with open(db_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    log.info("Added signature %s: %s", name, digest)
    return digest


def iter_files(root, exclude=None) -> Iterator[Path]:
    """Iterate files recursively, excluding the quarantine directory."""
    root = Path(root)
    if exclude is None:
        exclude = [quarantine.QUARANTINE_DIR]
    excluded = {Path(e).resolve() for e in exclude}
    resolved_root = root.resolve()
    # If the user explicitly selects a file or directory inside quarantine or
    # the internal baseline store, do not bypass the normal exclusion.
    if any(resolved_root == item or item in resolved_root.parents for item in excluded):
        return
    if root.is_file():
        yield root
        return
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(
        root, onerror=lambda e: log.warning("Access denied: %s", e)
    ):
        dirnames[:] = [
            d for d in dirnames if Path(dirpath, d).resolve() not in excluded
        ]
        for name in filenames:
            p = Path(dirpath, name)
            if p.resolve() not in excluded:
                yield p


def scan_file(path, db: dict) -> Optional[Detection]:
    """Return a signature detection or None."""
    path = Path(path)
    try:
        digest = file_hash(path)
        name = db["hashes"].get(digest)
        if name:
            return Detection(path, f"Hash match: {name}", digest)
        with open(path, "rb") as f:
            head = f.read(MAX_CONTENT_SCAN)
        for pname, pattern in db["patterns"]:
            if pattern and pattern in head:
                return Detection(path, f"Signature found: {pname}", digest)
    except OSError as e:
        log.warning("Could not read %s: %s", path, e)
    return None


def scan_path(
    root, db: dict, stats: Optional[Dict[str, int]] = None
) -> Iterator[Detection]:
    """Legacy signature-only iterator, retained for CLI compatibility."""
    for p in iter_files(root):
        if stats is not None:
            stats["files"] = stats.get("files", 0) + 1
        det = scan_file(p, db)
        if det:
            yield det


def scan_folder(
    root,
    stop_event=None,
    progress_callback: Optional[Callable[[int], None]] = None,
    finding_callback: Optional[Callable[[ScanFinding], None]] = None,
    baseline_file=None,
    include_processes: bool = True,
) -> ScanSummary:
    """Run all enabled detection methods and combine results by path.

    A first scan creates a baseline for subsequent integrity comparisons.
    The baseline is metadata and is excluded from the scan itself. Process and
    autorun checks are a one-time snapshot performed during this scan.
    """
    import heuristics
    import integrity

    root_path = Path(root).expanduser().resolve()
    if not root_path.exists():
        raise FileNotFoundError(root_path)

    if baseline_file is None:
        root_key = str(root_path).casefold().encode("utf-8", errors="replace")
        baseline_name = hashlib.sha256(root_key).hexdigest()[:20] + ".json"
        baseline_path = (BASELINE_DIR / baseline_name).resolve()
    else:
        baseline_path = Path(baseline_file).resolve()
    exclusions = {baseline_path, LOG_FILE.resolve(), BASELINE_DIR.resolve()}
    db = load_signatures()
    summary = ScanSummary()

    def emit(path, method, detail):
        finding = summary.add(path, method, detail)
        if finding_callback:
            finding_callback(finding)

    # Compare against an existing baseline only if it belongs to this target.
    baseline_valid = False
    if baseline_path.is_file():
        try:
            saved = json.loads(baseline_path.read_text(encoding="utf-8"))
            baseline_valid = saved.get("root") == str(root_path)
        except (OSError, json.JSONDecodeError, AttributeError):
            summary.warnings.append(
                "Integrity baseline could not be read; a new baseline will be created."
            )

    if baseline_valid:
        try:
            diff = integrity.check_baseline(root_path, baseline_path)
            base = root_path.parent if root_path.is_file() else root_path
            for kind in ("modified", "new", "deleted"):
                for relative in diff[kind]:
                    full = base / relative
                    emit(full, "Integrity", f"{kind.capitalize()} since baseline")
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as e:
            summary.warnings.append(f"Integrity check unavailable: {e}")
            baseline_valid = False

    try:
        for path in iter_files(
            root_path, exclude=[*exclusions, quarantine.QUARANTINE_DIR]
        ):
            if stop_event is not None and stop_event.is_set():
                summary.stopped = True
                break
            summary.files_scanned += 1

            # Do not use elif: both methods can independently detect the same file.
            try:
                signature = scan_file(path, db)
                if signature:
                    emit(path, "Signature", signature.reason)
            except OSError as e:
                summary.warnings.append(f"Signature scan skipped {path}: {e}")

            try:
                heuristic = heuristics.analyze_file(path)
                if heuristic.score >= 30:
                    emit(
                        path,
                        "Heuristics",
                        f"{heuristic.verdict} ({heuristic.score}): "
                        + "; ".join(heuristic.reasons),
                    )
            except Exception as e:
                summary.warnings.append(f"Heuristic scan skipped {path}: {e}")

            if progress_callback:
                progress_callback(summary.files_scanned)

    except Exception as e:
        summary.warnings.append(f"File traversal error: {e}")

    # Create a baseline after the file scan, so its metadata is not included
    # as a newly-created file. This first baseline is not a clean bill of health.
    if not baseline_valid and not summary.stopped:
        try:
            baseline_path.parent.mkdir(parents=True, exist_ok=True)
            summary.baseline_created = (
                integrity.build_baseline(root_path, baseline_path) >= 0
            )
        except (OSError, ValueError) as e:
            summary.warnings.append(f"Could not create integrity baseline: {e}")

    if include_processes and not (stop_event is not None and stop_event.is_set()):
        try:
            import process_monitor

            for proc in process_monitor.scan_processes():
                emit(
                    proc.exe or f"PID {proc.pid} ({proc.name})",
                    "Process Monitor",
                    f"PID {proc.pid}: {proc.reason}",
                )
        except Exception as e:
            summary.warnings.append(f"Process check unavailable: {e}")

        try:
            import process_monitor

            for entry in process_monitor.scan_autorun():
                if entry.suspicious:
                    emit(
                        entry.command or entry.name,
                        "Process Monitor",
                        f"Suspicious autorun: {entry.name} ({entry.location}): {entry.reason}",
                    )
        except Exception as e:
            summary.warnings.append(f"Autorun check unavailable: {e}")

    summary.stopped = summary.stopped or bool(
        stop_event is not None and stop_event.is_set()
    )
    log.info(
        "Combined scan finished: %d files, %d detections, stopped=%s",
        summary.files_scanned,
        len(summary.detections),
        summary.stopped,
    )
    return summary

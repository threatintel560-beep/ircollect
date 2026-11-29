"""ircollect evidence tools for Mulder.

Evidence prepared with ``ircollect mulder-prep`` is mostly live-response
triage: loose registry hives, command output, copied log files, cloud and
network-device exports, threat-scan results. Mulder's built-in extractors
expect disk images for much of this, and its catalog skips JSON, CSV,
extension-less and hidden files. These tools close that gap and keep every
result tied to ircollect's chain of custody via ``ircollect-index.json``.

Install with ``integrations/mulder/install.sh <mulder checkout>``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from mulder.server.app import get_ctx, mcp
from mulder.server.extract_helpers import extract_and_index
from mulder.server.helpers import (
    audited_tool,
    make_tool_call_id,
    sources_already_indexed,
    tool_response,
)
from mulder.server.tool_access import ANALYSTS, EXECUTORS, PLANNERS, Role, tool_access
from mulder.server.tools.extract.registry import (
    _NTUSER_PLUGINS,
    _USRCLASS_PLUGINS,
    _parse_single_hive,
)

logger = logging.getLogger(__name__)

INDEX_NAME = "ircollect-index.json"
_TEXT_SNIFF = 8192
_SAFE = re.compile(r"[^a-z0-9_-]+")


def _evidence_root() -> Path:
    """Return the evidence folder of the open case."""
    return Path(get_ctx().db.get_case_metadata().evidence_root)


def _load_index() -> tuple[Path, dict[str, Any]]:
    """Find and load ircollect-index.json at (or above) the evidence root."""
    root = _evidence_root()
    for cand in (root, root.parent):
        p = cand / INDEX_NAME
        if p.is_file():
            return cand, json.loads(p.read_text(encoding="utf-8"))
    raise FileNotFoundError(
        f"{INDEX_NAME} not found in {root}: this evidence was not prepared with 'ircollect mulder-prep'"
    )


def _slug(text: str) -> str:
    return _SAFE.sub("_", text.lower()).strip("_") or "x"


def _host_of(index: dict[str, Any], source_id: str) -> str:
    for s in index.get("sources", []):
        if s.get("source_id") == source_id:
            return _slug((s.get("fingerprint") or {}).get("hostname") or source_id)
    return _slug(source_id)


def _clock_offset(index: dict[str, Any], source_id: str) -> float:
    for s in index.get("sources", []):
        if s.get("source_id") == source_id:
            return float(s.get("clock_offset_seconds") or 0)
    return 0.0


def _files(index: dict[str, Any], kinds: set[str], source_folder: str | None) -> list[dict[str, Any]]:
    out = []
    for f in index.get("files", []):
        if f.get("kind") not in kinds:
            continue
        if source_folder and not f["path"].startswith(source_folder.rstrip("/") + "/"):
            continue
        out.append(f)
    return out


def _looks_textual(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            head = fh.read(_TEXT_SNIFF)
    except OSError:
        return False
    if not head:
        return False
    if b"\x00" in head:
        # UTF-16 text (Windows tools) has NULs; accept it when it decodes.
        try:
            head.decode("utf-16")
            return head[:2] in (b"\xff\xfe", b"\xfe\xff")
        except UnicodeDecodeError:
            return False
    return True


def _read_text(path: Path, max_bytes: int) -> tuple[str, bool]:
    with path.open("rb") as fh:
        data = fh.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace"), truncated
    return data.decode("utf-8", errors="replace"), truncated


@mcp.tool()
@tool_access(Role.CATALOG | PLANNERS | ANALYSTS | Role.REPORT)
@audited_tool("ircollect_sources")
def ircollect_sources() -> dict[str, object]:
    """List the systems, packages and acquisitions in ircollect-prepared evidence.

    Call first on evidence that contains ircollect-index.json, to learn which
    systems were collected, how (live triage, disk image, memory, pcap) and
    which ircollect indexing tools to run.

    Returns one entry per system with its folder, platform, roles, addresses,
    collection times, file counts by kind, acquisitions and threat-scan counts.
    """
    root, index = _load_index()
    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for f in index.get("files", []):
        counts[f["source_id"]][f["kind"]] += 1
    systems = []
    for s in index.get("sources", []):
        fp = s.get("fingerprint") or {}
        systems.append(
            {
                "folder": s["folder"],
                "source_id": s["source_id"],
                "hostname": fp.get("fqdn") or fp.get("hostname"),
                "platform": fp.get("platform"),
                "os": f"{fp.get('os', '')} {fp.get('os_version', '')}".strip(),
                "roles": fp.get("tags", []),
                "ips": fp.get("ips", []),
                "timezone": fp.get("timezone"),
                "clock_offset_seconds": s.get("clock_offset_seconds", 0),
                "clock_basis": s.get("clock_basis"),
                "packages": s.get("packages", []),
                "acquisitions": s.get("acquisitions", []),
                "threat_scan": s.get("findings"),
                "files_by_kind": dict(counts[s["source_id"]]),
            }
        )
    hints = [
        "index_ircollect_hives: loose registry hives (kind 'hive')",
        "index_ircollect_text: command output, copied logs and configs (kinds 'text' and 'file')",
        "index_ircollect_findings: threat-scan findings, C2 hits, user-file inventory",
        "disk/, memory/, network/ folders: use the standard disk, Volatility and pcap tools",
    ]
    return {
        "evidence_root": str(root),
        "integrity_problems": index.get("integrity_problems", []),
        "systems": systems,
        "next_steps": hints,
    }


@mcp.tool()
@tool_access(Role.EXTRACT_EXECUTOR)
def index_ircollect_hives(source_folder: str | None = None, force: bool = False) -> dict[str, object]:
    """Parse loose Windows registry hives collected by ircollect using RECmd or RegRipper.

    Call on ircollect evidence (see ircollect_sources) instead of run_registry_parser,
    which needs a disk image. Parses SYSTEM, SOFTWARE, SAM, SECURITY, Amcache and
    every user's NTUSER.DAT and UsrClass.dat.

    Returns per-hive results; indexes sources as registry.<hive>.<host> and
    registry.ntuser.<user>.<host> / registry.usrclass.<user>.<host>.

    Args:
        source_folder: Limit to one system folder (from ircollect_sources).
        force: Re-parse hives that were already indexed.
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()
    params = {"source_folder": source_folder, "force": force}
    root, index = _load_index()
    results: list[dict[str, Any]] = []
    for f in _files(index, {"hive"}, source_folder):
        rel = f["path"]
        name = Path(rel).name.lower()
        if ".log" in name:  # transaction logs ride along with their hive
            continue
        host = _host_of(index, f["source_id"])
        path = root / rel
        plugins = None
        if name == "ntuser.dat" or name == "usrclass.dat":
            user = _slug(Path(rel).parent.name)
            kind = "ntuser" if name == "ntuser.dat" else "usrclass"
            source_name = f"registry.{kind}.{user}.{host}"
            plugins = _NTUSER_PLUGINS if kind == "ntuser" else _USRCLASS_PLUGINS
        else:
            source_name = f"registry.{_slug(Path(rel).stem)}.{host}"
        if not force and sources_already_indexed([source_name], evidence_path=str(path)):
            results.append({"source_name": source_name, "status": "skipped (already indexed)"})
            continue
        try:
            res = _parse_single_hive(path, source_name, str(path), plugins=plugins)
            res = dict(res)
            res.setdefault("source_name", source_name)
            res["ircollect_sha256"] = f.get("sha256")
            results.append(res)
        except Exception as exc:  # one bad hive must not stop the rest
            logger.warning("hive %s failed", rel, exc_info=True)
            results.append({"source_name": source_name, "status": "error", "error": str(exc)})
    elapsed = (time.monotonic() - t0) * 1000
    indexed = [r for r in results if r.get("windows_indexed") or r.get("status") == "success"]
    # Point the agent at indexed data only when something was indexed;
    # otherwise return the full per-hive statuses (e.g. no parser installed).
    source = "registry" if indexed else None
    return tool_response(tc_id, "index_ircollect_hives", params, {"hives": results, "count": len(results), "indexed": len(indexed)}, source, elapsed)


@mcp.tool()
@tool_access(Role.EXTRACT_EXECUTOR)
def index_ircollect_text(
    source_folder: str | None = None,
    max_mb_per_file: int = 64,
    force: bool = False,
) -> dict[str, object]:
    """Index ircollect command output, copied logs, configs and exports for full-text search.

    Call on ircollect evidence after ircollect_sources. Covers what Mulder's catalog
    skips: JSON/CSV exports (cloud, scan results), extension-less and hidden files
    (shell histories, cron files), network-device show output, /var/log copies.

    Returns one indexed source per collected item, named ircollect.<host>.<category>.<item>,
    each file prefixed with its path, SHA-256 and original location.

    Args:
        source_folder: Limit to one system folder (from ircollect_sources).
        max_mb_per_file: Index at most this much of each file.
        force: Re-index items that were already indexed.
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()
    params = {"source_folder": source_folder, "max_mb_per_file": max_mb_per_file, "force": force}
    root, index = _load_index()
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in _files(index, {"text", "file", "meta"}, source_folder):
        host = _host_of(index, f["source_id"])
        group = f.get("category") or "ircollect"
        item = f.get("item") or Path(f["path"]).parent.name
        groups[f"ircollect.{host}.{_slug(group)}.{_slug(item)}"].append(f)
    summaries = []
    skipped_binary = 0
    for source_name, files in sorted(groups.items()):
        first = root / files[0]["path"]
        if not force and sources_already_indexed([source_name], evidence_path=str(first.parent)):
            summaries.append({"source_name": source_name, "status": "skipped (already indexed)"})
            continue
        parts = []
        for f in files:
            path = root / f["path"]
            if not _looks_textual(path):
                skipped_binary += 1
                continue
            text, truncated = _read_text(path, max_mb_per_file << 20)
            header = f"=== FILE {f['path']} sha256={f.get('sha256', '')}"
            if f.get("orig_path"):
                header += f" original={f['orig_path']}"
            off = _clock_offset(index, f["source_id"])
            if abs(off) >= 1:
                header += f" clock_offset_s={off:+.0f} (add to this system's timestamps)"
            if truncated:
                header += f" (first {max_mb_per_file} MB)"
            parts.append(header + "\n" + text.rstrip("\n"))
        if not parts:
            continue
        summary = extract_and_index("\n".join(parts) + "\n", source_name, str(first.parent), "ircollect")
        summaries.append(summary)
    elapsed = (time.monotonic() - t0) * 1000
    results = {"sources": summaries, "binary_files_skipped": skipped_binary}
    return tool_response(tc_id, "index_ircollect_text", params, results, "ircollect", elapsed)


@mcp.tool()
@tool_access(Role.EXTRACT_EXECUTOR | Role.CROSS_EXECUTOR)
def index_ircollect_findings(force: bool = False) -> dict[str, object]:
    """Index ircollect threat-scan findings, C2 indicator hits and user-file inventories.

    Call during extraction or cross-system analysis on ircollect evidence. Findings
    are YARA, hash and filename IOC matches made on the live system; C2 hits are
    known C2 domains and IPs found in the collected evidence; the inventory lists
    user-delivered files with their download URLs.

    Returns indexed sources ircollect.findings.<host>, ircollect.c2.<host> and
    ircollect.userfiles.<host>. Treat matches as leads to confirm, not conclusions.

    Args:
        force: Re-index sources that were already indexed.
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()
    root, index = _load_index()
    wanted = {"findings.jsonl": "findings", "c2-hits.jsonl": "c2", "inventory.jsonl": "userfiles"}
    by_source: dict[str, list[Path]] = defaultdict(list)
    for f in index.get("files", []):
        name = Path(f["path"]).name
        if name in wanted and f.get("kind") in ("meta", "text", "file"):
            host = _host_of(index, f["source_id"])
            by_source[f"ircollect.{wanted[name]}.{host}"].append(root / f["path"])
    summaries = []
    for source_name, paths in sorted(by_source.items()):
        if not force and sources_already_indexed([source_name], evidence_path=str(paths[0])):
            summaries.append({"source_name": source_name, "status": "skipped (already indexed)"})
            continue
        text = "\n".join(p.read_text(encoding="utf-8", errors="replace").rstrip("\n") for p in paths)
        summaries.append(extract_and_index(text + "\n", source_name, str(paths[0]), "ircollect"))
    elapsed = (time.monotonic() - t0) * 1000
    return tool_response(tc_id, "index_ircollect_findings", {"force": force}, {"sources": summaries}, "ircollect", elapsed)


@mcp.tool()
@tool_access(ANALYSTS | EXECUTORS | Role.REPORT)
@audited_tool("ircollect_custody")
def ircollect_custody(path: str) -> dict[str, object]:
    """Show where an ircollect evidence file came from and check it is unchanged.

    Call before citing a file in a finding or report. Accepts a path relative
    to the evidence folder or an absolute path inside it.

    Returns the system, package, original path and recorded SHA-256, and whether
    the file on disk still matches it.

    Args:
        path: Evidence file path.
    """
    root, index = _load_index()
    p = Path(path)
    rel = str(p.relative_to(root)) if p.is_absolute() else str(p)
    rel = rel.replace("\\", "/")
    entry = next((f for f in index.get("files", []) if f["path"] == rel), None)
    if entry is None:
        return {"path": rel, "found": False, "message": "not an ircollect-exported file"}
    actual = None
    full = root / rel
    if full.is_file():
        h = hashlib.sha256()
        with full.open("rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        actual = h.hexdigest()
    host = next((s for s in index.get("sources", []) if s["source_id"] == entry["source_id"]), {})
    return {
        "path": rel,
        "found": True,
        "matches_recorded_hash": actual == entry.get("sha256"),
        "recorded_sha256": entry.get("sha256"),
        "current_sha256": actual,
        "source_id": entry["source_id"],
        "hostname": (host.get("fingerprint") or {}).get("hostname"),
        "package": entry.get("package"),
        "artifact": entry.get("artifact"),
        "original_path": entry.get("orig_path"),
        "original_sha256": entry.get("orig_sha256"),
        "kind": entry.get("kind"),
    }

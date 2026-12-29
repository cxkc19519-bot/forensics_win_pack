"""Source-bound cache and catalog for computer evidence sets."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

CATALOG = "COMP_SOURCES.json"
SCHEMA = 1
SUMMARY = "PRE_EXTRACT_SUMMARY.txt"
REQUIRED = (SUMMARY, "MANIFEST.txt")


def source_paths(records, configured=()):
    return list(dict.fromkeys(str(Path(p).expanduser().resolve()) for p in
                             (*configured, *(p for row in records for p in row.get("abs_paths") or ()))))


def _stamp(path):
    info = path.stat()
    files = [path]
    if path.suffix.lower() in {".e01", ".ex01"}:
        suffix = r"\.ex[0-9a-z]{2}" if path.suffix.lower() == ".ex01" else r"\.[e-z][0-9a-z]{2}"
        files = sorted(p for p in path.parent.glob(path.stem + ".*")
                       if p.stem.casefold() == path.stem.casefold() and re.fullmatch(suffix, p.suffix, re.I))
    return {"path": str(path), "directory": path.is_dir(), "mtime": info.st_mtime_ns,
            "parts": [[p.name, (st := p.stat()).st_size, st.st_mtime_ns] for p in files]}


def _read(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("sources"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def _write(path, content):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent,
                                     delete=False) as f:
        f.write(content)
    tmp = Path(f.name)
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _valid(ext, row, stamp, multi, verify=False):
    if not isinstance(row, dict) or row.get("stamp") != stamp or row.get("status") != "indexed":
        return False
    folder = row.get("folder", "")
    if not isinstance(folder, str):
        return False
    if (multi and not re.fullmatch(r"sources/[0-9a-f]{12}-[a-z0-9_]+", folder)) or (not multi and folder != "."):
        return False
    try:
        files = row["files"]
        return set(REQUIRED) <= files.keys() and all(
            Path(name).name == name and (p := ext / folder / name).stat().st_size == meta[0]
            and p.stat().st_mtime_ns == meta[1] and (not verify or _digest(p) == meta[2])
            for name, meta in files.items())
    except (OSError, KeyError, TypeError, ValueError, IndexError, AttributeError):
        return False


def ready(ext, paths, verify=False):
    paths = source_paths([], paths)
    catalog = _read(ext / CATALOG)
    if not paths or catalog.get("schema") != SCHEMA or set(catalog.get("sources", {})) != set(paths):
        return False
    try:
        return all(_valid(ext, catalog["sources"][p], _stamp(Path(p)), len(paths) > 1, verify) for p in paths)
    except OSError:
        return False


def build(ext, paths, extract):
    paths = sorted(source_paths([], paths))
    multi = len(paths) > 1
    ext.mkdir(parents=True, exist_ok=True)
    old = _read(ext / CATALOG)
    old_rows = old.get("sources", {}) if old.get("schema") == SCHEMA else {}
    rows = {}
    for p in paths:
        src = Path(p)
        try:
            stamp = _stamp(src)
            prior = old_rows.get(p, {})
            if _valid(ext, prior, stamp, multi, verify=True):
                rows[p] = prior
                print(f"[CACHE] {src.name} -> {prior['folder']}", flush=True)
                continue
            if multi:
                parent = ext / "sources"
                parent.mkdir(exist_ok=True)
                key = hashlib.sha256(p.encode("utf-8")).hexdigest()[:12]
                dest = Path(tempfile.mkdtemp(prefix=key + "-", dir=parent))
            else:
                dest = ext
                (dest / SUMMARY).unlink(missing_ok=True)
                (dest / "MANIFEST.txt").unlink(missing_ok=True)
            extract(src, dest, multi)
            if stamp != _stamp(src):
                raise ValueError("source changed while indexing")
            artifacts = list(dest.glob("MANIFEST*.txt")) + [dest / SUMMARY]
            files = {f.name: [(st := f.stat()).st_size, st.st_mtime_ns, _digest(f)] for f in artifacts}
            rows[p] = {"stamp": stamp, "status": "indexed", "folder": dest.relative_to(ext).as_posix(),
                       "files": files}
        except Exception as error:
            rows[p] = {"status": "unavailable", "error": f"{type(error).__name__}: {error}"}
            print(f"[WARN] {src.name}: {rows[p]['error']}", flush=True)
    if multi or any(row["status"] != "indexed" for row in rows.values()):
        lines = ["# Computer evidence sources", "Bounded indexes. Consult the per-source summaries for filesystem coverage."]
        for p, row in rows.items():
            lines.append(f"- {p} | {row['status']}")
            if row["status"] == "indexed":
                lines.append(f"  {row['folder']}/{SUMMARY} | indexes: " + ", ".join(row["files"]))
            else:
                lines.append(f"  {row['error']}")
        _write(ext / SUMMARY, "\n".join(lines) + "\n")
    _write(ext / CATALOG, json.dumps({"schema": SCHEMA, "sources": rows}, ensure_ascii=False, indent=2))

"""Route computer questions to source-bound application data and readable scope."""
from __future__ import annotations

import hashlib
import json
import plistlib
import re
import sqlite3
from pathlib import Path, PurePosixPath

APP_PATHS = {
    "diary": re.compile(r"diary|journal|日记", re.I),
    "calendar": re.compile(r"calendar|caldav|日历|日程", re.I),
}
QUESTION_APPS = {
    "diary": re.compile(r"diary|日记|日志本", re.I),
    "calendar": re.compile(r"calendar|日历|日程", re.I),
}


def _json(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


class ComputerArtifacts:
    def __init__(self, run, images):
        from scripts.comp.common.pre_extract_set import CATALOG, ready

        ext = run / "work/ext"
        self.run = run
        self.rows = {kind: [] for kind in APP_PATHS}
        self.locked = []
        self._calendars = {}
        self.backups = []
        self._backup_status = None
        if not ready(ext, images):
            return
        for image, entry in _json(ext / CATALOG).get("sources", {}).items():
            folder = ext / entry["folder"]
            summary = (folder / "PRE_EXTRACT_SUMMARY.txt").read_text(encoding="utf-8")
            for line in summary.splitlines():
                if re.search(r"\| BitLocker\(", line, re.I):
                    self.locked.append((Path(image).name, line.strip(" -")))
            manifest = folder / "MANIFEST.txt"
            with manifest.open(encoding="utf-8", errors="replace") as lines:
                for line in lines:
                    size, sep, path = line.rstrip("\r\n").partition("\t")
                    if not sep or not path.startswith("/") or not size.isdecimal() or not 0 < int(size) <= 8 * 1024**2:
                        continue
                    suffix = PurePosixPath(path).suffix.lower()
                    if suffix not in {".mdb", ".db", ".sqlite", ".sqlite3"}:
                        continue
                    for kind, match in APP_PATHS.items():
                        if match.search(path) and len(self.rows[kind]) < 16:
                            row = (image, path)
                            if row not in self.rows[kind]:
                                self.rows[kind].append(row)
            for listing in folder.glob("MANIFEST_VOLUME_*.txt"):
                volume = listing.stem.rsplit("_", 1)[-1]
                if not volume.isdecimal():
                    continue
                with listing.open(encoding="utf-8", errors="replace") as lines:
                    for line in lines:
                        size, _, path = line.rstrip("\r\n").partition("\t")
                        if (path.endswith("/Manifest.plist") and size.isdecimal() and 0 < int(size) <= 2 * 1024**2
                                and len(self.backups) < 12):
                            self.backups.append((image, int(volume), path))

    def _receipt_caches(self, selected):
        work = self.run / "work"
        for marker in work.rglob(".image-extract-*.json"):
            data = _json(marker)
            if data.get("status") != "complete":
                continue
            for row in data.get("files", []):
                source = (data.get("image"), row.get("source"))
                if source not in selected or not row.get("path") or not row.get("sha256"):
                    continue
                path = (marker.parent / row["path"]).resolve()
                if not path.is_relative_to(work.resolve()) or not path.is_file() or path.stat().st_size > 8 * 1024**2:
                    continue
                if hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]:
                    yield source, path.relative_to(self.run.resolve()).as_posix()

    def _calendar_rows(self, selected):
        from dissect.target import Target
        from dissect.target.exceptions import Error as TargetError
        from scripts.comp.common.app_evidence import read_calendar

        targets = {}
        for image, path in selected:
            key = (image, path)
            if key not in self._calendars:
                self._calendars[key] = []
                try:
                    if image not in targets:
                        targets[image] = Target.open(image)
                    file = targets[image].fs.path(path)
                    if not file.is_file() or file.stat().st_size > 8 * 1024**2:
                        continue
                    wal = targets[image].fs.path(path + "-wal")
                    if wal.is_file() and wal.stat().st_size > 0:
                        self._calendars[key] = [{"scope": "Nonempty WAL present; verify base and WAL together."}]
                        continue
                    with file.open("rb") as stream:
                        report = read_calendar(stream.read(), (), 4)
                    self._calendars[key] = report["events"]
                except (OSError, ValueError, RuntimeError, sqlite3.Error, TargetError):
                    continue
            if self._calendars[key]:
                yield key, self._calendars[key]

    def context(self, question):
        kinds = [k for k, pattern in QUESTION_APPS.items() if pattern.search(question)]
        selected = {item for kind in kinds for item in self.rows[kind]}
        lines = []
        if self.locked and re.search(r"U\s*盘|加密卷|BitLocker|USB", question, re.I):
            lines.extend(f"源 {image}，未读取的锁定卷：{volume}。目录索引只代表可读取卷。"
                         for image, volume in self.locked)
        if self.backups and re.search(r"苹果备份|iPhone.{0,5}备份|iOS.{0,5}备份|iTunes.{0,5}备份|Apple backup", question, re.I):
            lines.extend(self.backup_status())
        if selected:
            caches = dict(self._receipt_caches(selected))
            for kind in kinds:
                for image, path in self.rows[kind]:
                    cache = caches.get((image, path), "")
                    hint = "app_evidence.py encoded-records" if kind == "diary" else "app_evidence.py calendar-sqlite"
                    lines.append(f"{Path(image).name} -> {path}"
                                 + (f" | SHA-256 校验过的提取副本 {cache}" if cache else "")
                                 + f" | 对应工具 {hint}")
            if "calendar" in kinds:
                for (image, path), events in self._calendar_rows(self.rows["calendar"][:6]):
                    lines.append(f"{Path(image).name} -> {path} | SQLite 事件（须按题意关联）："
                                 + json.dumps(events, ensure_ascii=False)[:1200])
        return "\n".join(lines)

    def backup_status(self):
        """Report status metadata only. Backup payload readability is separate."""
        from dissect.target import Target
        from dissect.target.exceptions import Error as TargetError

        if self._backup_status is not None:
            return self._backup_status
        self._backup_status = []
        volumes = {}
        for image, index, path in self.backups:
            try:
                if image not in volumes:
                    volumes[image] = list(Target.open(image).volumes)
                fs = volumes[image][index].fs
                if fs is None:
                    continue
                manifest = fs.path(path)
                parent = manifest.parent
                if not parent.joinpath("Info.plist").is_file() or not parent.joinpath("Manifest.db").is_file():
                    continue
                with manifest.open("rb") as stream:
                    data = plistlib.loads(stream.read(2 * 1024**2))
                encrypted = data.get("IsEncrypted") if isinstance(data, dict) else None
                if isinstance(encrypted, bool):
                    self._backup_status.append(
                        f"{Path(image).name} | 卷 {index} | {path} -> "
                        f"IsEncrypted={str(encrypted).lower()}（布尔元数据）；备份内容须单独核验可读性。"
                    )
            except (OSError, ValueError, IndexError, plistlib.InvalidFileException, TargetError):
                continue
        return self._backup_status

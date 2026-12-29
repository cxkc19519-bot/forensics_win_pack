"""Read systemd units, activation links, and execution paths from an offline image."""
from __future__ import annotations

import argparse
import json
import posixpath
import re
import shlex
from pathlib import Path, PurePosixPath

LOAD_PATH = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
             "/usr/lib/systemd/system", "/lib/systemd/system")
SUFFIXES = (".service", ".timer", ".socket", ".path", ".target")
SHUTDOWN_TARGETS = {"poweroff.target", "reboot.target", "halt.target", "shutdown.target", "kexec.target"}
POWER_COMMAND = re.compile(r"(?:^|[;&|])\s*(?:(?:exec|sudo)\s+)?(?:/[^\s;]+/)?"
                           r"(?:(?:systemctl\s+(?:--[\w=-]+\s+)*(?:poweroff|halt|reboot|start\s+(?:poweroff|halt|reboot)\.target))"
                           r"|(?:shutdown|poweroff|halt|reboot))(?:\s|$)", re.I)
FIELDS = {
    "Unit": {"Description", "After", "Before", "Wants", "Requires"},
    "Service": {"ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "WorkingDirectory"},
    "Install": {"WantedBy", "RequiredBy", "Also"},
    "Timer": {"Unit", "OnBootSec", "OnStartupSec", "OnCalendar", "OnUnitActiveSec"},
    "Path": {"Unit", "PathExists", "PathChanged"},
    "Socket": {"Service", "ListenStream"},
}


def entries(path):
    try:
        return list(path.iterdir())
    except OSError:
        return []


def read_fields(path):
    with path.open("rb") as file:
        text = file.read(256 * 1024 + 1)
    if len(text) > 256 * 1024:
        raise ValueError("unit exceeds read limit")
    fields = []
    section = ""
    pending = ""
    start = 1
    for number, line in enumerate(text.decode("utf-8").splitlines(), 1):
        line = line.lstrip()
        if line.startswith(("#", ";")):
            continue
        if not pending:
            start = number
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        line = pending + line
        pending = ""
        if line.startswith("[") and line.rstrip().endswith("]"):
            section = line.rstrip()[1:-1]
        elif "=" in line:
            key, value = line.split("=", 1)
            if key.rstrip() in FIELDS.get(section, set()):
                fields.append({"section": section, "key": key.rstrip(), "value": value.strip(),
                               "original_value": value, "line": start})
    return fields


def resolve_link(fs, root, path):
    """Resolve unit links inside the selected deployment, including absolute links."""
    seen = set()
    while path.is_symlink():
        name = str(path)
        if name in seen or len(seen) >= 16:
            raise ValueError("unit symlink cycle or limit")
        seen.add(name)
        target = str(path.readlink())
        if target == "/dev/null":
            return None
        if target.startswith("/"):
            dest = root.rstrip("/") + target
        else:
            dest = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
        if not PurePosixPath(dest).is_relative_to(root):
            raise ValueError("unit link leaves selected deployment")
        path = fs.path(dest)
    return path


def executable_evidence(fs, root, source, fields, inspect_scripts):
    checks = []
    for field in fields:
        value = field["value"]
        if not field["key"].startswith("Exec") or not value:
            continue
        try:
            args = shlex.split(value)
            cmd = args[0].lstrip("-+!@:")
        except (ValueError, IndexError):
            continue
        candidates = [cmd]
        if posixpath.basename(cmd) in {"sh", "bash", "dash", "zsh", "ksh", "python", "python3", "env"}:
            candidates.extend(a for a in args[1:] if a.startswith("/"))
        for candidate in dict.fromkeys(candidates):
            if not candidate.startswith("/") or any(mark in candidate for mark in ("%", "$", "\\")):
                continue
            path = resolve_link(fs, root, fs.path(root.rstrip("/") + candidate))
            found = path is not None and path.is_file()
            check = {"directive_source": source, "directive": field["key"], "line": field["line"],
                     "path": candidate, "observed_in_snapshot": found}
            if (inspect_scripts and candidate == cmd and posixpath.basename(cmd) in {"sh", "bash", "dash", "zsh", "ksh"}
                    and "-c" in args[1:] and args.index("-c") + 1 < len(args)):
                check["inline_power_command_candidate"] = bool(POWER_COMMAND.search(args[args.index("-c") + 1]))
            if inspect_scripts and found and path.stat().st_size <= 96 * 1024:
                with path.open("rb") as stream:
                    data = stream.read(96 * 1024)
                if data.startswith(b"#!"):
                    check["script_interpreter"] = data.splitlines()[0].decode("utf-8", "replace")
                    check["static_power_command_hits"] = [
                        {"line": n, "text": line[:300]} for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1)
                        if not line.lstrip().startswith("#") and POWER_COMMAND.search(line)
                    ][:8]
            checks.append(check)
    return checks


def inventory(fs, root, terms, inspect_scripts=False, paths=LOAD_PATH):
    definitions, activation = {}, {}
    locations = [fs.path(root.rstrip("/") + p) for p in paths]
    for folder in locations:
        for entry in entries(folder):
            if entry.name.endswith(SUFFIXES):
                definitions.setdefault(entry.name, entry)
            elif entry.name.endswith((".wants", ".requires")):
                for link in entries(entry):
                    if link.is_symlink():
                        activation.setdefault(link.name, []).append({
                            "trigger": entry.name.rsplit(".", 1)[0], "relation": entry.name.rsplit(".", 1)[1],
                            "path": str(link), "target": str(link.readlink()),
                        })
    rows = []
    for name, entry in definitions.items():
        try:
            unit = resolve_link(fs, root, entry)
            rows_for_unit = [] if unit is None else read_fields(unit)
            dropins = {}
            for location in locations:
                for fragment in entries(location.joinpath(name + ".d")):
                    if fragment.name.endswith(".conf"):
                        dropins.setdefault(fragment.name, fragment)
            fragments = []
            for _, fragment in sorted(dropins.items()):
                resolved = resolve_link(fs, root, fragment)
                fragments.append({"source": str(fragment), "masked": resolved is None,
                                  "fields": [] if resolved is None else read_fields(resolved)})
            sources = [(str(unit or entry), rows_for_unit), *((f["source"], f["fields"]) for f in fragments)]
            checks = [check for source, fields in sources for check in executable_evidence(fs, root, source, fields, inspect_scripts)]
            links = activation.get(name, [])
            declared_targets = {target for field in rows_for_unit
                                if field["section"] == "Install" and field["key"] in {"WantedBy", "RequiredBy"}
                                for target in field["value"].split()}
            actual_targets = {link["trigger"] for link in links}
            triggers = actual_targets or declared_targets
            power_hits = any(POWER_COMMAND.search(f["value"].lstrip("-+!@:")) for _, fields in sources
                             for f in fields if f["key"].startswith("Exec")) or any(
                check.get("static_power_command_hits") or check.get("inline_power_command_candidate") for check in checks
            )
            row = {"unit": name, "source": str(unit or entry), "masked": unit is None,
                   "activation_links": links, "fields": rows_for_unit, "declared_install_targets": sorted(declared_targets),
                   "unit_named_dropins": fragments, "executable_checks": checks,
                   "activation_scope": ("shutdown_target_handler" if triggers and triggers <= SHUTDOWN_TARGETS
                                        else "activation_link_observed" if links else "activation_not_established"),
                   "static_power_command_candidate": bool(power_hits)}
        except (OSError, ValueError) as error:
            row = {"unit": name, "source": str(entry), "error": str(error)}
        rows.append(row)
    by_service = {row["unit"]: row for row in rows if row["unit"].endswith(".service")}
    for row in rows:
        if not row["unit"].endswith((".timer", ".path", ".socket")) or row.get("masked") or "fields" not in row:
            continue
        dest = next((field["value"] for field in row["fields"] if (field["section"], field["key"]) in
                     {("Timer", "Unit"), ("Path", "Unit"), ("Socket", "Service")}), row["unit"].rsplit(".", 1)[0] + ".service")
        row["declared_activates"] = dest
        if dest in by_service:
            by_service[dest].setdefault("activation_units", []).append(
                {"unit": row["unit"], "source": row["source"], "links": row["activation_links"]})
    folded = [term.casefold() for term in terms]
    selected = [row for row in rows if not folded or any(word in json.dumps(row, ensure_ascii=False).casefold()
                                                         for word in folded)]
    if inspect_scripts:
        selected.sort(key=lambda row: (not row.get("static_power_command_candidate"),
                                       not any(word in row["unit"].casefold() for word in folded),
                                       not bool(row.get("activation_links") or row.get("activation_units")),
                                       row["unit"]))
    return selected


def startup_metadata(fs, root):
    evidence = []
    for name in ("/grub/grub.cfg", "/boot/grub/grub.cfg", "/etc/fstab", "/etc/crontab", "/etc/rc.local"):
        path = fs.path(root.rstrip("/") + name)
        if not path.is_file() or path.stat().st_size > 256 * 1024:
            continue
        with path.open("rb") as stream:
            text = stream.read(256 * 1024).decode("utf-8", errors="replace")
        prefixes = ("menuentry", "linux ", "linuxefi ", "set default") if name.endswith(".cfg") else ()
        evidence.append({"source": str(path), "lines": [
            {"line": n, "text": line.strip()[:350]} for n, line in enumerate(text.splitlines(), 1)
            if line.strip() and not line.lstrip().startswith("#")
            and (not prefixes or line.lstrip().startswith(prefixes))
        ][:32]})
    for name in ("/etc/cron.d", "/var/spool/cron/crontabs", "/etc/xdg/autostart", "/var/log/journal"):
        folder = fs.path(root.rstrip("/") + name)
        records = [{"path": str(path)} for path in entries(folder)[:60]]
        if records:
            evidence.append({"source": str(folder), "entries": records})
    return evidence


def inspect(image, volume=None, terms=(), inspect_scripts=False, limit=None):
    from dissect.target import Target

    target = Target.open(str(image))
    views = []
    for index, vol in enumerate(target.volumes):
        if vol.fs is None or (volume is not None and index != volume):
            continue
        fs = vol.fs
        roots = {"/": "volume root"}
        profiles = {}
        for home in entries(fs.path("/home")):
            if not home.is_symlink() and home.is_dir():
                profiles[str(home)] = "user profile"
        for os_dir in entries(fs.path("/ostree/deploy")):
            for deployment in entries(os_dir.joinpath("deploy")):
                if deployment.is_dir() and not deployment.is_symlink():
                    roots[str(deployment)] = "OSTree deployment"
        for parent in ("/overlay", "/overlay/data"):
            for layer in entries(fs.path(parent)):
                for prefix in (layer, layer.joinpath("upper")):
                    if any(entries(prefix.joinpath(path.lstrip("/"))) for path in LOAD_PATH):
                        roots[str(prefix)] = "overlay candidate"
        if inspect_scripts:
            roots.update(profiles)
        for root, kind in roots.items():
            paths = ("/.config/systemd/user", "/.local/share/systemd/user") if kind == "user profile" else LOAD_PATH
            units = inventory(fs, root, terms, inspect_scripts, paths)
            startup = startup_metadata(fs, root) if inspect_scripts and kind != "user profile" else []
            if kind == "user profile":
                startup = [{"source": str(p)} for p in entries(fs.path(root + "/.config/autostart"))[:60]]
            if units or startup:
                views.append({"volume_index": index, "volume": vol.name, "root": root, "kind": kind,
                              "matched_units": len(units), "units": units[:limit], "startup_sources": startup})
    return {"image": str(image), "views": views,
            "scope": "Static snapshots per root. Booted deployment, merged overlay, generic/template drop-ins and actual execution are not established."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--img", required=True)
    parser.add_argument("--volume", type=int)
    parser.add_argument("--term", action="append", default=[])
    parser.add_argument("--boot-chain", action="store_true", help="Link activation and inspect bounded local script contents and boot sources")
    parser.add_argument("--limit", type=int, help="Maximum matching units returned per snapshot")
    parser.add_argument("--out", type=Path, help="Write full JSON to a new file and print an inventory summary")
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be positive")
    report = inspect(args.img, args.volume, args.term, args.boot_chain, args.limit)
    if args.out:
        with args.out.open("x", encoding="utf-8", newline="\n") as file:
            json.dump(report, file, ensure_ascii=False, indent=2)
        print(json.dumps({"report": str(args.out), "views": [
            {key: view[key] for key in ("volume_index", "root", "kind", "matched_units")}
            for view in report["views"]]}, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

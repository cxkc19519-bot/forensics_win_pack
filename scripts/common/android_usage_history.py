#!/usr/bin/env python3
"""Summarize XML Android UsageStats events and current package registration."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import xml.etree.ElementTree as ET


def usage_history(root):
    installed = None
    registry = root / 'system/packages.list'
    if registry.is_file():
        installed = {line.split()[0] for line in registry.read_text(encoding='utf-8', errors='replace').splitlines() if line.strip()}
    events = defaultdict(list)
    for path in (root / 'system/usagestats').glob('*/daily/*'):
        if not path.is_file() or not path.name.isdigit():
            continue
        try:
            tree = ET.parse(path)
        except (OSError, ET.ParseError):
            continue
        for item in tree.iter('event'):
            package = item.get('package')
            try:
                timestamp = int(path.name) + int(item.attrib['time'])
                kind = int(item.attrib['type'])
            except (ValueError, KeyError):
                continue
            if package:
                events[package].append({'time_ms': timestamp, 'event_type': kind, 'file': str(path)})
    for package, entries in events.items():
        last = max(entries, key=lambda item: item['time_ms'])
        yield {'package': package, 'registered': None if installed is None else package in installed, 'events': len(entries), 'last_event': last}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--missing-only', action='store_true')
    args = parser.parse_args()
    for item in sorted(usage_history(args.root), key=lambda item: item['last_event']['time_ms'], reverse=True):
        if not args.missing_only or item['registered'] is False:
            print(json.dumps(item, ensure_ascii=False))


if __name__ == '__main__':
    main()

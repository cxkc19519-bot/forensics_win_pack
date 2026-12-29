#!/usr/bin/env python3
"""Read-only MIME message and Mozilla session snapshots."""
import argparse
import base64
import binascii
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
import hashlib
import json
from pathlib import Path
import plistlib
import re
import sqlite3


class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def read_eml(raw, terms, limit):
    message = BytesParser(policy=policy.default).parsebytes(raw)
    body = message.get_body(preferencelist=('plain', 'html'))
    text = body.get_content() if body else ''
    if body and body.get_content_subtype() == 'html':
        parser = _Text()
        parser.feed(text)
        text = '\n'.join(parser.parts)
    matches = []
    if terms:
        pattern = re.compile('|'.join(re.escape(term) for term in terms), re.I)
        for n, m in enumerate(pattern.finditer(text), 1):
            if n > limit:
                break
            matches.append({'offset': m.start(), 'term': m.group(),
                            'snippet': text[max(0, m.start() - 55):m.end() + 115]})
    return {'subject': str(message.get('Subject', '')), 'date_header': str(message.get('Date', '')),
            'received_headers': [str(value) for value in message.get_all('Received', [])],
            'message_id': str(message.get('Message-ID', '')),
            'attachments': [{'filename': part.get_filename(), 'type': part.get_content_type()}
                            for part in message.iter_attachments()],
            'body_type': body.get_content_type() if body else None, 'body_characters': len(text), 'matches': matches}


def read_mozilla(raw, terms, limit):
    import lz4.block

    if not raw.startswith(b'mozLz40\0') or len(raw) < 12:
        raise ValueError('unsupported Mozilla session header')
    recorded_size = int.from_bytes(raw[8:12], 'little')
    if not 0 < recorded_size <= 64 * 1024 * 1024:
        raise ValueError('Mozilla session declared size exceeds safe bounds')
    body = lz4.block.decompress(raw[8:])
    if len(body) != recorded_size:
        raise ValueError('Mozilla session size mismatch')
    session = json.loads(body)
    entries = []
    tabs = 0
    count = 0
    for wi, window in enumerate(session.get('windows', []), 1):
        for ti, tab in enumerate(window.get('tabs', []), 1):
            tabs += 1
            for ei, entry in enumerate(tab.get('entries', []), 1):
                count += 1
                candidate = {'window': wi, 'tab': ti, 'entry': ei, 'current_for_tab': ei == tab.get('index'),
                             'title': entry.get('title', ''), 'url': entry.get('url', '')}
                if len(entries) < limit and (not terms or any(term.casefold() in (candidate['title'] + ' ' + candidate['url']).casefold() for term in terms)):
                    entries.append(candidate)
    return {'windows': len(session.get('windows', [])), 'tabs': tabs, 'history_entries': count, 'entries': entries}


def read_login_index(raw, terms, limit):
    """Locate browser login records by origin, omitting protected field values."""
    logins = json.loads(raw)['logins']
    rows = []
    for row in logins:
        origin = row.get('hostname', '')
        if terms and not any(term.casefold() in origin.casefold() for term in terms):
            continue
        if len(rows) >= limit:
            break
        rows.append({'origin': origin, 'record_guid': row.get('guid'), 'form_origin': row.get('formSubmitURL'),
                     'last_used_ms': row.get('timeLastUsed'), 'protected_password_present': bool(row.get('encryptedPassword'))})
    return {'profile_records': len(logins), 'records': rows}


def read_metadata(raw, terms, limit):
    """Show selected scalar field types with their JSON pointers."""
    if raw.startswith(b'bplist00') or raw.lstrip().startswith((b'<?xml', b'<plist')):
        document, fmt = plistlib.loads(raw), 'plist'
    else:
        document, fmt = json.loads(raw), 'json'
    fields = []
    todo = [('', document)]
    while todo and len(fields) < limit:
        pointer, item = todo.pop()
        if isinstance(item, (dict, list)):
            children = item.items() if isinstance(item, dict) else enumerate(item)
            todo.extend((pointer + '/' + str(key).replace('~', '~0').replace('/', '~1'), value)
                        for key, value in reversed(list(children)))
            continue
        if terms and not any(term.casefold() in pointer.casefold() for term in terms):
            continue
        field = {'pointer': pointer, 'type': type(item).__name__}
        if item is None or isinstance(item, bool):
            field['value'] = item
        fields.append(field)
    return {'format': fmt, 'fields': fields}


def iter_encoded_records(raw):
    """Find Base64 JSON even when preceding binary metadata resembles Base64."""
    runs = re.compile(rb'[A-Za-z0-9+/]{24,}={0,2}')
    object_start = re.compile(rb'e[w-z0-9+/]')
    for span in runs.finditer(raw):
        token = span.group()
        if len(token) > 2 * 1024 * 1024:
            continue
        for candidate in object_start.finditer(token, 0, min(len(token), 4096)):
            start = candidate.start()
            sequence = token[start:]
            if len(sequence) < 24:
                break
            try:
                decoded = base64.b64decode(sequence + b'=' * (-len(sequence) % 4), validate=True)
                if not decoded.startswith(b'{'):
                    continue
                record = json.loads(decoded.decode('utf-8'))
            except (ValueError, binascii.Error, RecursionError):
                continue
            if isinstance(record, dict):
                yield span.start() + start, len(sequence), record
                break


def read_encoded_records(raw, terms, limit):
    """Find literal terms in Base64-encoded UTF-8 JSON records carved from a file."""
    if not terms or any(not term for term in terms):
        raise ValueError('a literal search term is required for carved records')
    pattern = re.compile('|'.join(re.escape(term) for term in terms), re.I)
    hits = []
    decoded = 0
    for offset, encoded_bytes, record in iter_encoded_records(raw):
        decoded += 1
        for key, value in record.items():
            if not isinstance(value, str) or len(hits) >= limit:
                continue
            hit = pattern.search(value)
            if hit is not None:
                identity = {k: record[k] for k in ('id', 'date', 'title', 'timestamp')
                            if isinstance(record.get(k), (int, str)) and len(str(record[k])) <= 160}
                hits.append({'offset': offset, 'encoded_bytes': encoded_bytes,
                             'record': identity, 'field': key,
                             'snippet': value[max(0, hit.start() - 70):hit.end() + 90]})
    return {'scope': 'Carved records, including possible historical copies; live status not established.',
            'decoded_objects': decoded, 'matches': hits}


def read_calendar(raw, terms, limit):
    """Read recognized calendar-event tables from a standalone SQLite snapshot."""
    if not raw.startswith(b'SQLite format 3\0'):
        raise ValueError('not a SQLite calendar database')
    aliases = {
        'event_id': ('scheduleid', 'eventid', 'uid', 'id', '_id'),
        'title': ('summary', 'title', 'subject'),
        'description': ('description', 'notes'),
        'start': ('dtstart', 'starttime', 'start', 'startdate'),
        'end': ('dtend', 'endtime', 'end', 'enddate'),
        'deleted': ('isdeleted', 'deleted'),
        'ical': ('ics', 'ical', 'icalendar'),
    }
    quote = lambda value: '"' + value.replace('"', '""') + '"'
    rows = []
    tables = []
    with sqlite3.connect(':memory:') as db:
        db.deserialize(raw)
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        for table, in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
            available = {row[1].casefold(): row[1] for row in db.execute(f'PRAGMA table_info({quote(table)})')}
            fields = {role: next((available[x] for x in keys if x in available), None) for role, keys in aliases.items()}
            fields = {role: name for role, name in fields.items() if name}
            if not {'title', 'start'} <= fields.keys():
                continue
            tables.append({'name': table, 'fields': fields})
            cols = ','.join(map(quote, fields.values()))
            for values in db.execute(f'SELECT {cols} FROM {quote(table)} LIMIT 10001'):
                row = dict(zip(fields, values))
                event = {role: value for role, value in row.items() if value is None or isinstance(value, (str, int, float))}
                ical = event.pop('ical', '')
                if event.get('deleted') not in (None, 0, '0', '', False):
                    continue
                if terms and not any(t.casefold() in str(event.get('title', '')).casefold() + ' ' +
                                     str(event.get('description', '')).casefold() for t in terms):
                    continue
                if len(rows) == limit:
                    break
                if isinstance(ical, str):
                    event['ical_event_fields'] = [line for payload in re.findall(r'BEGIN:VEVENT\r?\n(.*?)\r?\nEND:VEVENT', ical, re.S)
                                                  for line in payload.splitlines()
                                                  if line.startswith(('DTSTART', 'DTEND', 'DTSTAMP', 'RRULE'))][:12]
                rows.append({'table': table, **event})
    return {'tables': tables, 'events': rows, 'scope': 'Standalone SQLite snapshot; WAL state and numeric time units require source verification.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    readers = {'eml': read_eml, 'mozilla-session': read_mozilla, 'mozilla-login-index': read_login_index,
               'metadata': read_metadata, 'encoded-records': read_encoded_records, 'calendar-sqlite': read_calendar}
    parser.add_argument('kind', choices=readers)
    parser.add_argument('input', type=Path)
    parser.add_argument('--term', action='append', default=[])
    parser.add_argument('--limit', type=int, default=25)
    args = parser.parse_args()
    if args.limit < 1 or args.input.stat().st_size > 64 * 1024 * 1024:
        parser.error('positive result limit and input file at most 64 MiB required')
    raw = args.input.read_bytes()
    reader = readers[args.kind]
    data = reader(raw, args.term, args.limit)
    print(json.dumps({'source': str(args.input), 'sha256': hashlib.sha256(raw).hexdigest(), **data},
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

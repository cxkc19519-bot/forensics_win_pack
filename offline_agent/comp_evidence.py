"""Prepare reusable, read-only Windows evidence and keep supplied credentials process-local."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
from pathlib import Path

CACHE_VERSION = 2
URL = re.compile(r"(?:https?|ftp)://[^\s<>\"']+", re.I)
VOLUME_LABEL = re.compile(r"^\s*(?:veracrypt(?:\s*(?:密码|口令|password))?|(?:加密)?容器(?:密码|口令)|volume\s+password)\s*[:：=]\s*(.+?)\s*$", re.I)


def validate_credentials(value):
    if value is None:
        return {}
    if not isinstance(value, dict) or value.keys() - {'windows_user', 'windows_password', 'volume_password'}:
        raise ValueError('无效的检材凭证字段')
    if any(not isinstance(v, str) or len(v) > 512 or any(c in v for c in '\x00\r\n') for v in value.values()):
        raise ValueError('凭证字段须为单行文本且长度不超过 512 字符')
    result = {k: v for k, v in value.items() if v}
    if result.get('windows_user') and not result.get('windows_password'):
        raise ValueError('填写 Windows 账户名时也须提供登录口令')
    return result


def _match_sam_account(target, password, username=''):
    from Crypto.Hash import MD4

    nt = MD4.new(password.encode('utf-16-le')).hexdigest()
    try:
        matches = [str(row.username) for row in target.sam()
                   if str(row.nt).casefold() == nt
                   and (not username or str(row.username).casefold() == username.casefold())]
    except Exception:
        return None, 'SAM account verification unavailable'
    if len(matches) != 1:
        return None, 'SAM password matches multiple accounts' if matches else 'SAM password matches no account'
    if not matches[0].strip() or matches[0] == 'None':
        return None, 'Matching SAM account has no usable name'
    return matches[0], 'SAM verified'


def _fingerprint(image):
    path = image.resolve(strict=True)
    stat = path.stat()
    with path.open('rb') as file:
        start = file.read(65536)
        file.seek(max(0, stat.st_size - 65536))
        end = file.read(65536)
    return {'path': str(path), 'size': stat.st_size, 'mtime_ns': stat.st_mtime_ns,
            'edge_sha256': hashlib.sha256(start + end).hexdigest()}


def powershell_history(data):
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        text = data.decode('utf-16')
    elif b'\x00' in data[:128]:
        text = data.decode('utf-16-le')
    else:
        text = data.decode('utf-8-sig')
    lines = text.splitlines()
    matches = []
    for number, line in enumerate(lines, 1):
        hits = [m.group() for m in URL.finditer(line)]
        if hits:
            matches.append({'line': number, 'urls': hits})
    return {'lines': len(lines), 'url_lines': len(matches), 'url_occurrences': sum(len(row['urls']) for row in matches), 'matches': matches}


def _atomic_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            json.dump(data, file, ensure_ascii=False, indent=2)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _save_histories(target):
    histories = []
    for detail in target.user_details.all_with_home():
        source = detail.home_path.joinpath('AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt')
        try:
            if source.stat().st_size > 4 * 1024 * 1024:
                continue
            data = source.read_bytes()
            stats = powershell_history(data)
        except (OSError, UnicodeError):
            continue
        histories.append({'source': str(source), 'sha256': hashlib.sha256(data).hexdigest(), **stats})
    return histories


def _candidate_paths(work):
    path = work / 'ext/CONTAINER_CANDIDATES.txt'
    if not path.is_file():
        return []
    return list(dict.fromkeys(fields[1] for line in path.read_text(encoding='utf-8-sig').splitlines()
                             if len(fields := line.split('\t')) > 1 and fields[0].isdigit()))[:12]


def _bounded_digest(obj, size, remaining, cache_root, original_name):
    if not 0 <= size <= min(32 * 1024 * 1024, remaining):
        return {}, remaining
    digest = hashlib.sha256()
    total = 0
    cache_root.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=cache_root, delete=False) as out:
            temporary = Path(out.name)
            with obj.open('rb') as stream:
                while block := stream.read(1024 * 1024):
                    total += len(block)
                    if total > size:
                        raise ValueError('volume file exceeded declared size')
                    digest.update(block)
                    out.write(block)
        if total != size:
            return {}, remaining - total
        checksum = digest.hexdigest()
        name = re.split(r'[/\\]', original_name)[-1]
        name = re.sub(r'[:*?"<>|\x00-\x1f]', '_', name).rstrip('. ') or 'file'
        destination = cache_root / checksum / name
        if not destination.resolve().is_relative_to(cache_root.resolve()):
            raise ValueError('unsafe cached file path')
        destination.parent.mkdir(parents=True, exist_ok=True)
        os.replace(temporary, destination)
        return {'sha256': checksum, 'cached_path': 'work/' + destination.relative_to(cache_root.parent.parent).as_posix()}, remaining - total
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _digest_recycled(fs, remaining, cache_root):
    from scripts.common.veracrypt_offline import recycle_records

    files = []
    for item in recycle_records(fs):
        if len(files) >= 32:
            break
        files.append(item)
        if not item['exists'] or not 0 <= item['size'] <= min(32 * 1024 * 1024, remaining):
            continue
        try:
            obj = fs.path(item['data'])
            if obj.is_dir() or obj.stat().st_size != item['size']:
                continue
            digest, remaining = _bounded_digest(obj, item['size'], remaining, cache_root, item['original'])
            item.update(digest)
        except (OSError, ValueError):
            continue
    return files, remaining


def _inventory_live(fs, remaining, cache_root):
    files, directories, visited = [], [(fs.path('/'), 0)], 0
    while directories and visited < 512:
        directory, depth = directories.pop()
        try:
            for obj in directory.iterdir():
                if visited >= 512:
                    break
                visited += 1
                if obj.name.startswith('$') or obj.is_symlink():
                    continue
                try:
                    if obj.is_dir():
                        if depth < 3:
                            directories.append((obj, depth + 1))
                    elif obj.is_file():
                        size = obj.stat().st_size
                        record = {'path': str(obj), 'size': size}
                        if len(files) < 32:
                            digest, remaining = _bounded_digest(obj, size, remaining, cache_root, obj.name)
                            record.update(digest)
                        files.append(record)
                except (OSError, ValueError):
                    continue
        except (OSError, ValueError):
            continue
    return files, remaining


def _validate_cached_payloads(report, work):
    root = (work / 'verified_volume_files' / report['image']['edge_sha256']).resolve()
    for volume in report['volumes'].values():
        for row in volume['live_files'] + volume['recycled_files']:
            if not (rel := row.get('cached_path')):
                continue
            path = (work / rel.removeprefix('work/')).resolve()
            try:
                valid = path.is_relative_to(root) and path.stat().st_size == row['size']
                if valid:
                    with path.open('rb') as stream:
                        valid = hashlib.file_digest(stream, 'sha256').hexdigest() == row['sha256']
            except OSError:
                valid = False
            if not valid:
                row.pop('cached_path', None)


def prepare(work, image, credentials):
    """Return a source-bound artifact index and transient volume references."""
    from dissect.target import Target
    from scripts.common.veracrypt_offline import VeraCryptStream, _open_filesystem, find_header
    from scripts.common.windows_clipboard import recover_clipboard

    logging.getLogger('dissect.target.plugins.os.windows.credential.credhist').setLevel(logging.ERROR)
    image = Path(image)
    identity = _fingerprint(image)
    index_file = work / 'verified_evidence.json'
    cached = {}
    if index_file.is_file():
        try:
            cached = json.loads(index_file.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            pass
    reusable = (isinstance(cached, dict) and cached.get('version') == CACHE_VERSION
                and cached.get('image') == identity and isinstance(cached.get('powershell'), list)
                and isinstance(cached.get('volumes'), dict))
    paths = _candidate_paths(work)
    if reusable and not credentials and cached.get('candidate_paths') == paths:
        _validate_cached_payloads(cached, work)
        return cached, {}
    target = Target.open(str(image))
    report = cached if reusable else {'version': CACHE_VERSION, 'image': identity,
                                     'powershell': _save_histories(target), 'volumes': {}}
    report['candidate_paths'] = paths
    authorized = {}
    windows_password = credentials.get('windows_password')
    if windows_password:
        username = credentials.get('windows_user', '').strip()
        account, status = _match_sam_account(target, windows_password, username)
        report.pop('windows_credential_account', None)
        if account:
            authorized[account.casefold()] = [windows_password]
            report['windows_credential_account'] = account
        elif username:
            # An explicitly scoped historical password can still be authenticated by DPAPI.
            authorized[username.casefold()] = [windows_password]
            status += '; account-scoped DPAPI verification required'
        report['windows_credential'] = status
    if not paths:
        _validate_cached_payloads(report, work)
        _atomic_json(index_file, report)
        return report, {}

    clipboard = []
    if authorized or not windows_password:
        clipboard = recover_clipboard(target, [], user_candidates=authorized,
                                      restrict_to_candidates=bool(windows_password))
    report['clipboard'] = [{k: item[k] for k in ('source', 'user', 'timestamp', 'status', 'masterkey_guid') if k in item}
                           for item in clipboard]
    candidates = {}
    if password := credentials.get('volume_password'):
        candidates[password] = 'user-supplied volume credential'
    for item in clipboard:
        if item['status'] != 'verified':
            continue
        for line in item['text'].splitlines():
            if match := VOLUME_LABEL.fullmatch(line):
                candidates.setdefault(match[1], item['source'])
    refs = {}
    values = list(candidates)[:8]
    remaining = 64 * 1024 * 1024
    cache_root = work / 'verified_volume_files' / identity['edge_sha256']
    for path in paths if values else ():
        try:
            obj = target.fs.path(path)
            size = obj.stat().st_size
            with obj.open('rb') as stream:
                result = find_header(stream, size, values, ['sha512', 'sha256', 'blake2s'])
                if result is None:
                    continue
                number, header = result
                password = values[number - 1]
                ref = 'LOCAL_VOLUME_CREDENTIAL_' + hashlib.sha256(path.encode('utf-8')).hexdigest()[:12].upper()
                fs = _open_filesystem(VeraCryptStream(stream, header))
                files, remaining = _digest_recycled(fs, remaining, cache_root)
                live, remaining = _inventory_live(fs, remaining, cache_root)
                report['volumes'][path] = {'path': path, 'format': 'VeraCrypt', 'prf': header.prf,
                                            'filesystem': fs.__type__, 'credential_source': candidates[password],
                                            'credential_ref': ref, 'recycled_files': files, 'live_files': live}
                refs[ref] = password
        except (OSError, ValueError):
            continue
    _validate_cached_payloads(report, work)
    _atomic_json(index_file, report)
    return report, refs


def _mentioned_file(name, question):
    basename = re.split(r'[/\\]', name)[-1].casefold()
    stem = basename.rsplit('.', 1)[0]
    return basename in question.casefold() or (len(stem) >= 4 and stem in question.casefold())


def context_for(report, question, refs):
    if not report:
        return ''
    lines = []
    if re.search(r'powershell|psreadline|命令历史|命令行', question, re.I):
        for row in report['powershell'][:6]:
            summary = {k: row[k] for k in ('source', 'sha256', 'lines', 'url_lines', 'url_occurrences')}
            summary['matched_line_numbers'] = [item['line'] for item in row['matches'][:80]]
            lines.append('完整 PSReadLine 文件扫描：' + json.dumps(summary, ensure_ascii=False))
    volumes = report['volumes']
    relevant_files = [(volume, item) for volume in volumes.values() for item in volume['recycled_files']
                      if _mentioned_file(item['original'], question)]
    relevant_live = [(volume, item) for volume in volumes.values() for item in volume['live_files']
                     if _mentioned_file(item['path'], question)]
    container_query = re.search(r'veracrypt|加密容器|加密卷|加密磁盘|回收站', question, re.I)
    if container_query or relevant_files or relevant_live:
        for volume in list(volumes.values())[:6]:
            data = {k: v for k, v in volume.items() if k not in ('recycled_files', 'live_files', 'credential_ref')}
            asks_credential = re.search(r'(?:密码|口令)\s*(?:是(?:什么|多少)|为多少|[？?])|what\s+is.{0,60}\bpassword\b', question, re.I)
            if volume['credential_ref'] in refs and asks_credential and not (relevant_files or relevant_live):
                data['live_credential_reference'] = volume['credential_ref']
            lines.append('已验证卷头和文件系统：' + json.dumps(data, ensure_ascii=False))
        selected = relevant_files or [(v, f) for v in volumes.values() for f in v['recycled_files']][:6]
        for volume, item in selected[:8]:
            lines.append('回收站原路径、载荷配对及原地校验：' + json.dumps({'volume': volume['path'], **item}, ensure_ascii=False))
        for volume, item in relevant_live[:8]:
            lines.append('容器内现存文件及原地校验：' + json.dumps({'volume': volume['path'], **item}, ensure_ascii=False))
        if not volumes:
            lines.append('尚无已验证的容器。凭证状态：' + report.get('windows_credential', '本次未提供 Windows 用户凭证'))
            lines.extend('受保护剪贴板记录：' + json.dumps(row, ensure_ascii=False) for row in report.get('clipboard', [])[:4])
    if lines:
        lines.append('完整结构化证据索引：work/verified_evidence.json。取证索引只提供观察结果，每题独立核对对象和统计口径。')
    return '\n'.join(lines)


def verified_draft(report, question, refs):
    """Resolve only explicit operations with one verified artifact match."""
    if not report:
        return None
    q = question.casefold()
    volumes = list(report['volumes'].values())
    suffix = re.search(r'(?<![a-z0-9])sha[-\s]?256(?![a-z0-9]).{0,22}?([前后末])\s*(\d{1,2})\s*(?:位|个字符)', q)
    if suffix and 1 <= (length := int(suffix[2])) <= 64 and re.search(r'veracrypt|容器|加密卷|回收站', q):
        matched = []
        for volume in volumes:
            for files, name_key in ((volume['recycled_files'], 'original'), (volume['live_files'], 'path')):
                for item in files:
                    name = re.split(r'[/\\]', item[name_key])[-1]
                    if re.search(r'(?<![\w.-])' + re.escape(name.casefold()) + r'(?![\w.-])', q) and item.get('sha256'):
                        matched.append((volume, item, name_key))
        if len(matched) != 1:
            return None
        volume, item, name_key = matched[0]
        answer = item['sha256'][:length] if suffix[1] == '前' else item['sha256'][-length:]
        return {'answer': answer.upper() if '大写' in q else answer,
                'steps': '验证卷头后，只读定位文件并对完整文件数据流计算 SHA-256，按题干截取所需位数。',
                'evidence': f"{volume['path']} -> {item[name_key]}",
                'raw_evidence': json.dumps(item, ensure_ascii=False)}
    explicit_password = re.search(r'(?:密码|口令)\s*(?:是(?:什么|多少)|为多少|[？?])', q)
    if 'veracrypt' in q and explicit_password and len(volumes) == 1:
        volume = volumes[0]
        ref = volume['credential_ref']
        if ref in refs:
            return {'answer': ref,
                    'steps': '按来源取得容器凭证，本机验证卷头并确认解密后文件系统。',
                    'evidence': f"{volume['path']} -> {volume['credential_source']}",
                    'raw_evidence': json.dumps({k: volume[k] for k in ('path', 'format', 'prf', 'filesystem', 'credential_source', 'credential_ref')}, ensure_ascii=False)}
    return None

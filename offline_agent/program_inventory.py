"""Inventory assigned program evidence without executing samples."""
from pathlib import Path
import re
import zipfile


def inventory(paths):
    names, unreadable = set(), []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            unreadable.append(str(path))
            continue
        if path.is_dir():
            names.update(p.name.casefold() for p in path.rglob('*') if p.is_file())
        elif zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                names.update(Path(p.replace('\\', '/')).name.casefold() for p in archive.namelist() if not p.endswith('/'))
        elif path.suffix.lower() in ('.rar', '.7z', '.tar', '.gz'):
            unreadable.append(str(path))
        else:
            names.add(path.name.casefold())
    return names, unreadable


def describe_question(question, names, unreadable):
    requested = set(re.findall(r'(?i)[a-z0-9_][a-z0-9_.-]*\.(?:exe|dll|elf|apk|so)(?![\w.])', question))
    if not requested:
        return ''
    lines = ['Assigned evidence file inventory (names only; embedded/generated files may be absent from this inventory):']
    lines.extend(f'  {name}: {"present" if name.casefold() in names else "not found as an assigned file"}' for name in sorted(requested))
    lines.append('Available names: ' + ', '.join(sorted(names)[:100]))
    if unreadable:
        lines.append('Unindexed sources: ' + ', '.join(unreadable))
    lines.append('Verify the primary sample identity before analysis. A different filename requires independent evidence of equivalence; generated filenames require proof of the generating parent.')
    primary = re.search(r'(?i)(?:分析|逆向|analy[sz]e|inspect)\s*(?:检材|文件|程序|样本|the\s+(?:file|program|sample))?\s*[`"“]?([a-z0-9_][a-z0-9_.-]*\.(?:exe|dll|elf|apk|so))(?![\w.])', question)
    if primary and primary[1].casefold() not in names:
        lines.append(f'[PRIMARY_SAMPLE_MISSING] {primary[1]}')
    return '\n'.join(lines)

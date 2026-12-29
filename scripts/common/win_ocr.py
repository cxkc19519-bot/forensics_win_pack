#!/usr/bin/env python3
"""
100% offline Windows batch OCR CLI (single image or directory).
Engine 1 (Primary): rapidocr-onnxruntime (high accuracy on Chinese, digits, tilted screenshots).
Engine 2 (Zero-pip fallback): Windows 10/11 built-in WinRT OCR via PowerShell.

Usage:
  python scripts/common/win_ocr.py --input <image_or_dir> [--recursive] [--json] [--out FILE]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp", ".gif"}

PS_WINRT_SCRIPT = r"""
param([string]$ImgPath)
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function Await($WinRtTask, $ResultType) {
    $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}
$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($ImgPath)) ([Windows.Storage.StorageFile])
$stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
$result = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
$result.Lines | ForEach-Object { $_.Text }
"""


def natural_key(path: Path) -> list:
    parts = re.split(r"(\d+)", path.name)
    return [int(p) if p.isdigit() else p.lower() for p in parts]


def collect_images(target: Path, recursive: bool, limit: int) -> list[Path]:
    if target.is_file():
        return [target]
    if not target.is_dir():
        return []
    it = target.rglob("*") if recursive else target.iterdir()
    files = [p for p in it if p.is_file() and p.suffix.lower() in IMAGE_EXTS]
    files.sort(key=natural_key)
    if limit > 0:
        files = files[:limit]
    return files


def image_digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            sha.update(chunk)
    return sha.hexdigest()


def ocr_with_rapidocr(images: list[Path]):
    from rapidocr_onnxruntime import RapidOCR  # type: ignore

    engine = RapidOCR()
    for img in images:
        try:
            res, _ = engine(str(img))
            lines = [item[1].strip() for item in (res or []) if len(item) >= 2 and str(item[1]).strip()]
            yield {"file": str(img), "lines": lines, "text": " | ".join(lines), "error": None}
        except Exception as e:
            yield {"file": str(img), "lines": [], "text": "", "error": str(e)}


def ocr_with_winrt(images: list[Path]):
    for img in images:
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command", PS_WINRT_SCRIPT, "-ImgPath", str(img)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            if r.returncode != 0:
                yield {"file": str(img), "lines": [], "text": "", "error": (r.stderr or "winrt_err")[:120]}
            else:
                lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
                yield {"file": str(img), "lines": lines, "text": " | ".join(lines), "error": None}
        except Exception as e:
            yield {"file": str(img), "lines": [], "text": "", "error": str(e)}


def main() -> None:
    ap = argparse.ArgumentParser(description="Offline Windows batch OCR (RapidOCR / WinRT fallback)")
    ap.add_argument("--input", "-i", required=True, help="Image file or directory")
    ap.add_argument("--recursive", "-r", action="store_true", help="Scan directory recursively")
    ap.add_argument("--limit", type=int, default=0, help="Max images to process (0 = all)")
    ap.add_argument("--offset", type=int, default=0, help="Skip this many images after optional SHA-256 deduplication")
    ap.add_argument("--json", action="store_true", help="Output JSON array")
    ap.add_argument("--out", "-o", default="", help="Optional output file path")
    ap.add_argument("--cache", type=Path, help="Incremental JSONL OCR cache, reused by SHA-256 after interrupted runs")
    ap.add_argument("--dedupe", action="store_true", help="Process each identical file hash once and report duplicate paths")
    args = ap.parse_args()

    target = Path(args.input).expanduser().resolve()
    images = collect_images(target, args.recursive, 0)
    if not images:
        print(f"[ERROR] No images found under: {target}", file=sys.stderr)
        sys.exit(1)

    hashes = {str(p): image_digest(p) for p in images} if args.cache or args.dedupe else {}
    duplicates = {}
    if args.dedupe:
        unique = {}
        for p in images:
            digest = hashes[str(p)]
            if digest in unique:
                duplicates.setdefault(str(unique[digest]), []).append(str(p))
            else:
                unique[digest] = p
        images = list(unique.values())
    if args.offset < 0 or args.limit < 0:
        ap.error('offset and limit must be nonnegative')
    images = images[args.offset:]
    if args.limit > 0:
        images = images[:args.limit]
    cached = {}
    if args.cache and args.cache.exists():
        for line in args.cache.read_text(encoding='utf-8').splitlines():
            try:
                item = json.loads(line)
                if not item.get('error'):
                    cached[item['sha256']] = item
            except (ValueError, KeyError):
                continue
    pending = [p for p in images if hashes.get(str(p)) not in cached]
    try:
        import rapidocr_onnxruntime  # noqa: F401
        results = ocr_with_rapidocr(pending) if pending else []
    except ImportError:
        if sys.platform == "win32":
            results = ocr_with_winrt(pending)
        else:
            print("[ERROR] rapidocr-onnxruntime not installed (on macOS use scripts/common/macos_ocr.py)", file=sys.stderr)
            sys.exit(1)

    fresh = {}
    for item in results:
        digest = hashes.get(item['file'])
        if digest:
            item['sha256'] = digest
        fresh[item['file']] = item
        if args.cache:
            args.cache.parent.mkdir(parents=True, exist_ok=True)
            with args.cache.open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(item, ensure_ascii=False) + '\n')
    data = []
    for p in images:
        item = dict(cached.get(hashes.get(str(p)), fresh.get(str(p), {})))
        item['file'] = str(p)
        if args.dedupe:
            item['duplicates'] = duplicates.get(str(p), [])
        data.append(item)
    if args.json:
        output = json.dumps(data, ensure_ascii=False, indent=2)
    else:
        lines_out = []
        for item in data:
            name = Path(item["file"]).name
            if item.get("error"):
                lines_out.append(f"{name}\t[ERR:{item['error']}]")
            else:
                lines_out.append(f"{name}\t{item['text']}")
        output = "\n".join(lines_out)

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(output + "\n", encoding="utf-8")
        print(f"[OK] OCR {len(data)} images -> {out_p}")
    else:
        print(output)


if __name__ == "__main__":
    main()

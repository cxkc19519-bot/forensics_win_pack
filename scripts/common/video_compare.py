"""Compare existing local videos by sampled pictures, OCR, and decoded audio."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import cv2
import numpy as np

RATE = 16000
PIPE_LIMIT = 128 * 1024**2


def decoder(explicit=None, distro=None):
    native = explicit or shutil.which("ffmpeg")
    candidates = [(native,)] if native and not distro else []
    wsl = shutil.which("wsl.exe") if os.name == "nt" else None
    if wsl and (not explicit or distro):
        if distro:
            names = [distro]
        else:
            try:
                listing = subprocess.check_output([wsl, "--list", "--quiet"], timeout=5)
                names = listing.decode("utf-16-le" if b"\0" in listing else "utf-8").strip("\ufeff").splitlines()
            except (OSError, ValueError, subprocess.SubprocessError):
                names = []
        candidates.extend((wsl, "--distribution", name.strip(), "--exec", "ffmpeg") for name in names if name.strip())
    for argv in candidates:
        try:
            check = subprocess.run([*argv, "-version"], capture_output=True, timeout=10)
            if check.returncode == 0 and check.stdout.startswith(b"ffmpeg version"):
                return argv
        except (OSError, subprocess.SubprocessError):
            continue
    return ()


def decode_audio(path, backend, duration):
    if not backend:
        return None, "FFmpeg unavailable"
    pipe = len(backend) > 1
    if pipe and path.stat().st_size > PIPE_LIMIT:
        return None, "WSL pipe input exceeds 128 MiB; use native FFmpeg"
    try:
        args = [*backend, "-nostdin", "-hide_banner", "-loglevel", "error",
                "-protocol_whitelist", "file,pipe" if not pipe else "pipe",
                "-i", "pipe:0" if pipe else str(path), "-map", "0:a:0", "-vn", "-t", str(duration),
                "-ac", "1", "-ar", str(RATE), "-f", "s16le", "pipe:1"]
        if pipe:
            with path.open("rb") as source:
                run = subprocess.run(args, stdin=source, capture_output=True, timeout=45)
        else:
            run = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
        if run.returncode or not run.stdout:
            return None, run.stderr.decode("utf-8", errors="replace").strip()[-400:] or "no decoded audio"
        return np.frombuffer(run.stdout, dtype="<i2").astype(np.float64), None
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc)


def compare_audio(ref, candidate):
    count = min(len(ref), len(candidate))
    if count < RATE // 2:
        return {"status": "too_short"}
    a, b = ref[:count], candidate[:count]
    a, b = a - a.mean(), b - b.mean()
    if min(a.std(), b.std()) < 1:
        return {"status": "insufficient_audio_signal"}
    size = 1 << (2 * count - 1).bit_length()
    cross = np.fft.irfft(np.fft.rfft(a, size) * np.fft.rfft(b, size).conj(), size)
    lags = np.arange(-RATE // 2, RATE // 2 + 1)
    lag = int(lags[np.argmax(cross[lags])])
    a = a[max(lag, 0):count + min(lag, 0)]
    b = b[max(-lag, 0):count + min(-lag, 0)]
    if min(a.std(), b.std()) < 1:
        return {"status": "insufficient_audio_signal"}
    return {"status": "compared", "seconds": round(len(a) / RATE, 3),
            "lag_ms": round(lag * 1000 / RATE, 3),
            "correlation": round(float(np.corrcoef(a, b)[0, 1]), 6)}


def read_frames(path, times, ocr):
    cap = cv2.VideoCapture(str(path))
    try:
        if not cap.isOpened():
            raise ValueError(f"video cannot be opened: {path.name}")
        fps = cap.get(cv2.CAP_PROP_FPS)
        frames = cap.get(cv2.CAP_PROP_FRAME_COUNT)
        duration = frames / fps if fps > 0 else 0
        if not np.isfinite(duration) or duration <= 0:
            raise ValueError(f"video time base unavailable: {path.name}")
        if times is None:
            return duration
        pictures = {}
        text = {}
        ocr_samples = {times[i] for i in (0, len(times) // 2, len(times) - 1)}
        for seconds in times:
            if seconds >= duration or not cap.set(cv2.CAP_PROP_POS_MSEC, seconds * 1000):
                continue
            ok, frame = cap.read()
            if not ok:
                continue
            pictures[seconds] = cv2.resize(frame, (480, 270), interpolation=cv2.INTER_AREA)
            if ocr and seconds in ocr_samples:
                normalized = cv2.resize(frame, (960, 540), interpolation=cv2.INTER_AREA)
                hits, _ = ocr(normalized)
                text[seconds] = [{"text": hit[1], "confidence": round(float(hit[2]), 3)} for hit in hits or []]
        return duration, pictures, text
    finally:
        cap.release()


def image_metrics(a, b):
    mae = float(np.abs(a.astype(np.float32) - b).mean())
    a, b = [cv2.cvtColor(f, cv2.COLOR_BGR2GRAY).astype(np.float64) for f in (a, b)]

    def blur(frame):
        return cv2.GaussianBlur(frame, (11, 11), 1.5)

    ma, mb = blur(a), blur(b)
    va, vb = blur(a * a) - ma * ma, blur(b * b) - mb * mb
    covariance = blur(a * b) - ma * mb
    ssim = (2 * ma * mb + 6.5025) * (2 * covariance + 58.5225)
    ssim /= (ma * ma + mb * mb + 6.5025) * (va + vb + 58.5225)
    return round(mae, 4), round(float(ssim.mean()), 6)


def file_id(path):
    with path.open("rb") as file:
        return {"path": str(path), "sha256": hashlib.file_digest(file, "sha256").hexdigest()}


def compare(reference, candidates, *, samples=11, max_seconds=120, ffmpeg=None, wsl_distro=None, use_ocr=True):
    backend = decoder(ffmpeg, wsl_distro)
    ocr, ocr_status = None, "disabled"
    if use_ocr:
        try:
            from rapidocr_onnxruntime import RapidOCR
            ocr = RapidOCR()
            ocr_status = "available"
        except (ImportError, RuntimeError, OSError) as exc:
            ocr_status = f"unavailable: {exc}"
    duration = read_frames(reference, None, None)
    within = min(duration, max_seconds)
    times = [round(float(t), 5) for t in np.linspace(within * .025, within * .95, samples)]
    _, ref_frames, ref_text = read_frames(reference, times, ocr)
    if not ref_frames:
        raise ValueError("no reference frames decoded at the sampling points")
    ref_audio, ref_error = decode_audio(reference, backend, within)
    rows = []
    for path in candidates:
        row = file_id(path)
        rows.append(row)
        try:
            length, frames, captions = read_frames(path, times, ocr)
        except (OSError, ValueError, cv2.error) as exc:
            row["video_error"] = str(exc)
        else:
            metrics = [{"seconds": t, "mae": m, "ssim": s} for t in times if t in frames and t in ref_frames
                       for m, s in [image_metrics(ref_frames[t], frames[t])]]
            row.update(duration_seconds=round(length, 4), frames=metrics, ocr=captions)
            if metrics:
                row["median_ssim"] = round(float(np.median([m["ssim"] for m in metrics])), 6)
                row["median_mae"] = round(float(np.median([m["mae"] for m in metrics])), 4)
        decoded, error = decode_audio(path, backend, within)
        row["audio"] = (compare_audio(ref_audio, decoded) if ref_audio is not None and decoded is not None else
                        {"status": "unavailable", "reason": error or ref_error})
    return {"reference": {**file_id(reference), "duration_seconds": round(duration, 4),
                          "ocr": ref_text, "audio_error": ref_error},
            "sample_seconds": times, "audio_backend": backend, "ocr_status": ocr_status,
            "scope": "Aligned timeline sampling; audio lag search ±500 ms. Review all requested modalities and coverage. Identical SHA-256 values are copies. Different cuts or offsets may require separate alignment.",
            "candidates": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--candidates", type=Path, nargs="+", required=True)
    parser.add_argument("--samples", type=int, default=11)
    parser.add_argument("--max-seconds", type=float, default=120)
    parser.add_argument("--ffmpeg", help="Native FFmpeg executable or command")
    parser.add_argument("--wsl-distro", help="Use FFmpeg from an installed WSL distribution")
    parser.add_argument("--no-ocr", action="store_true")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if not 3 <= args.samples <= 40 or not 1 <= args.max_seconds <= 120 or len(args.candidates) > 12:
        parser.error("use 3–40 samples, 1–120 seconds, and at most 12 candidates")
    paths = [args.reference.resolve(), *(p.resolve() for p in args.candidates)]
    if any(not p.is_file() for p in paths):
        parser.error("all inputs must be existing local files")
    try:
        report = compare(paths[0], paths[1:], samples=args.samples, max_seconds=args.max_seconds,
                         ffmpeg=args.ffmpeg, wsl_distro=args.wsl_distro, use_ocr=not args.no_ocr)
        payload = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)
        if args.out:
            with args.out.open("x", encoding="utf-8", newline="\n") as file:
                file.write(payload + "\n")
            summary = []
            for row in report["candidates"]:
                ocr_lines = list(dict.fromkeys(item["text"] for lines in row.get("ocr", {}).values() for item in lines))
                summary.append({"file": Path(row["path"]).name, "sha256": row["sha256"],
                                "frames_compared": len(row.get("frames", [])), "median_ssim": row.get("median_ssim"),
                                "audio": row["audio"], "ocr_examples": ocr_lines[:8],
                                "video_error": row.get("video_error")})
            print(json.dumps({"report": str(args.out), "reference": report["reference"]["path"],
                              "ocr_status": report["ocr_status"], "candidates": summary},
                             ensure_ascii=False, indent=2))
        else:
            print(payload)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Video comparison failed: {exc}\n")


if __name__ == "__main__":
    main()

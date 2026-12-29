#!/usr/bin/env python3
"""
通用离线二维码 / 条码解码器（调用 macOS 原生 Vision 框架，零第三方依赖）。
用法：
  python3 scripts/common/qr_decode.py <图片路径1> [图片路径2 ...]
"""
import subprocess
import sys
import os
from pathlib import Path

SWIFT_CODE = r'''
import Foundation
import Vision
import AppKit

for path in CommandLine.arguments.dropFirst() {
    let url = URL(fileURLWithPath: path)
    guard let img = NSImage(contentsOf: url),
          let cg = img.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
        print("[\(path)] ERROR: cannot load image")
        continue
    }
    let req = VNDetectBarcodesRequest()
    let handler = VNImageRequestHandler(cgImage: cg, options: [:])
    do {
        try handler.perform([req])
        let results = req.results ?? []
        if results.isEmpty {
            print("[\(path)] NO_BARCODE_FOUND")
        } else {
            for (i, r) in results.enumerated() {
                print("[\(path)] #\(i+1) (\(r.symbology.rawValue)): \(r.payloadStringValue ?? "<nil>")")
            }
        }
    } catch {
        print("[\(path)] ERROR: \(error)")
    }
}
'''


def main():
    if len(sys.argv) < 2:
        print("用法: python3 scripts/common/qr_decode.py <图片路径...>")
        sys.exit(1)
    paths = [str(Path(p).resolve()) for p in sys.argv[1:]]
    if os.name == 'nt' or sys.platform != 'darwin':
        import cv2
        import numpy as np
        detector = cv2.QRCodeDetector()
        for path in paths:
            try:
                image = cv2.imdecode(np.fromfile(path, dtype=np.uint8), cv2.IMREAD_COLOR)
                if image is None:
                    raise ValueError('cannot load image')
                ok, values, _, _ = detector.detectAndDecodeMulti(image)
                if not ok or not any(values):
                    value, _, _ = detector.detectAndDecode(image)
                    values = [value] if value else []
                values = list(dict.fromkeys(v for v in values if v))
                if not values:
                    print(f'[{path}] NO_BARCODE_FOUND')
                for i, value in enumerate(values, 1):
                    print(f'[{path}] #{i} (QR): {value}')
            except (OSError, ValueError, cv2.error) as exc:
                print(f'[{path}] ERROR: {exc}')
        return
    res = subprocess.run(
        ["/usr/bin/swift", "-"] + paths,
        input=SWIFT_CODE,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=60,
    )
    if res.stdout:
        print(res.stdout.strip())
    if res.returncode != 0 and res.stderr:
        print(res.stderr.strip(), file=sys.stderr)
        sys.exit(res.returncode)


if __name__ == "__main__":
    main()

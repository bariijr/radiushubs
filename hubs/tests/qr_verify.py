"""Run inside a throwaway container with network: pip install segno opencv-python-headless numpy
Checks that hubsctl/qr.py output is decoded back to the same text by OpenCV's QR decoder."""
import sys
sys.path.insert(0, "/w")
import cv2, numpy as np, segno  # noqa: E402
from hubsctl import qr  # noqa: E402

samples = ["1", "https://hubs.insider.co.tz/p/am-electrical/c/4827163950", "https://hubs.insider.co.tz/p/x/c/1234567890",
           "http://192.168.88.1/login?code=4827163950", "x" * 100, "Hello, QR éè", "https://example.com/" + "a" * 150]
bad = 0
for t in samples:
    m = qr.encode(t)
    img = np.array([[0 if v else 255 for v in row] for row in m], dtype=np.uint8)
    img = np.pad(img, 4, constant_values=255)
    img = cv2.resize(img, None, fx=8, fy=8, interpolation=cv2.INTER_NEAREST)
    got, _, _ = cv2.QRCodeDetector().detectAndDecode(img)
    ok = got == t
    bad += (not ok)
    print("decode", "OK  " if ok else "FAIL", len(t), "bytes, version", (len(m) - 17) // 4)
print("RESULT", "all good" if not bad else f"{bad} problems")
sys.exit(1 if bad else 0)

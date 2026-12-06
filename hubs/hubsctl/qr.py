"""Minimal QR Code encoder (byte mode, error correction M, versions 1-10) with SVG output.

Pure standard library, no dependencies. Structure follows ISO/IEC 18004. Verified in tests/qr_verify.py against
a reference encoder (bit-exact for a forced mask) and an image decoder.
"""
from __future__ import annotations

ECC_PER_BLOCK_M = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26]
BLOCKS_M = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5]
MAX_VERSION = 10


def _raw_modules(ver: int) -> int:
    r = (16 * ver + 128) * ver + 64
    if ver >= 2:
        n = ver // 7 + 2
        r -= (25 * n - 10) * n - 55
        if ver >= 7:
            r -= 36
    return r


def _data_codewords(ver: int) -> int:
    return _raw_modules(ver) // 8 - ECC_PER_BLOCK_M[ver] * BLOCKS_M[ver]


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree: int) -> list[int]:
    res = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            res[j] = _gf_mul(res[j], root)
            if j + 1 < degree:
                res[j] ^= res[j + 1]
        root = _gf_mul(root, 2)
    return res


def _rs_remainder(data: list[int], divisor: list[int]) -> list[int]:
    res = [0] * len(divisor)
    for b in data:
        factor = b ^ res.pop(0)
        res.append(0)
        for i, coef in enumerate(divisor):
            res[i] ^= _gf_mul(coef, factor)
    return res


def _codewords(data: bytes, ver: int) -> list[int]:
    bits: list[int] = []
    def put(val, n):
        bits.extend((val >> i) & 1 for i in range(n - 1, -1, -1))
    put(0b0100, 4)
    put(len(data), 8 if ver < 10 else 16)
    for b in data:
        put(b, 8)
    cap = _data_codewords(ver) * 8
    put(0, min(4, cap - len(bits)))
    put(0, -len(bits) % 8)
    pad = 0xEC
    while len(bits) < cap:
        put(pad, 8)
        pad ^= 0xEC ^ 0x11
    cw = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    nb, ecc_len = BLOCKS_M[ver], ECC_PER_BLOCK_M[ver]
    raw = _raw_modules(ver) // 8
    short_blocks, short_len = nb - raw % nb, raw // nb
    div, blocks, k = _rs_divisor(ecc_len), [], 0
    for i in range(nb):
        n = short_len - ecc_len + (0 if i < short_blocks else 1)
        dat = cw[k:k + n]
        k += n
        ecc = _rs_remainder(dat, div)
        if i < short_blocks:
            dat = dat + [0]
        blocks.append(dat + ecc)
    out = []
    for i in range(len(blocks[0])):
        for j, blk in enumerate(blocks):
            if i != short_len - ecc_len or j >= short_blocks:
                out.append(blk[i])
    return out


class _Matrix:
    def __init__(self, ver: int):
        self.ver, self.size = ver, ver * 4 + 17
        self.m = [[False] * self.size for _ in range(self.size)]
        self.fn = [[False] * self.size for _ in range(self.size)]
        for i in range(self.size):
            self.set(6, i, i % 2 == 0)
            self.set(i, 6, i % 2 == 0)
        for x, y in ((3, 3), (self.size - 4, 3), (3, self.size - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    xx, yy = x + dx, y + dy
                    if 0 <= xx < self.size and 0 <= yy < self.size:
                        self.set(xx, yy, max(abs(dx), abs(dy)) not in (2, 4))
        pos = self.align_positions()
        n = len(pos)
        for i in range(n):
            for j in range(n):
                if not ((i == 0 and j == 0) or (i == 0 and j == n - 1) or (i == n - 1 and j == 0)):
                    for dy in range(-2, 3):
                        for dx in range(-2, 3):
                            self.set(pos[i] + dx, pos[j] + dy, max(abs(dx), abs(dy)) != 1)
        self.draw_format(0)  # reserve
        if ver >= 7:
            rem = ver
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = ver << 12 | rem
            for i in range(18):
                a, b = self.size - 11 + i % 3, i // 3
                self.set(a, b, (bits >> i) & 1 == 1)
                self.set(b, a, (bits >> i) & 1 == 1)

    def set(self, x, y, v):
        self.m[y][x] = v
        self.fn[y][x] = True

    def align_positions(self):
        if self.ver == 1:
            return []
        n = self.ver // 7 + 2
        step = (self.ver * 4 + n * 2 + 1) // (n * 2 - 2) * 2
        res = [self.size - 7 - i * step for i in range(n - 1)] + [6]
        res.reverse()
        return res

    def draw_format(self, mask):
        data = 0 << 3 | mask  # error correction level M = 0b00
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        g = lambda i: (bits >> i) & 1 == 1
        for i in range(6):
            self.set(8, i, g(i))
        self.set(8, 7, g(6))
        self.set(8, 8, g(7))
        self.set(7, 8, g(8))
        for i in range(9, 15):
            self.set(14 - i, 8, g(i))
        for i in range(8):
            self.set(self.size - 1 - i, 8, g(i))
        for i in range(8, 15):
            self.set(8, self.size - 15 + i, g(i))
        self.set(8, self.size - 8, True)

    def place(self, cw):
        i, size = 0, self.size
        for right in range(size - 1, 0, -2):
            if right == 6:
                right = 5
            for vert in range(size):
                for j in range(2):
                    x = right - j
                    y = (size - 1 - vert) if ((right + 1) & 2) == 0 else vert
                    if not self.fn[y][x] and i < len(cw) * 8:
                        self.m[y][x] = (cw[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1

    def apply_mask(self, mask):
        for y in range(self.size):
            for x in range(self.size):
                inv = [(x + y) % 2 == 0, y % 2 == 0, x % 3 == 0, (x + y) % 3 == 0, (x // 3 + y // 2) % 2 == 0,
                       x * y % 2 + x * y % 3 == 0, (x * y % 2 + x * y % 3) % 2 == 0, ((x + y) % 2 + x * y % 3) % 2 == 0][mask]
                if inv and not self.fn[y][x]:
                    self.m[y][x] = not self.m[y][x]

    def penalty(self):
        m, n, p = self.m, self.size, 0
        for rows in (m, [list(c) for c in zip(*m)]):
            for row in rows:
                run = 1
                for i in range(1, n):
                    if row[i] == row[i - 1]:
                        run += 1
                        continue
                    p += run - 2 if run >= 5 else 0
                    run = 1
                p += run - 2 if run >= 5 else 0
        for y in range(n - 1):
            for x in range(n - 1):
                if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    p += 3
        pat = [True, False, True, True, True, False, True, False, False, False, False]
        for rows in (m, [list(c) for c in zip(*m)]):
            for row in rows:
                for i in range(n - 10):
                    seg = row[i:i + 11]
                    if seg == pat or seg == pat[::-1]:
                        p += 40
        dark = sum(sum(r) for r in m)
        p += abs(dark * 20 - n * n * 10) // (n * n) * 10
        return p


def encode(text: str, mask: int | None = None) -> list[list[bool]]:
    """Square matrix of dark modules (True), no quiet zone. `mask` forces a mask pattern (tests)."""
    data = text.encode("utf-8")
    for ver in range(1, MAX_VERSION + 1):
        if len(data) + (2 if ver < 10 else 3) <= _data_codewords(ver):
            break
    else:
        raise ValueError("text too long for this QR encoder")
    cw = _codewords(data, ver)
    base = _Matrix(ver)
    base.place(cw)
    best, best_pen = None, None
    for msk in ([mask] if mask is not None else range(8)):
        t = _Matrix.__new__(_Matrix)
        t.ver, t.size = base.ver, base.size
        t.m, t.fn = [r[:] for r in base.m], base.fn
        t.apply_mask(msk)
        t.draw_format(msk)
        pen = t.penalty()
        if best_pen is None or pen < best_pen:
            best, best_pen = t.m, pen
    return best


def svg(text: str, border: int = 4, label: str = "QR code") -> str:
    """Inline SVG (black on white, crisp). No style attributes, so it passes a strict CSP."""
    m = encode(text)
    n = len(m) + border * 2
    path = "".join(f"M{x + border},{y + border}h1v1h-1z" for y, row in enumerate(m) for x, v in enumerate(row) if v)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n} {n}" shape-rendering="crispEdges" role="img" aria-label="{label}">'
            f'<rect width="{n}" height="{n}" fill="#fff"/><path d="{path}" fill="#000"/></svg>')

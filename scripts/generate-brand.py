#!/usr/bin/env python3
"""Generate the original AegisCare brand assets.

The mark is drawn entirely with the Python standard library: a 1024 px RGBA
master is rendered with analytic signed-distance-field coverage (1 px
anti-aliasing) and then box-filtered with premultiplied alpha for every smaller
size.  PNGs are encoded with zlib/struct; the multi-size Windows ICO is written
directly as well.

Usage:
    python3 scripts/generate-brand.py

Outputs (resources/branding/):
    aegis-1024.png  aegis-512.png  aegis-256.png  aegis-128.png
    aegis-64.png    aegis-32.png   aegis.ico      manifest.json
    README.md is hand-written and is not touched.
    aegis.icns is produced only when iconutil or png2icns is available.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

# ---------------------------------------------------------------------------
# Palette / geometry
# ---------------------------------------------------------------------------

SIZE = 1024

NAVY = (7, 11, 20)          # #070B14
NAVY_TOP = NAVY
NAVY_BOTTOM = (4, 7, 13)
CYAN = (61, 220, 255)       # #3DDCFF
VIOLET = (139, 92, 246)     # #8B5CF6
NEAR_WHITE = (248, 250, 252)  # #F8FAFC

SQUIRCLE_RADIUS = 228.0
SHIELD_HALF_WIDTH = 20.5
SHIELD_GLOW = 15.0
RING_HALF_WIDTH = 4.6
RING_GLOW = 7.0
CHECK_HALF_WIDTH = 24.0
CHECK_GLOW = 13.5


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if value < lo else hi if value > hi else value


def mix(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def mix_rgb(c0: tuple[float, float, float], c1: tuple[float, float, float],
            t: float) -> tuple[float, float, float]:
    t = clamp(t)
    return (mix(c0[0], c1[0], t), mix(c0[1], c1[1], t), mix(c0[2], c1[2], t))


def bezier_points(p0, p1, p2, p3, steps: int) -> list[tuple[float, float]]:
    """Sample a cubic Bezier, excluding its first point (caller owns joins)."""
    points = []
    for i in range(1, steps + 1):
        t = i / steps
        u = 1.0 - t
        x = (u * u * u * p0[0] + 3 * u * u * t * p1[0]
             + 3 * u * t * t * p2[0] + t * t * t * p3[0])
        y = (u * u * u * p0[1] + 3 * u * u * t * p1[1]
             + 3 * u * t * t * p2[1] + t * t * t * p3[1])
        points.append((x, y))
    return points


def shield_paths() -> tuple[list[tuple[float, float]], list[tuple[float, float]]]:
    """Two open shield strokes, mirrored around x = 512."""
    cubics = [
        ((480.0, 252.0), (425.0, 246.0), (365.0, 272.0), (344.0, 318.0)),
        ((344.0, 318.0), (331.0, 400.0), (328.0, 510.0), (333.0, 610.0)),
        ((333.0, 610.0), (340.0, 700.0), (420.0, 764.0), (506.0, 804.0)),
    ]
    left = [cubics[0][0]]
    for p0, p1, p2, p3 in cubics:
        left.extend(bezier_points(p0, p1, p2, p3, 16))
    right = [(1024.0 - x, y) for (x, y) in left]
    return left, right


def path_bounds(points, pad: float) -> tuple[float, float, float, float]:
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]
    return (min(xs) - pad, min(ys) - pad, max(xs) + pad, max(ys) + pad)


def distance_sq_to_path(px: float, py: float, points) -> float:
    """Squared distance from a point to a polyline (capsules give round caps)."""
    best = 1.0e30
    ax, ay = points[0]
    for bx, by in points[1:]:
        vx = bx - ax
        vy = by - ay
        wx = px - ax
        wy = py - ay
        length_sq = vx * vx + vy * vy
        if length_sq > 0.0:
            t = (wx * vx + wy * vy) / length_sq
            if t < 0.0:
                t = 0.0
            elif t > 1.0:
                t = 1.0
            qx = wx - vx * t
            qy = wy - vy * t
        else:
            qx, qy = wx, wy
        d2 = qx * qx + qy * qy
        if d2 < best:
            best = d2
        ax, ay = bx, by
    return best


def rounded_box_sdf(px: float, py: float, half: float, radius: float) -> float:
    """Signed distance to a rounded square centred on the origin."""
    qx = abs(px) - (half - radius)
    qy = abs(py) - (half - radius)
    outside = math.hypot(max(qx, 0.0), max(qy, 0.0))
    inside = min(max(qx, qy), 0.0)
    return outside + inside - radius


# ---------------------------------------------------------------------------
# Master render
# ---------------------------------------------------------------------------

def render_master() -> bytearray:
    n = SIZE
    pixels = bytearray(n * n * 4)
    half = n * 0.5
    r_sq = SQUIRCLE_RADIUS

    left_path, right_path = shield_paths()
    left_bounds = path_bounds(left_path, SHIELD_HALF_WIDTH + SHIELD_GLOW + 2.0)
    right_bounds = path_bounds(right_path, SHIELD_HALF_WIDTH + SHIELD_GLOW + 2.0)

    check_path = [(418.0, 521.0), (486.0, 598.0), (619.0, 441.0)]
    check_bounds = path_bounds(check_path, CHECK_HALF_WIDTH + CHECK_GLOW + 2.0)

    # Tilted orbit ring.
    ring_cx, ring_cy = 512.0, 512.0
    ring_rx, ring_ry = 340.0, 149.0
    ring_tilt = math.radians(-18.0)
    ring_cos, ring_sin = math.cos(ring_tilt), math.sin(ring_tilt)
    ring_f_lo = 0.90
    ring_f_hi = 1.10
    ring_reach = RING_HALF_WIDTH + RING_GLOW + 2.0

    # Orbit accents: one bright dot, one small trailing dot.
    theta_a = math.radians(-38.0)
    dot_a_x = (ring_cx + ring_rx * math.cos(theta_a) * ring_cos
               - ring_ry * math.sin(theta_a) * ring_sin)
    dot_a_y = (ring_cy + ring_rx * math.cos(theta_a) * ring_sin
               + ring_ry * math.sin(theta_a) * ring_cos)
    theta_b = math.radians(142.0)
    dot_b_x = (ring_cx + ring_rx * math.cos(theta_b) * ring_cos
               - ring_ry * math.sin(theta_b) * ring_sin)
    dot_b_y = (ring_cy + ring_rx * math.cos(theta_b) * ring_sin
               + ring_ry * math.sin(theta_b) * ring_cos)

    glow_cy_x, glow_cy_y, glow_cy_r = 268.0, 222.0, 500.0
    glow_vi_x, glow_vi_y, glow_vi_r = 768.0, 792.0, 545.0
    glow_mid_x, glow_mid_y, glow_mid_r = 512.0, 512.0, 390.0

    for y in range(n):
        py = y + 0.5
        dy = py - half
        row = y * n * 4
        ty = y / (n - 1.0)
        base_r = mix(NAVY_TOP[0], NAVY_BOTTOM[0], ty)
        base_g = mix(NAVY_TOP[1], NAVY_BOTTOM[1], ty)
        base_b = mix(NAVY_TOP[2], NAVY_BOTTOM[2], ty)

        for x in range(n):
            px = x + 0.5
            dx = px - half

            # Squircle coverage. Everything outside it stays transparent.
            qx = abs(dx) - (half - r_sq)
            qy = abs(dy) - (half - r_sq)
            if qx > 0.0 and qy > 0.0:
                d = math.hypot(qx, qy) - r_sq
            else:
                d = max(qx, qy) - r_sq
            if d > 0.9:
                continue
            coverage = clamp(0.5 - d)
            if coverage <= 0.0:
                continue

            # ---- background -------------------------------------------------
            r, g, b = base_r, base_g, base_b

            gdx = px - glow_cy_x
            gdy = py - glow_cy_y
            t = 1.0 - (gdx * gdx + gdy * gdy) / (glow_cy_r * glow_cy_r)
            if t > 0.0:
                a = 0.17 * t * t
                r += (CYAN[0] - r) * a
                g += (CYAN[1] - g) * a
                b += (CYAN[2] - b) * a

            gdx = px - glow_vi_x
            gdy = py - glow_vi_y
            t = 1.0 - (gdx * gdx + gdy * gdy) / (glow_vi_r * glow_vi_r)
            if t > 0.0:
                a = 0.20 * t * t
                r += (VIOLET[0] - r) * a
                g += (VIOLET[1] - g) * a
                b += (VIOLET[2] - b) * a

            gdx = px - glow_mid_x
            gdy = py - glow_mid_y
            t = 1.0 - (gdx * gdx + gdy * gdy) / (glow_mid_r * glow_mid_r)
            if t > 0.0:
                a = 0.05 * t * t
                r += (70.0 - r) * a
                g += (130.0 - g) * a
                b += (210.0 - b) * a

            # Gentle vignette to seat the mark.
            v = 1.0 - 0.24 * clamp((dx * dx + dy * dy) / (2.0 * half * half))
            r *= v
            g *= v
            b *= v

            # ---- luminous inner rim ----------------------------------------
            rim_t = clamp((px + (n - py)) / (2.0 * n))
            rim_r, rim_g, rim_b = mix_rgb(CYAN, VIOLET, rim_t)
            rim_line = clamp(1.0 - abs(d + 1.6) / 1.7)
            if rim_line > 0.0:
                a = 0.42 * rim_line
                r += (rim_r - r) * a
                g += (rim_g - g) * a
                b += (rim_b - b) * a
            rim_glow = clamp(1.0 + d / 24.0)
            if rim_glow > 0.0:
                a = 0.055 * rim_glow * rim_glow
                r += (rim_r - r) * a
                g += (rim_g - g) * a
                b += (rim_b - b) * a

            # ---- orbit ring -------------------------------------------------
            u = dx * ring_cos + dy * ring_sin
            vv = -dx * ring_sin + dy * ring_cos
            fu = u / ring_rx
            fv = vv / ring_ry
            f2 = fu * fu + fv * fv
            if ring_f_lo < f2 < ring_f_hi:
                f = math.sqrt(f2)
                gx = fu / ring_rx
                gy = fv / ring_ry
                grad = math.hypot(gx, gy)
                if grad > 1.0e-6:
                    dist = abs(f - 1.0) / grad
                    if dist < RING_HALF_WIDTH + RING_GLOW:
                        t = clamp((px - 196.0) / 632.0)
                        ring_r, ring_g, ring_b = mix_rgb(CYAN, VIOLET, t)
                        outer = max(0.0, dist - RING_HALF_WIDTH) / RING_GLOW
                        if dist < RING_HALF_WIDTH + RING_GLOW:
                            ga = (1.0 - clamp(outer)) ** 2 * 0.16
                            r += (ring_r - r) * ga
                            g += (ring_g - g) * ga
                            b += (ring_b - b) * ga
                        core = clamp(RING_HALF_WIDTH + 0.5 - dist)
                        if core > 0.0:
                            a = 0.72 * core
                            r += (ring_r - r) * a
                            g += (ring_g - g) * a
                            b += (ring_b - b) * a

            # ---- orbit dots -------------------------------------------------
            ddx = px - dot_a_x
            ddy = py - dot_a_y
            d2 = ddx * ddx + ddy * ddy
            if d2 < 19.0 * 19.0:
                dist = math.sqrt(d2)
                if dist < 19.0:
                    ga = (1.0 - dist / 19.0) ** 2 * 0.38
                    r += (CYAN[0] - r) * ga
                    g += (CYAN[1] - g) * ga
                    b += (CYAN[2] - b) * ga
                core = clamp(7.5 + 0.5 - dist)
                if core > 0.0:
                    a = core
                    r += (NEAR_WHITE[0] - r) * a
                    g += (NEAR_WHITE[1] - g) * a
                    b += (NEAR_WHITE[2] - b) * a

            ddx = px - dot_b_x
            ddy = py - dot_b_y
            d2 = ddx * ddx + ddy * ddy
            if d2 < 13.0 * 13.0:
                dist = math.sqrt(d2)
                if dist < 13.0:
                    ga = (1.0 - dist / 13.0) ** 2 * 0.24
                    r += (CYAN[0] - r) * ga
                    g += (CYAN[1] - g) * ga
                    b += (CYAN[2] - b) * ga
                core = clamp(4.0 + 0.5 - dist)
                if core > 0.0:
                    a = 0.9 * core
                    r += (NEAR_WHITE[0] - r) * a
                    g += (NEAR_WHITE[1] - g) * a
                    b += (NEAR_WHITE[2] - b) * a

            # ---- shield strokes ---------------------------------------------
            stroke_t = clamp(((px - 320.0) + (py - 300.0) * 0.55) / 669.5)
            stroke_r, stroke_g, stroke_b = mix_rgb(CYAN, VIOLET, stroke_t)

            for pts, bounds in ((left_path, left_bounds), (right_path, right_bounds)):
                if (bounds[0] <= px <= bounds[2] and bounds[1] <= py <= bounds[3]):
                    d2 = distance_sq_to_path(px, py, pts)
                    limit = SHIELD_HALF_WIDTH + SHIELD_GLOW + 1.0
                    if d2 < limit * limit:
                        dist = math.sqrt(d2)
                        if dist < SHIELD_HALF_WIDTH + SHIELD_GLOW:
                            outer = max(0.0, dist - SHIELD_HALF_WIDTH) / SHIELD_GLOW
                            ga = (1.0 - clamp(outer)) ** 2 * 0.22
                            r += (stroke_r - r) * ga
                            g += (stroke_g - g) * ga
                            b += (stroke_b - b) * ga
                        core = clamp(SHIELD_HALF_WIDTH + 0.5 - dist)
                        if core > 0.0:
                            a = core
                            r += (stroke_r - r) * a
                            g += (stroke_g - g) * a
                            b += (stroke_b - b) * a

            # ---- central check ----------------------------------------------
            if (check_bounds[0] <= px <= check_bounds[2]
                    and check_bounds[1] <= py <= check_bounds[3]):
                d2 = distance_sq_to_path(px, py, check_path)
                limit = CHECK_HALF_WIDTH + CHECK_GLOW + 1.0
                if d2 < limit * limit:
                    dist = math.sqrt(d2)
                    if dist < CHECK_HALF_WIDTH + CHECK_GLOW:
                        outer = max(0.0, dist - CHECK_HALF_WIDTH) / CHECK_GLOW
                        ga = (1.0 - clamp(outer)) ** 2 * 0.26
                        r += (93.0 - r) * ga
                        g += (232.0 - g) * ga
                        b += (255.0 - b) * ga
                    core = clamp(CHECK_HALF_WIDTH + 0.5 - dist)
                    if core > 0.0:
                        # Near-white, with a hint of cool light along the long arm.
                        ct = clamp((px - 418.0) / 201.0) * 0.10
                        cr = mix(NEAR_WHITE[0], 224.0, ct)
                        cg = mix(NEAR_WHITE[1], 242.0, ct)
                        cb = mix(NEAR_WHITE[2], 255.0, ct)
                        a = core
                        r += (cr - r) * a
                        g += (cg - g) * a
                        b += (cb - b) * a

            # ---- write pixel -------------------------------------------------
            idx = row + x * 4
            pixels[idx] = int(clamp(r + 0.5, 0.0, 255.0))
            pixels[idx + 1] = int(clamp(g + 0.5, 0.0, 255.0))
            pixels[idx + 2] = int(clamp(b + 0.5, 0.0, 255.0))
            pixels[idx + 3] = int(coverage * 255.0 + 0.5)

    return pixels


# ---------------------------------------------------------------------------
# PNG / ICO encoding
# ---------------------------------------------------------------------------

def png_chunk(kind: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + kind + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))


def encode_png(rgba: bytes | bytearray, width: int, height: int) -> bytes:
    stride = width * 4
    raw = bytearray((stride + 1) * height)
    src = 0
    dst = 0
    for _ in range(height):
        raw[dst] = 0  # filter: none
        raw[dst + 1:dst + 1 + stride] = rgba[src:src + stride]
        src += stride
        dst += stride + 1
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n"
            + png_chunk(b"IHDR", ihdr)
            + png_chunk(b"IDAT", zlib.compress(bytes(raw), 9))
            + png_chunk(b"IEND", b""))


def downscale_half(rgba: bytes | bytearray, size: int) -> bytearray:
    """Exact 2x box filter using premultiplied alpha."""
    out_size = size // 2
    out = bytearray(out_size * out_size * 4)
    src_stride = size * 4
    dst_stride = out_size * 4
    for oy in range(out_size):
        src_row = (oy * 2) * src_stride
        dst_row = oy * dst_stride
        for ox in range(out_size):
            i = src_row + (ox * 2) * 4
            j = i + 4
            k = i + src_stride
            l = k + 4
            a00, a01 = rgba[i + 3], rgba[j + 3]
            a10, a11 = rgba[k + 3], rgba[l + 3]
            sa = a00 + a01 + a10 + a11
            o = dst_row + ox * 4
            if sa:
                out[o] = (rgba[i] * a00 + rgba[j] * a01
                          + rgba[k] * a10 + rgba[l] * a11 + sa // 2) // sa
                out[o + 1] = (rgba[i + 1] * a00 + rgba[j + 1] * a01
                              + rgba[k + 1] * a10 + rgba[l + 1] * a11 + sa // 2) // sa
                out[o + 2] = (rgba[i + 2] * a00 + rgba[j + 2] * a01
                              + rgba[k + 2] * a10 + rgba[l + 2] * a11 + sa // 2) // sa
            out[o + 3] = (sa + 2) // 4
    return out


def resize_area(rgba: bytes | bytearray, src_size: int, dst_size: int) -> bytearray:
    """Area-average resample (used for the non-power-of-two 48 px icon)."""
    scale = src_size / dst_size
    out = bytearray(dst_size * dst_size * 4)
    for oy in range(dst_size):
        y0 = oy * scale
        y1 = y0 + scale
        iy0 = int(math.floor(y0))
        iy1 = min(src_size, int(math.ceil(y1)))
        wy = []
        for sy in range(iy0, iy1):
            w = min(sy + 1.0, y1) - max(float(sy), y0)
            if w > 0.0:
                wy.append((sy, w))
        for ox in range(dst_size):
            x0 = ox * scale
            x1 = x0 + scale
            ix0 = int(math.floor(x0))
            ix1 = min(src_size, int(math.ceil(x1)))
            sum_a = 0.0
            sum_r = 0.0
            sum_g = 0.0
            sum_b = 0.0
            total = 0.0
            for sx in range(ix0, ix1):
                wx = min(sx + 1.0, x1) - max(float(sx), x0)
                if wx <= 0.0:
                    continue
                for sy, wyv in wy:
                    w = wx * wyv
                    i = (sy * src_size + sx) * 4
                    a = rgba[i + 3] / 255.0
                    sum_a += a * w
                    sum_r += rgba[i] * a * w
                    sum_g += rgba[i + 1] * a * w
                    sum_b += rgba[i + 2] * a * w
                    total += w
            o = (oy * dst_size + ox) * 4
            if sum_a > 0.0:
                out[o] = int(clamp(sum_r / sum_a + 0.5, 0.0, 255.0))
                out[o + 1] = int(clamp(sum_g / sum_a + 0.5, 0.0, 255.0))
                out[o + 2] = int(clamp(sum_b / sum_a + 0.5, 0.0, 255.0))
            if total > 0.0:
                out[o + 3] = int(clamp(sum_a / total * 255.0 + 0.5, 0.0, 255.0))
    return out


def ico_bmp_image(rgba: bytes | bytearray, size: int) -> bytes:
    """32-bit BGRA DIB + AND mask, as used by classic ICO entries."""
    mask_stride = ((size + 31) // 32) * 4
    xor = bytearray(size * size * 4)
    mask = bytearray(mask_stride * size)
    for y in range(size):
        src_row = (size - 1 - y) * size * 4
        dst_row = y * size * 4
        mask_row = y * mask_stride
        for x in range(size):
            i = src_row + x * 4
            o = dst_row + x * 4
            xor[o] = rgba[i + 2]
            xor[o + 1] = rgba[i + 1]
            xor[o + 2] = rgba[i]
            xor[o + 3] = rgba[i + 3]
            if rgba[i + 3] < 128:
                mask[mask_row + (x >> 3)] |= 0x80 >> (x & 7)
    header = struct.pack(
        "<IiiHHIIiiII",
        40, size, size * 2, 1, 32, 0, len(xor) + len(mask), 0, 0, 0, 0,
    )
    return header + bytes(xor) + bytes(mask)


def build_ico(images: dict[int, bytes | bytearray]) -> bytes:
    sizes = sorted(images)
    entries = []
    payloads = []
    offset = 6 + 16 * len(sizes)
    for size in sizes:
        data = ico_bmp_image(images[size], size) if size < 256 else encode_png(
            images[size], size, size
        )
        payloads.append(data)
        entries.append(struct.pack(
            "<BBBBHHII",
            0 if size >= 256 else size,
            0 if size >= 256 else size,
            0, 0, 1, 32, len(data), offset,
        ))
        offset += len(data)
    return (struct.pack("<HHH", 0, 1, len(sizes))
            + b"".join(entries) + b"".join(payloads))


# ---------------------------------------------------------------------------
# Optional macOS .icns
# ---------------------------------------------------------------------------

def maybe_write_icns(out_dir: Path, levels: dict[int, bytes | bytearray]) -> Path | None:
    iconutil = shutil.which("iconutil")
    png2icns = shutil.which("png2icns")
    if not iconutil and not png2icns:
        return None

    target = out_dir / "aegis.icns"
    try:
        if iconutil:
            with tempfile.TemporaryDirectory() as tmp:
                iconset = Path(tmp) / "aegis.iconset"
                iconset.mkdir()
                names = {
                    16: "icon_16x16.png",
                    32: "icon_16x16@2x.png",
                    64: "icon_32x32@2x.png",
                    128: "icon_128x128.png",
                    256: "icon_128x128@2x.png",
                    512: "icon_256x256@2x.png",
                    1024: "icon_512x512@2x.png",
                }
                for size, name in names.items():
                    png = encode_png(levels[size], size, size)
                    (iconset / name).write_bytes(png)
                (iconset / "icon_32x32.png").write_bytes(
                    encode_png(levels[32], 32, 32))
                (iconset / "icon_256x256.png").write_bytes(
                    encode_png(levels[256], 256, 256))
                (iconset / "icon_512x512.png").write_bytes(
                    encode_png(levels[512], 512, 512))
                subprocess.run(
                    [iconutil, "-c", "icns", str(iconset), "-o", str(target)],
                    check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
        else:
            with tempfile.TemporaryDirectory() as tmp:
                paths = []
                for size in (16, 32, 64, 128, 256, 512, 1024):
                    path = Path(tmp) / f"aegis-{size}.png"
                    path.write_bytes(encode_png(levels[size], size, size))
                    paths.append(str(path))
                subprocess.run(
                    [png2icns, str(target), *paths],
                    check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"  icns: skipped ({exc})", file=sys.stderr)
        return None
    return target


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

def verify_png(data: bytes, expected_size: int) -> None:
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("bad PNG signature")
    length, kind = struct.unpack(">I4s", data[8:16])
    if length != 13 or kind != b"IHDR":
        raise ValueError("bad IHDR")
    width, height, depth, color, comp, filt, interlace = struct.unpack(
        ">IIBBBBB", data[16:29])
    if (width, height) != (expected_size, expected_size):
        raise ValueError(f"PNG is {width}x{height}, expected {expected_size}")
    if (depth, color, comp, filt, interlace) != (8, 6, 0, 0, 0):
        raise ValueError("PNG is not 8-bit RGBA")
    if data[-12:] != b"\x00\x00\x00\x00IEND\xaeB`\x82":
        raise ValueError("bad IEND")


def verify_ico(data: bytes, expected_sizes: list[int]) -> None:
    reserved, kind, count = struct.unpack("<HHH", data[:6])
    if (reserved, kind) != (0, 1):
        raise ValueError("bad ICO header")
    if count != len(expected_sizes):
        raise ValueError("wrong ICO image count")
    sizes = []
    for i in range(count):
        entry = data[6 + i * 16:6 + (i + 1) * 16]
        width, height, colors, res, planes, bits, nbytes, offset = struct.unpack(
            "<BBBBHHII", entry)
        size = 256 if width == 0 else width
        if height != width:
            raise ValueError("non-square ICO entry")
        if offset + nbytes > len(data):
            raise ValueError("ICO entry overruns file")
        sizes.append(size)
        if size == 256:
            if data[offset:offset + 8] != b"\x89PNG\r\n\x1a\n":
                raise ValueError("256 px ICO entry is not PNG")
        else:
            dib_size, dib_w, dib_h = struct.unpack("<Iii", data[offset:offset + 12])
            if dib_size != 40 or dib_w != size or dib_h != size * 2:
                raise ValueError("bad ICO DIB header")
    if sizes != expected_sizes:
        raise ValueError(f"ICO sizes {sizes}, expected {expected_sizes}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out", type=Path, default=None,
        help="output directory (default: resources/branding next to the repo)",
    )
    parser.add_argument(
        "--no-packaging-copy", action="store_true",
        help="do not copy aegis.ico to packaging/windows/",
    )
    args = parser.parse_args()

    repo = Path(__file__).resolve().parent.parent
    out_dir = args.out or (repo / "resources" / "branding")
    out_dir.mkdir(parents=True, exist_ok=True)

    print("AegisCare brand generator (pure Python)")
    print(f"  rendering {SIZE}x{SIZE} master with analytic SDF coverage ...")
    master = render_master()

    levels: dict[int, bytes | bytearray] = {SIZE: master}
    current = master
    current_size = SIZE
    while current_size > 16:
        current_size //= 2
        current = downscale_half(current, current_size * 2)
        levels[current_size] = current
    levels[48] = resize_area(master, SIZE, 48)

    files: dict[str, bytes] = {}
    for size in (1024, 512, 256, 128, 64, 32):
        png = encode_png(levels[size], size, size)
        verify_png(png, size)
        name = f"aegis-{size}.png"
        (out_dir / name).write_bytes(png)
        files[name] = png
        print(f"  wrote {name:16s} {size:4d}x{size:<4d} {len(png):>7d} bytes")

    ico_sizes = [16, 32, 48, 64, 128, 256]
    ico = build_ico({size: levels[size] for size in ico_sizes})
    verify_ico(ico, ico_sizes)
    (out_dir / "aegis.ico").write_bytes(ico)
    files["aegis.ico"] = ico
    print(f"  wrote {'aegis.ico':16s} sizes {ico_sizes} {len(ico):>7d} bytes")

    if not args.no_packaging_copy:
        packaging = repo / "packaging" / "windows"
        if packaging.is_dir():
            (packaging / "aegis.ico").write_bytes(ico)
            print("  copied aegis.ico to packaging/windows/")

    icns = maybe_write_icns(out_dir, levels)
    if icns is not None:
        files["aegis.icns"] = icns.read_bytes()
        print(f"  wrote {'aegis.icns':16s} {len(files['aegis.icns']):>7d} bytes")
    else:
        print("  icns: not generated (needs iconutil/png2icns on macOS)")

    manifest = {
        "name": "AegisCare",
        "short_name": "Aegis",
        "version": "1.0.0",
        "tagline": "Clean \u00b7 Optimize \u00b7 Protect",
        "design": {
            "background": "#070B14",
            "gradient": ["#3DDCFF", "#8B5CF6"],
            "foreground": "#F8FAFC",
            "master": "aegis-1024.png",
            "description": (
                "Deep-navy squircle, two-stroke gradient shield, tilted orbit "
                "ring, near-white check."
            ),
        },
        "files": [
            {
                "path": name,
                "format": name.rsplit(".", 1)[1],
                "sizes": (
                    [16, 32, 48, 64, 128, 256] if name.endswith(".ico")
                    else [16, 32, 64, 128, 256, 512, 1024]
                    if name.endswith(".icns")
                    else [int(name.split("-")[1].split(".")[0])]
                    if name.startswith("aegis-") else []
                ),
                "bytes": len(data),
                "sha256": sha256(data),
            }
            for name, data in sorted(files.items())
        ],
        "macos_icns": (
            "aegis.icns" if "aegis.icns" in files else None
        ),
        "notes": (
            "Generated by scripts/generate-brand.py. Do not edit the PNG/ICO "
            "files by hand. macOS .icns generation requires iconutil or "
            "png2icns (run the generator on macOS)."
        ),
    }
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False)
                      + "\n").encode("utf-8")
    (out_dir / "manifest.json").write_bytes(manifest_bytes)
    print(f"  wrote {'manifest.json':16s} {len(manifest_bytes):>7d} bytes")

    print("\nSHA-256:")
    for name in sorted(files):
        print(f"  {sha256(files[name])}  {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

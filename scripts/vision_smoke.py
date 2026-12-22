#!/usr/bin/env python3
"""Deploy-time known-answer vision smoke test (random 5-letter code, requires tool_calls == 0)."""
from __future__ import annotations

import argparse
import base64
import json
import secrets
import struct
import time
import urllib.request
import zlib
from pathlib import Path

_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ"  # unambiguous uppercase letters
_FONT_5X7: dict[str, tuple[str, ...]] = {
    "A": (".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"),
    "B": ("####.", "#...#", "#...#", "####.", "#...#", "#...#", "####."),
    "C": (".####", "#....", "#....", "#....", "#....", "#....", ".####"),
    "D": ("####.", "#...#", "#...#", "#...#", "#...#", "#...#", "####."),
    "E": ("#####", "#....", "#....", "####.", "#....", "#....", "#####"),
    "F": ("#####", "#....", "#....", "####.", "#....", "#....", "#...."),
    "G": (".####", "#....", "#....", "#..##", "#...#", "#...#", ".###."),
    "H": ("#...#", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"),
    "J": ("..###", "...#.", "...#.", "...#.", "#..#.", "#..#.", ".##.."),
    "K": ("#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#"),
    "L": ("#....", "#....", "#....", "#....", "#....", "#....", "#####"),
    "M": ("#...#", "##.##", "#.#.#", "#...#", "#...#", "#...#", "#...#"),
    "N": ("#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#", "#...#"),
    "P": ("####.", "#...#", "#...#", "####.", "#....", "#....", "#...."),
    "Q": (".###.", "#...#", "#...#", "#...#", "#.#.#", "#..#.", ".##.#"),
    "R": ("####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"),
    "S": (".####", "#....", "#....", ".###.", "....#", "....#", "####."),
    "T": ("#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."),
    "U": ("#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."),
    "V": ("#...#", "#...#", "#...#", "#...#", ".#.#.", ".#.#.", "..#.."),
    "W": ("#...#", "#...#", "#...#", "#.#.#", "#.#.#", "##.##", "#...#"),
    "X": ("#...#", "#...#", ".#.#.", "..#..", ".#.#.", "#...#", "#...#"),
    "Y": ("#...#", "#...#", ".#.#.", "..#..", "..#..", "..#..", "..#.."),
    "Z": ("#####", "....#", "...#.", "..#..", ".#...", "#....", "#####"),
}


def render_code_png(code: str, *, scale: int = 8, pad: int = 16) -> bytes:
    """Render uppercase code onto a crisp white PNG (uses DejaVuSans-Bold via Pillow if installed, else pure stdlib)."""
    try:
        import io

        from PIL import Image, ImageDraw, ImageFont

        im = Image.new("RGB", (len(code) * 52 + pad * 2, 72 + pad * 2), (255, 255, 255))
        draw = ImageDraw.Draw(im)
        font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 52)
        draw.text((pad + 6, pad + 8), code, fill=(17, 17, 17), font=font)
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()
    except (ImportError, OSError):
        pass
    glyph_w, glyph_h, gap = 5, 7, 2
    cols = len(code) * glyph_w + max(0, len(code) - 1) * gap
    width = cols * scale + pad * 2
    height = glyph_h * scale + pad * 2
    rows = [bytearray([255, 255, 255] * width) for _ in range(height)]
    for idx, ch in enumerate(code):
        bitmap = _FONT_5X7[ch]
        ox = pad + idx * (glyph_w + gap) * scale
        for r, line in enumerate(bitmap):
            for c, px in enumerate(line):
                if px != "#":
                    continue
                for dy in range(scale):
                    y = pad + r * scale + dy
                    for dx in range(scale):
                        x = ox + c * scale + dx
                        rows[y][x * 3 : x * 3 + 3] = b"\x11\x11\x11"
    raw = b"".join(b"\x00" + bytes(r) for r in rows)

    def _chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


def probe_lane(url: str, token: str, client: str, model: str, *, timeout_s: float = 90.0) -> dict:
    code = "".join(secrets.choice(_ALPHABET) for _ in range(5))
    png_b64 = base64.b64encode(render_code_png(code)).decode("ascii")
    body = {
        "schema_version": 1,
        "prompt": "Read the exact 5-letter uppercase code drawn in the attached image. Reply with ONLY those 5 uppercase letters.",
        "select": {"client": client, "model": model},
        "attachments": [{"mime": "image/png", "data_b64": png_b64}],
        "timeout_s": timeout_s,
        "wait_s": 45.0,
        "idempotency_key": f"vision-smoke-{client}-{model}-{code}",
    }
    req = urllib.request.Request(
        f"{url.rstrip('/')}/v1/calls",
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60.0) as resp:
        res = json.loads(resp.read().decode("utf-8"))
    cid = res.get("id")
    while res.get("state") in ("queued", "running", "pending"):
        time.sleep(2.0)
        gr = urllib.request.Request(f"{url.rstrip('/')}/v1/calls/{cid}", headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(gr, timeout=30.0) as resp:
            res = json.loads(resp.read().decode("utf-8"))
    answer = str(res.get("answer") or "").strip().upper()
    tool_calls = int(res.get("tool_calls") or 0)
    ok = res.get("state") == "done" and answer == code and tool_calls == 0
    return {
        "ok": ok, "client": client, "model": model, "id": cid, "state": res.get("state"),
        "expected": code, "answer": answer[:32], "tool_calls": tool_calls, "error": res.get("error") or "",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify native vision lanes using a random 5-letter PNG code (tool_calls == 0).")
    parser.add_argument("--url", default="http://127.0.0.1:18790")
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--lane", action="append", required=True, help="client:model pair to test (repeatable)")
    args = parser.parse_args(argv)
    token = Path(args.token_file).read_text(encoding="utf-8").strip()
    results = []
    for raw in args.lane:
        client, sep, model = raw.partition(":")
        if not sep or not client or not model:
            raise SystemExit(f"invalid --lane {raw!r}; expected client:model")
        results.append(probe_lane(args.url, token, client, model))
    print(json.dumps({"ok": all(r["ok"] for r in results), "results": results}, indent=2))
    return 0 if all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())

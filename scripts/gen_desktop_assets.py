#!/usr/bin/env python3
"""Generate harness/src/desktop_assets.h from desktop_ui.html and assets/zaiq-icon.svg."""
import base64
import gzip
import hashlib
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
HTML_PATH = ROOT / "src" / "desktop_ui.html"
ICON_PATH = ROOT / "assets" / "zaiq-icon.svg"
OUT_PATH = ROOT / "src" / "desktop_assets.h"

raw = HTML_PATH.read_bytes()
m = re.search(rb"<script>([\s\S]*?)</script>", raw)
assert m, "missing single <script> block in desktop_ui.html"
assert len(re.findall(rb"<script\b", raw)) == 1, "expected exactly 1 <script> tag"
assert not re.search(rb"\son[a-z]+\s*=", raw, re.I), "CSP violation: inline event attribute detected"

sha = "sha256-" + base64.b64encode(hashlib.sha256(m.group(1)).digest()).decode("ascii")
gz = gzip.compress(raw, compresslevel=9, mtime=0)
assert gzip.decompress(gz) == raw, "gzip roundtrip mismatch"

icon_svg = ICON_PATH.read_text(encoding="utf-8").strip() + "\n"
icon_c_str = json.dumps(icon_svg)

lines = [
    "/* Auto-generated from harness/src/desktop_ui.html and harness/assets/zaiq-icon.svg — do not edit manually. */",
    "#ifndef HARN_DESKTOP_ASSETS_H",
    "#define HARN_DESKTOP_ASSETS_H",
    "",
    "#include <stddef.h>",
    "",
    f"/* raw={len(raw)} bytes, gzip={len(gz)} bytes, icon_svg={len(icon_svg)} bytes */",
    f'#define ZAIQ_DESKTOP_SCRIPT_SHA256 "{sha}"',
    f"static const char ZAIQ_ICON_SVG[] = {icon_c_str};",
    "",
    "static const unsigned char ZAIQ_DESKTOP_HTML_GZ[] = {",
]
for i in range(0, len(gz), 16):
    chunk = gz[i : i + 16]
    lines.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
lines += [
    "};",
    f"static const size_t ZAIQ_DESKTOP_HTML_GZ_LEN = {len(gz)}u;",
    "",
    "#endif",
    "",
]

OUT_PATH.write_text("\n".join(lines), encoding="utf-8")
print(f"OK raw={len(raw)}B gz={len(gz)}B icon={len(icon_svg)}B sha={sha}")

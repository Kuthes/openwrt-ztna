#!/usr/bin/env python3
"""
Zero-dependency build script for AppGate Community browser extensions.

Assembles unpacked directories and packaged archives under extensions/dist/:
  - dist/firefox-mv2/           & dist/appgate-firefox-mv2.xpi
  - dist/chromium-mv3/          & dist/appgate-chromium-mv3.zip
"""

import argparse
import json
import shutil
import sys
import zipfile
from pathlib import Path

FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)

SHARED_ASSETS = [
    "compat.js",
    "constants.js",
    "logger.js",
    "prober.js",
    "grant-client.js",
    "pac.js",
    "popup.css",
    "popup.js",
]

TARGETS = [
    ("firefox-mv2", "appgate-firefox-mv2.xpi"),
    ("chromium-mv3", "appgate-chromium-mv3.zip"),
]


def build_target(ext_root: Path, out_root: Path, target_dir: str, archive_name: str) -> None:
    src_target = ext_root / target_dir
    src_shared = ext_root / "shared"
    dst_dir = out_root / target_dir

    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    (dst_dir / "shared").mkdir(parents=True, exist_ok=True)

    manifest_path = src_target / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not manifest.get("name") or not manifest.get("manifest_version"):
        raise ValueError(f"Invalid manifest: {manifest_path}")

    shutil.copy2(manifest_path, dst_dir / "manifest.json")
    shutil.copy2(src_target / "background.js", dst_dir / "background.js")
    shutil.copy2(src_shared / "popup.html", dst_dir / "popup.html")

    for asset in SHARED_ASSETS:
        shutil.copy2(src_shared / asset, dst_dir / "shared" / asset)

    archive_path = out_root / archive_name
    if archive_path.exists():
        archive_path.unlink()

    files = sorted(p for p in dst_dir.rglob("*") if p.is_file())
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in files:
            rel = file_path.relative_to(dst_dir).as_posix()
            info = zipfile.ZipInfo(rel, date_time=FIXED_ZIP_DT)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, file_path.read_bytes())

    print(f"[ok] {target_dir}: {dst_dir} -> {archive_path} ({len(files)} files)")


def main() -> int:
    ext_root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Build AppGate Community browser extensions")
    parser.add_argument(
        "--out-dir",
        default=str(ext_root / "dist"),
        help="Output directory (default: extensions/dist)",
    )
    args = parser.parse_args()

    out_root = Path(args.out_dir).resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    for target_dir, archive_name in TARGETS:
        build_target(ext_root, out_root, target_dir, archive_name)
    return 0


if __name__ == "__main__":
    sys.exit(main())

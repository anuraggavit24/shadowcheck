#!/usr/bin/env python3
"""
Extract comma2k19 data on Windows.

comma2k19 folder names contain "|" (e.g. b0c9d2329ad1606b|2018-08-02--08-34-47), which Windows (NTFS)
does not allow, so a normal unzip or git clone fails. This script reads the zip directly, writes every
path with "|" replaced by "_", and by default keeps only processed_log/ (the numpy arrays the adapter
needs), skipping video.hevc, raw_log.bz2 and global_pose to save disk space.

Works on:
  * the GitHub repo zip (contains the 1-minute Example_1 segment):
      https://github.com/commaai/comma2k19/archive/refs/heads/master.zip
  * any dataset chunk zip (Chunk_1.zip ... Chunk_10.zip, ~10 GB each) from
      https://huggingface.co/datasets/commaai/comma2k19

Usage (PowerShell):
    python tools\\realdata\\unzip_comma.py --zip C:\\sc_data\\comma2k19-master.zip --out C:\\sc_data\\comma\\example
    python tools\\realdata\\unzip_comma.py --zip C:\\sc_data\\Chunk_1.zip --out C:\\sc_data\\comma\\chunk1
    (add --all to extract everything, including video)
"""
import argparse
import os
import shutil
import sys
import zipfile


def extract(zip_path, out_dir, keep_all=False):
    out_root = os.path.abspath(out_dir)
    n_files = n_bytes = 0
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            name = info.filename
            if not keep_all and "/processed_log/" not in name:
                continue
            parts = [p for p in name.replace("|", "_").replace("\\", "/").split("/") if p not in ("", ".")]
            if not parts or ".." in parts:
                continue                                   # never write outside out_dir
            target = os.path.abspath(os.path.join(out_root, *parts))
            if not target.startswith(out_root + os.sep):
                continue
            if name.endswith("/"):
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            n_files += 1
            n_bytes += info.file_size
    return n_files, n_bytes


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--zip", required=True, nargs="+", help="one or more comma2k19 zip files")
    ap.add_argument("--out", required=True, help="folder to extract into")
    ap.add_argument("--all", action="store_true", help="extract everything (video too), not only processed_log")
    a = ap.parse_args()
    for zp in a.zip:
        if not os.path.isfile(zp):
            sys.exit(f"not found: {zp}")
        print(f"extracting {zp} ...")
        n, b = extract(zp, a.out, a.all)
        print(f"  {n} files, {b / 1e6:.1f} MB -> {a.out}")
        if n == 0:
            print("  nothing extracted: is this a comma2k19 zip? (looked for .../processed_log/...)")


if __name__ == "__main__":
    main()

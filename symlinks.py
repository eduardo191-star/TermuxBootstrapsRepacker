#!/usr/bin/env python3
"""
create_symlinks.py
Creates symlinks from extracted Termux bootstrap ZIP
Usage: python create_symlinks.py libtermux-bootstrap_zip_0.zip
"""

import sys
import os
import zipfile

def create_symlinks(zip_path: str):
    if not os.path.isfile(zip_path):
        print(f"Error: {zip_path} not found")
        return

    with zipfile.ZipFile(zip_path, 'r') as z:
        print(f"Processing {zip_path}...")
        count = 0
        for info in z.infolist():
            if info.is_dir():
                continue

            # Extract path inside ZIP
            zip_path_in = info.filename

            # Skip if not a symlink (Termux uses .lnk files or real symlinks)
            if not zip_path_in.endswith('.lnk') and not os.path.islink(z.extract(info, '.')):
                continue

            # Read target from .lnk or symlink
            try:
                if zip_path_in.endswith('.lnk'):
                    target = z.read(info).decode('utf-8').strip()
                    src_path = os.path.join('.', os.path.dirname(zip_path_in))
                    link_path = os.path.join(src_path, os.path.basename(zip_path_in)[:-4])
                else:
                    # Real symlink in ZIP
                    target = os.readlink(z.extract(info, '.'))
                    link_path = os.path.join('.', zip_path_in)
                    src_path = os.path.dirname(link_path)

                os.makedirs(src_path, exist_ok=True)
                if os.path.exists(link_path):
                    if os.path.islink(link_path) and os.readlink(link_path) == target:
                        continue  # Already correct
                    os.unlink(link_path)
                os.symlink(target, link_path)
                print(f"Link: {link_path} -> {target}")
                count += 1
            except Exception as e:
                print(f"Failed {zip_path_in}: {e}")

        print(f"Created {count} symlinks")

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Usage: python create_symlinks.py <extracted_zip>")
        sys.exit(1)
    create_symlinks(sys.argv[1])

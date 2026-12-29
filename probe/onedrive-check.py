#!/usr/bin/env python3
"""Shows how Windows describes the files in a OneDrive folder. It never opens a file.

Usage: python onedrive-check.py "C:\\path\\to\\folder"

It looks at files right in that folder, not in subfolders. Names are left out, so the
output is safe to share. Run it before and after folder-facts.py on the same folder.
"""
import ctypes
import os
import sys
import time
from ctypes import wintypes

ONLINE_ONLY = {0x1000: "offline", 0x40000: "recall-on-open", 0x400000: "recall-on-data-access"}
OTHER = {0x20: "archive", 0x200: "sparse", 0x400: "reparse", 0x80000: "always-keep", 0x100000: "free-up-space"}
RC1_CHECK = 0x1000 | 0x40000 | 0x400000
MODES = {0: "not set", 1: "hides online-only details", 2: "shows online-only details"}


def describe(attributes):
    known = {**ONLINE_ONLY, **OTHER}
    names = [name for bit, name in known.items() if attributes & bit]
    return f"{attributes:#x} ({', '.join(names) or 'none'})"


def size_on_disk(kernel32, path):
    high = wintypes.DWORD(0)
    ctypes.set_last_error(0)
    low = kernel32.GetCompressedFileSizeW(path, ctypes.byref(high))
    if low == 0xFFFFFFFF and ctypes.get_last_error():
        return None
    return (high.value << 32) + low


def look(folder, kernel32):
    found = {}
    with os.scandir(folder) as entries:
        for e in entries:
            if e.is_file(follow_symlinks=False):
                st = e.stat(follow_symlinks=False)
                found[e.name] = (st.st_size, st.st_file_attributes, getattr(st, "st_reparse_tag", 0),
                                 size_on_disk(kernel32, e.path))
    return found


def main():
    if os.name != "nt" or len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        sys.exit(__doc__)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCompressedFileSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetCompressedFileSizeW.restype = wintypes.DWORD
    set_mode = ctypes.WinDLL("ntdll").RtlSetProcessPlaceholderCompatibilityMode
    set_mode.argtypes, set_mode.restype = [ctypes.c_byte], ctypes.c_byte

    version = sys.getwindowsversion()
    print(f"Windows {version.major}.{version.minor} build {version.build}, Python {sys.version.split()[0]}, "
          f"{'Microsoft Store' if 'WindowsApps' in sys.executable else 'regular'} install")
    folder = sys.argv[1]
    before = look(folder, kernel32)
    old_mode = set_mode(2)
    print(f"Windows {MODES.get(old_mode, old_mode)} for Python by default")
    exposed = look(folder, kernel32)
    set_mode(old_mode)
    time.sleep(3)
    after = look(folder, kernel32)

    for i, name in enumerate(sorted(before)[:25], 1):
        size, attributes, _, disk = before[name]
        _, full, tag, _ = exposed.get(name, before[name])
        later = after.get(name, before[name])[3]
        print(f"\nfile {i} ({os.path.splitext(name)[1] or 'no extension'}): {size:,} bytes, "
              f"{'unknown' if disk is None else f'{disk:,}'} on disk")
        print(f"  seen by default: {describe(attributes)}")
        print(f"  with details on: {describe(full)}, tag {tag:#x}")
        print(f"  rc1 would {'leave it alone' if attributes & RC1_CHECK else 'OPEN IT'}, "
              f"nothing on disk: {'yes' if size and disk == 0 else 'no'}")
        if later != disk:
            print(f"  CHANGED WHILE CHECKING: now {later:,} on disk")


if __name__ == "__main__":
    main()

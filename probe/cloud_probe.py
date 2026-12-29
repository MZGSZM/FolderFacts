"""Temporary: makes real online-only files with the Cloud Files API and looks at what Python sees."""
import ctypes, os, subprocess, sys, json, uuid
from ctypes import wintypes as w
from pathlib import Path

class GUID(ctypes.Structure):
    _fields_ = [("a", w.DWORD), ("b", w.WORD), ("c", w.WORD), ("d", ctypes.c_ubyte * 8)]
class REG(ctypes.Structure):
    _fields_ = [("StructSize", w.ULONG), ("ProviderName", w.LPCWSTR), ("ProviderVersion", w.LPCWSTR),
                ("SyncRootIdentity", ctypes.c_void_p), ("SyncRootIdentityLength", w.DWORD),
                ("FileIdentity", ctypes.c_void_p), ("FileIdentityLength", w.DWORD), ("ProviderId", GUID)]
class POL(ctypes.Structure):
    _fields_ = [("StructSize", w.ULONG), ("HydPrimary", w.USHORT), ("HydMod", w.USHORT), ("PopPrimary", w.USHORT),
                ("PopMod", w.USHORT), ("InSync", ctypes.c_int), ("HardLink", ctypes.c_int), ("Mgmt", ctypes.c_int)]
class META(ctypes.Structure):
    _fields_ = [("Creation", ctypes.c_longlong), ("Access", ctypes.c_longlong), ("Write", ctypes.c_longlong),
                ("Change", ctypes.c_longlong), ("Attributes", w.DWORD), ("FileSize", ctypes.c_longlong)]
class PLACE(ctypes.Structure):
    _fields_ = [("Name", w.LPCWSTR), ("Meta", META), ("FileIdentity", ctypes.c_void_p), ("FileIdentityLength", w.DWORD),
                ("Flags", ctypes.c_int), ("Result", ctypes.c_long), ("CreateUsn", ctypes.c_longlong)]

def make(root, count=2):
    cld = ctypes.WinDLL("cldapi.dll")
    for f in (cld.CfRegisterSyncRoot, cld.CfCreatePlaceholders, cld.CfUnregisterSyncRoot):
        f.restype = ctypes.c_long
    ident = ctypes.create_string_buffer(b"probe")
    g = uuid.uuid4()
    guid = GUID.from_buffer_copy(g.bytes_le)
    reg = REG(ctypes.sizeof(REG), "ProbeProvider", "1.0", ctypes.cast(ident, ctypes.c_void_p), 5, None, 0, guid)
    pol = POL(ctypes.sizeof(POL), 2, 0, 3, 0, 0, 0, 0)
    hr = cld.CfRegisterSyncRoot(w.LPCWSTR(str(root)), ctypes.byref(reg), ctypes.byref(pol), 0)
    print("register", hex(hr & 0xffffffff))
    names = ["online only.jpg", "online only.txt"]
    arr = (PLACE * 2)()
    for p, n in zip(arr, names):
        t = 133800000000000000
        p.Name = n
        p.Meta = META(t, t, t, t, 0x20, 123456)
        p.FileIdentity = ctypes.cast(ident, ctypes.c_void_p); p.FileIdentityLength = 5; p.Flags = 2
    done = w.DWORD(0)
    hr = cld.CfCreatePlaceholders(w.LPCWSTR(str(root)), arr, 2, 0, ctypes.byref(done))
    print("create", hex(hr & 0xffffffff), "made", done.value, [hex(p.Result & 0xffffffff) for p in arr])
    return cld

def look(root, label):
    k = ctypes.WinDLL("kernel32"); k.GetFileAttributesW.restype = w.DWORD
    print("---", label)
    for e in os.scandir(root):
        d = e.stat(follow_symlinks=False)
        out = {"scandir": hex(d.st_file_attributes), "tag": hex(getattr(d, "st_reparse_tag", 0)), "is_file": e.is_file(follow_symlinks=False),
               "is_symlink": e.is_symlink(), "GetFileAttributes": hex(k.GetFileAttributesW(e.path))}
        for name in ("stat", "lstat"):
            try:
                s = getattr(os, name)(e.path); out[name] = hex(s.st_file_attributes) + " tag " + hex(s.st_reparse_tag) + f" nlink {s.st_nlink}"
            except OSError as ex: out[name] = f"failed {ex.winerror}"
        print(e.name, out)

if __name__ == "__main__":
    nt = ctypes.WinDLL("ntdll")
    for f in (nt.RtlQueryProcessPlaceholderCompatibilityMode, nt.RtlSetProcessPlaceholderCompatibilityMode):
        f.restype = ctypes.c_byte
    nt.RtlSetProcessPlaceholderCompatibilityMode.argtypes = [ctypes.c_byte]
    print(sys.version, sys.executable, sys.getwindowsversion())
    if sys.argv[1] == "make":
        root = Path(sys.argv[2]); root.mkdir(parents=True); (root / "normal.txt").write_text("hello\n")
        make(root)
    else:
        root = Path(sys.argv[2])
    print("mode at start", nt.RtlQueryProcessPlaceholderCompatibilityMode())
    look(root, "default")
    print("set exposed, old mode was", nt.RtlSetProcessPlaceholderCompatibilityMode(2), "now", nt.RtlQueryProcessPlaceholderCompatibilityMode())
    look(root, "exposed")

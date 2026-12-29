"""Temporary: does Windows ever say a file that's here takes up 0 bytes?"""
import ctypes, os, random, subprocess, sys, time
from ctypes import wintypes
from pathlib import Path
import folder_facts as ff
import online_only_files as oof

SIZES = [1, 10, 100, 500, 650, 700, 900, 4096, 5000, 70000]
ROOT = Path(sys.argv[1])
bad = 0


def content(kind, n):
    return {"text": b"same line again\n" * n, "rand": random.Random(n).randbytes(n), "zero": b"\0" * n}[kind][:n]


def fill(folder):
    folder.mkdir(parents=True, exist_ok=True)
    for kind in ("text", "rand", "zero"):
        for n in SIZES:
            (folder / f"{kind}{n}.dat").write_bytes(content(kind, n))
    return folder


def run(*cmd):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, errors="replace")
    if p.returncode:
        print("  !!", cmd[0], cmd[1:3], p.returncode, (p.stdout + p.stderr).strip()[-300:])
    return p


def look(title, folder):
    global bad
    print("==", title)
    for kind in ("text", "rand", "zero"):
        row = []
        for n in SIZES:
            p = folder / f"{kind}{n}.dat"
            if not p.exists():
                row.append(f"{n}:missing"); continue
            st = os.stat(p)
            with os.scandir(folder) as it:
                e = next(x for x in it if x.name == p.name)
            disk = ff.windows_disk_size(str(p), st.st_size)
            absent = ff.is_absent(e, st, disk)
            cloud = ff.is_cloud_only(e) if hasattr(ff, "is_cloud_only") else "?"
            if absent or cloud is True:
                bad += 1
            row.append(f"{n}:{disk}{' ABSENT' if absent else ''}{' CLOUD' if cloud is True else ''}")
        print("  ", kind, " ".join(row), " attr", hex(os.lstat(folder / f"{kind}{SIZES[-1]}.dat").st_file_attributes))
    sys.stdout.flush()


# ---- files that a sync program looks after

class CallbackInfo(ctypes.Structure):
    _fields_ = [("StructSize", wintypes.DWORD), ("ConnectionKey", ctypes.c_longlong), ("Context", ctypes.c_void_p),
                ("VolumeGuidName", wintypes.LPCWSTR), ("VolumeDosName", wintypes.LPCWSTR),
                ("VolumeSerialNumber", wintypes.DWORD), ("SyncRootFileId", ctypes.c_longlong),
                ("SyncRootIdentity", ctypes.c_void_p), ("SyncRootIdentityLength", wintypes.DWORD),
                ("FileId", ctypes.c_longlong), ("FileSize", ctypes.c_longlong), ("FileIdentity", ctypes.c_void_p),
                ("FileIdentityLength", wintypes.DWORD), ("NormalizedPath", wintypes.LPCWSTR),
                ("TransferKey", ctypes.c_longlong), ("PriorityHint", ctypes.c_ubyte),
                ("CorrelationVector", ctypes.c_void_p), ("ProcessInfo", ctypes.c_void_p),
                ("RequestKey", ctypes.c_longlong)]


class OperationInfo(ctypes.Structure):
    _fields_ = [("StructSize", wintypes.ULONG), ("Type", ctypes.c_int), ("ConnectionKey", ctypes.c_longlong),
                ("TransferKey", ctypes.c_longlong), ("CorrelationVector", ctypes.c_void_p),
                ("SyncStatus", ctypes.c_void_p), ("RequestKey", ctypes.c_longlong)]


class Transfer(ctypes.Structure):
    _fields_ = [("Flags", ctypes.c_int), ("CompletionStatus", ctypes.c_long), ("Buffer", ctypes.c_void_p),
                ("Offset", ctypes.c_longlong), ("Length", ctypes.c_longlong)]


class OperationParameters(ctypes.Structure):
    _fields_ = [("ParamSize", wintypes.ULONG), ("TransferData", Transfer)]


CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(CallbackInfo), ctypes.c_void_p)


class CallbackRegistration(ctypes.Structure):
    _fields_ = [("Type", ctypes.c_uint), ("Callback", ctypes.c_void_p)]


@CALLBACK
def fetch(info, _params):
    try:
        i = info.contents
        name = i.NormalizedPath.rsplit("\\", 1)[-1]
        data = content(name[:4], i.FileSize)
        buf = ctypes.create_string_buffer(data, len(data))
        op = OperationInfo(ctypes.sizeof(OperationInfo), 0, i.ConnectionKey, i.TransferKey, None, None, i.RequestKey)
        par = OperationParameters(ctypes.sizeof(OperationParameters),
                                  Transfer(0, 0, ctypes.cast(buf, ctypes.c_void_p), 0, len(data)))
        r = ctypes.WinDLL("cldapi").CfExecute(ctypes.byref(op), ctypes.byref(par))
        if r:
            print("  !! CfExecute", hex(r & 0xFFFFFFFF), name)
    except Exception as err:
        print("  !! callback", repr(err))


def cloud(base):
    api = ctypes.WinDLL("cldapi")
    folder = base / "cloud"
    folder.mkdir()
    undo = oof.make_online_only(folder, {f"{k}{n}.dat": n for k in ("text", "rand", "zero") for n in SIZES})
    look("online only (every one should be CLOUD or ABSENT)", folder)
    global bad
    bad = 0
    table = (CallbackRegistration * 2)(CallbackRegistration(0, ctypes.cast(fetch, ctypes.c_void_p)),
                                       CallbackRegistration(0xFFFFFFFF, None))
    key = ctypes.c_longlong()
    oof.check(api.CfConnectSyncRoot(wintypes.LPCWSTR(str(folder)), table, None, 0, ctypes.byref(key)), "CfConnectSyncRoot")
    for p in sorted(folder.iterdir()):
        r = subprocess.run([sys.executable, "-c", "import sys;print(len(open(sys.argv[1],'rb').read()))", str(p)],
                           capture_output=True, text=True)
        if r.returncode:
            print("  !! read", p.name, r.stderr.strip()[-150:])
    time.sleep(2)
    look("downloaded from the cloud", folder)
    # and files that were made here, then handed to the sync program
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    api.CfConvertToPlaceholder.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    api.CfSetPinState.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    local = fill(folder / "made here")
    for p in sorted(local.iterdir()):
        h = k32.CreateFileW(str(p), 0xC0000000, 7, None, 3, 0, None)
        ident = ctypes.create_string_buffer(b"x")
        r = api.CfConvertToPlaceholder(h, ctypes.cast(ident, ctypes.c_void_p), 1, 1, None, None)
        k32.CloseHandle(wintypes.HANDLE(h))
        if r:
            print("  !! convert", p.name, hex(r & 0xFFFFFFFF))
    look("made here, then synced", local)
    api.CfDisconnectSyncRoot(key)
    undo()


print(sys.version, sys.getwindowsversion())
ff.show_cloud_details()
ROOT.mkdir(parents=True, exist_ok=True)
look("plain", fill(ROOT / "plain"))
d = fill(ROOT / "ntfs compressed"); run("compact", "/c", f"/s:{d}", "*"); look("ntfs compressed", d)
d = ROOT / "born compressed"; d.mkdir(); run("compact", "/c", d); look("made inside a compressed folder", fill(d))
for alg in ("xpress4k", "lzx"):
    d = fill(ROOT / alg); run("compact", "/c", "/f", f"/exe:{alg}", f"/s:{d}", "*"); look("compact /exe:" + alg, d)
d = fill(ROOT / "sparse")
for p in d.iterdir():
    run("fsutil", "sparse", "setflag", p)
look("sparse flag", d)
d = fill(ROOT / "encrypted"); run("cipher", "/e", "/a", f"/s:{d}"); look("encrypted", d)
subprocess.run(["powershell", "-c", f"New-SmbShare -Name probe -Path '{ROOT}' -FullAccess Everyone | Out-Null"])
for sub in ("plain", "ntfs compressed", "sparse", "lzx"):
    look("network share, " + sub, Path(r"\\localhost\probe") / sub)
cloud(ROOT)
if len(sys.argv) > 2:
    for drive in sys.argv[2:]:
        look("drive " + drive, fill(Path(drive + ":/probe")))
print("files that are here but wouldn't be opened:", bad)

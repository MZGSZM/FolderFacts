"""Makes real online-only files on Windows, with the same Cloud Files API that OneDrive uses.

No sync program is behind them, so reading one fails, where OneDrive would download it.
"""

import ctypes
import uuid
from ctypes import wintypes

FULL_HYDRATION = 2
ALWAYS_FULL_POPULATION = 3
MARK_IN_SYNC = 2
ALREADY_COMPLETE = 1                   # for a folder, or Windows asks a sync program what is in it
DIRECTORY = 0x10
ARCHIVE = 0x20
SOME_TIME = 133800000000000000          # December 2024, the way Windows counts


class SyncRegistration(ctypes.Structure):
    _fields_ = [("StructSize", wintypes.ULONG), ("ProviderName", wintypes.LPCWSTR),
                ("ProviderVersion", wintypes.LPCWSTR), ("SyncRootIdentity", ctypes.c_void_p),
                ("SyncRootIdentityLength", wintypes.DWORD), ("FileIdentity", ctypes.c_void_p),
                ("FileIdentityLength", wintypes.DWORD), ("ProviderId", ctypes.c_byte * 16)]


class SyncPolicies(ctypes.Structure):
    _fields_ = [("StructSize", wintypes.ULONG), ("Hydration", wintypes.USHORT), ("HydrationModifier", wintypes.USHORT),
                ("Population", wintypes.USHORT), ("PopulationModifier", wintypes.USHORT),
                ("InSync", ctypes.c_int), ("HardLink", ctypes.c_int), ("PlaceholderManagement", ctypes.c_int)]


class Placeholder(ctypes.Structure):
    _fields_ = [("RelativeFileName", wintypes.LPCWSTR), ("CreationTime", ctypes.c_longlong),
                ("LastAccessTime", ctypes.c_longlong), ("LastWriteTime", ctypes.c_longlong),
                ("ChangeTime", ctypes.c_longlong), ("FileAttributes", wintypes.DWORD),
                ("FileSize", ctypes.c_longlong), ("FileIdentity", ctypes.c_void_p),
                ("FileIdentityLength", wintypes.DWORD), ("Flags", ctypes.c_int),
                ("Result", ctypes.c_long), ("CreateUsn", ctypes.c_longlong)]


def check(result, what):
    if result:
        raise OSError(f"{what} failed with {result & 0xFFFFFFFF:#x}")


def make_online_only(folder, sizes):
    """Turn folder into a sync folder that holds online-only files, given as name -> size.

    A size of None makes an online-only folder. Returns a function that undoes the sync folder.
    """
    api = ctypes.WinDLL("cldapi")
    root = wintypes.LPCWSTR(str(folder))
    identity = ctypes.create_string_buffer(b"folder-facts test")
    pointer, length = ctypes.cast(identity, ctypes.c_void_p), len(identity)

    registration = SyncRegistration(
        ctypes.sizeof(SyncRegistration), "FolderFactsTest", "1.0", pointer, length, None, 0,
        (ctypes.c_byte * 16).from_buffer_copy(uuid.uuid4().bytes))
    policies = SyncPolicies(ctypes.sizeof(SyncPolicies), FULL_HYDRATION, 0, ALWAYS_FULL_POPULATION, 0, 0, 0, 0)
    check(api.CfRegisterSyncRoot(root, ctypes.byref(registration), ctypes.byref(policies), 0), "CfRegisterSyncRoot")

    files = (Placeholder * len(sizes))()
    for entry, (name, size) in zip(files, sizes.items()):
        entry.RelativeFileName = name
        entry.CreationTime = entry.LastAccessTime = entry.LastWriteTime = entry.ChangeTime = SOME_TIME
        entry.FileAttributes = DIRECTORY if size is None else ARCHIVE
        entry.FileSize = size or 0
        entry.FileIdentity, entry.FileIdentityLength = pointer, length
        entry.Flags = MARK_IN_SYNC | (ALREADY_COMPLETE if size is None else 0)
    check(api.CfCreatePlaceholders(root, files, len(files), 0, None), "CfCreatePlaceholders")
    return lambda: api.CfUnregisterSyncRoot(root)

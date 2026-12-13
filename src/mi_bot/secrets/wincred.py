"""Windows Credential Manager through advapi32 (ctypes; Windows only).

Generic credentials are protected per user by DPAPI. mi reads secrets from here
(keychain:// on Windows) and keeps its own HTTP bearer token here instead of in a file,
because POSIX file modes mean nothing on Windows.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2
ERROR_NOT_FOUND = 1168


class _CREDENTIAL(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


def _advapi():
    if sys.platform != "win32":
        raise OSError("Windows Credential Manager is only available on Windows")
    return ctypes.WinDLL("advapi32", use_last_error=True)


def _decode(blob: bytes) -> str:
    # Credentials saved by the Windows UI or cmdkey are UTF-16-LE; mi writes UTF-8.
    if len(blob) % 2 == 0 and blob[1::2].count(0) >= len(blob) // 4:
        try:
            return blob.decode("utf-16-le")
        except UnicodeDecodeError:
            pass
    return blob.decode("utf-8")


def read(target: str) -> str | None:
    advapi = _advapi()
    pcred = ctypes.POINTER(_CREDENTIAL)()
    if not advapi.CredReadW(target, CRED_TYPE_GENERIC, 0, ctypes.byref(pcred)):
        if ctypes.get_last_error() == ERROR_NOT_FOUND:
            return None
        raise OSError("CredReadW failed")
    try:
        cred = pcred.contents
        blob = ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize)
        return _decode(blob)
    finally:
        advapi.CredFree(pcred)


def write(target: str, value: str, user: str = "mi") -> None:
    advapi = _advapi()
    data = value.encode("utf-8")
    blob = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    cred = _CREDENTIAL()
    cred.Type = CRED_TYPE_GENERIC
    cred.TargetName = target
    cred.CredentialBlobSize = len(data)
    cred.CredentialBlob = ctypes.cast(blob, ctypes.POINTER(ctypes.c_ubyte))
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE
    cred.UserName = user
    if not advapi.CredWriteW(ctypes.byref(cred), 0):
        raise OSError("CredWriteW failed")


def delete(target: str) -> None:
    advapi = _advapi()
    if not advapi.CredDeleteW(target, CRED_TYPE_GENERIC, 0):
        if ctypes.get_last_error() != ERROR_NOT_FOUND:
            raise OSError("CredDeleteW failed")

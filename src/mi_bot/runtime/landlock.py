"""Run a command under a Landlock filesystem ruleset (Linux 6.2+, Landlock ABI >= 3).

    python -I -S landlock.py <rw-dir> -- <command> [args...]

The command may read and execute anything, but may write only beneath <rw-dir>. It may
also open /dev/null and GPU device nodes for writing, because drivers open those read-write.
The ruleset is applied to this process, which then execs the command, so the command and
everything it starts inherit it. On any failure this exits 126 without running the command:
a runtime reported as `filesystem: os` must never start unrestricted.

Landlock at any ABI does not mediate metadata changes to files the user owns: mode,
owner, extended attributes and timestamps. THREAT_MODEL.md (G6) lists that residual.

Stdlib only, and it imports nothing from mi: sandbox.py runs this file with -I -S.
"""

from __future__ import annotations

import ctypes
import glob
import os
import sys

# include/uapi/linux/landlock.h. The syscall numbers are the same on x86_64 and aarch64.
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1
PR_SET_NO_NEW_PRIVS = 38

WRITE_FILE = 1 << 1
REMOVE_DIR = 1 << 4
REMOVE_FILE = 1 << 5
MAKE_CHAR = 1 << 6
MAKE_DIR = 1 << 7
MAKE_REG = 1 << 8
MAKE_SOCK = 1 << 9
MAKE_FIFO = 1 << 10
MAKE_BLOCK = 1 << 11
MAKE_SYM = 1 << 12
REFER = 1 << 13  # ABI 2
TRUNCATE = 1 << 14  # ABI 3

# ABI 3 is the first that covers truncate(2); below it a "read-only" process could still
# empty any file the user can write, so older kernels get no filesystem containment.
MIN_ABI = 3
# Every write right in ABI 3. Read and execute are not handled, so they stay allowed.
# IOCTL_DEV (ABI 5) is left unhandled on purpose: GPU drivers work through device ioctls.
WRITE_RIGHTS = (
    WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_CHAR | MAKE_DIR | MAKE_REG | MAKE_SOCK
    | MAKE_FIFO | MAKE_BLOCK | MAKE_SYM | REFER | TRUNCATE
)  # fmt: skip
DEVICE_RIGHTS = WRITE_FILE | TRUNCATE  # the rights a rule on a single file may carry
# CUDA (/dev/nvidia*), Vulkan and ROCm (/dev/dri, /dev/kfd) open their nodes read-write.
DEVICE_PATTERNS = ("/dev/null", "/dev/dri", "/dev/kfd", "/dev/nvidia*")


class RulesetAttr(ctypes.Structure):
    # Only the first field of struct landlock_ruleset_attr: the kernel accepts the shorter
    # size and treats the later fields (network, scopes) as unhandled.
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class PathBeneathAttr(ctypes.Structure):
    _pack_ = 1  # struct landlock_path_beneath_attr is __attribute__((packed))
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.prctl.restype = ctypes.c_int
    return libc


def _check(ret: int, what: str) -> int:
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"{what}: {os.strerror(err)}")
    return ret


def abi_version() -> int:
    """The kernel's Landlock ABI version; 0 if it has none (or this is not Linux)."""
    if not sys.platform.startswith("linux"):
        return 0
    ret = _libc().syscall(
        ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET), None, ctypes.c_size_t(0),
        ctypes.c_ulong(LANDLOCK_CREATE_RULESET_VERSION),
    )  # fmt: skip
    return max(int(ret), 0)


def _allow(libc, ruleset: int, path: str, access: int) -> None:
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    try:
        rule = PathBeneathAttr(access, fd)
        _check(
            libc.syscall(
                ctypes.c_long(SYS_LANDLOCK_ADD_RULE), ctypes.c_long(ruleset),
                ctypes.c_long(LANDLOCK_RULE_PATH_BENEATH), ctypes.byref(rule), ctypes.c_ulong(0),
            ),
            "landlock_add_rule",
        )  # fmt: skip
    finally:
        os.close(fd)


def restrict(rw_dir: str) -> None:
    """Make this process (and what it execs) read-only everywhere except beneath rw_dir."""
    abi = abi_version()
    if abi < MIN_ABI:
        raise OSError(f"needs Landlock ABI >= {MIN_ABI}, this kernel has {abi}")
    libc = _libc()
    attr = RulesetAttr(WRITE_RIGHTS)
    ruleset = _check(
        libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET), ctypes.byref(attr),
            ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_ulong(0),
        ),
        "landlock_create_ruleset",
    )  # fmt: skip
    try:
        _allow(libc, ruleset, rw_dir, WRITE_RIGHTS)
        for pattern in DEVICE_PATTERNS:
            for path in sorted(glob.glob(pattern)):
                _allow(libc, ruleset, path, DEVICE_RIGHTS)
        # Required by landlock_restrict_self, and the runtime never needs setuid anyway.
        _check(
            libc.prctl(
                ctypes.c_int(PR_SET_NO_NEW_PRIVS), ctypes.c_ulong(1), ctypes.c_ulong(0),
                ctypes.c_ulong(0), ctypes.c_ulong(0),
            ),
            "prctl(PR_SET_NO_NEW_PRIVS)",
        )  # fmt: skip
        _check(
            libc.syscall(
                ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF), ctypes.c_long(ruleset),
                ctypes.c_ulong(0),
            ),
            "landlock_restrict_self",
        )  # fmt: skip
    finally:
        os.close(ruleset)


def main(args: list[str]) -> None:
    if len(args) < 3 or args[1] != "--":
        sys.stderr.write("usage: landlock.py <rw-dir> -- <command> [args...]\n")
        sys.exit(2)
    try:
        restrict(args[0])
    except Exception as exc:  # noqa: BLE001 - fail closed on anything, never run it unrestricted
        sys.stderr.write(f"mi landlock: not starting the runtime: {exc}\n")
        sys.exit(126)
    try:
        os.execvp(args[2], args[2:])  # noqa: S606 - an argv list, as subprocess would pass it
    except OSError as exc:
        sys.stderr.write(f"mi landlock: cannot exec: {exc.strerror}\n")
        sys.exit(127)


if __name__ == "__main__":
    main(sys.argv[1:])

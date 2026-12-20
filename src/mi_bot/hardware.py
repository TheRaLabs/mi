"""Hardware detection and model-tier selection, stdlib only.

Every probe goes through `Probe`, so tests can replay the output of `sysctl`,
`/proc/meminfo`, `nvidia-smi` or `vulkaninfo` from any OS.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass

GIB = 1024**3
SYSTEM_PATH = "" if os.name == "nt" else "/usr/sbin:/usr/bin:/sbin:/bin"


@dataclass(frozen=True)
class Hardware:
    os: str  # "macos" | "linux" | "windows"
    arch: str  # "arm64" | "x64"
    ram_bytes: int
    cpu_count: int
    accel: str  # "metal" | "cuda" | "vulkan" | "none"
    gpu_name: str = ""
    vram_bytes: int = 0

    @property
    def ram_gib(self) -> float:
        return self.ram_bytes / GIB

    def to_dict(self) -> dict:
        return {**asdict(self), "ram_gib": round(self.ram_gib, 1)}


class Probe:
    """The side-effecting bits, isolated so tests can fake them."""

    def platform(self) -> str:
        return sys.platform

    def machine(self) -> str:
        return platform.machine()

    def read(self, path: str) -> str | None:
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return None

    def run(self, argv: list[str]) -> str | None:
        # The system directories come after the caller's PATH: a launcher may leave out
        # /usr/sbin, where macOS keeps sysctl, and mi then read RAM as 0.
        search = os.pathsep.join(filter(None, [os.environ.get("PATH", ""), SYSTEM_PATH]))
        exe = shutil.which(argv[0], path=search)
        if not exe:
            return None
        try:
            proc = subprocess.run(
                [exe, *argv[1:]], capture_output=True, text=True, timeout=10, check=False,
                stdin=subprocess.DEVNULL,
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired):
            return None
        return proc.stdout if proc.returncode == 0 else None

    def windows_ram(self) -> int:
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
        return int(stat.ullTotalPhys)

    def cpu_count(self) -> int:
        return os.cpu_count() or 1


def _os_name(plat: str) -> str:
    if plat == "darwin":
        return "macos"
    if plat == "win32":
        return "windows"
    return "linux"


def _arch(machine: str) -> str:
    m = machine.lower()
    return "arm64" if m in ("arm64", "aarch64", "armv8l") else "x64"


def _ram(probe: Probe, osname: str) -> int:
    if osname == "macos":
        out = probe.run(["sysctl", "-n", "hw.memsize"])
        return int(out.strip()) if out and out.strip().isdigit() else 0
    if osname == "windows":
        try:
            return probe.windows_ram()
        except (OSError, AttributeError):
            return 0
    text = probe.read("/proc/meminfo") or ""
    match = re.search(r"^MemTotal:\s+(\d+)\s+kB", text, re.M)
    return int(match.group(1)) * 1024 if match else 0


def _gpu(probe: Probe, osname: str, arch: str) -> tuple[str, str, int]:
    if osname == "macos":
        return ("metal", "Apple GPU", 0) if arch == "arm64" else ("none", "", 0)
    out = probe.run(
        ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"]
    )
    if out and out.strip():
        name, _, mem = out.strip().splitlines()[0].rpartition(",")
        try:
            return "cuda", name.strip(), int(float(mem.strip())) * 1024 * 1024
        except ValueError:
            return "cuda", name.strip(), 0
    out = probe.run(["vulkaninfo", "--summary"])
    if out and "PHYSICAL_DEVICE_TYPE_DISCRETE_GPU" in out:
        name = re.search(r"deviceName\s*=\s*(.+)", out)
        return "vulkan", name.group(1).strip() if name else "GPU", 0
    return "none", "", 0


def detect(probe: Probe | None = None) -> Hardware:
    probe = probe or Probe()
    osname = _os_name(probe.platform())
    arch = _arch(probe.machine())
    accel, gpu_name, vram = _gpu(probe, osname, arch)
    return Hardware(osname, arch, _ram(probe, osname), probe.cpu_count(), accel, gpu_name, vram)


def pick_tier(hw: Hardware, requested: int | None = None) -> int:
    """Tier 1 unless there is clearly room for more. Tier 3 is opt-in only."""
    if requested == 3:
        if hw.ram_gib < 30:
            raise ValueError("tier 3 needs about 32 GB of RAM")
        return 3
    if requested in (1, 2):
        return requested
    if hw.ram_gib >= 14 or hw.vram_bytes >= 6 * GIB:
        return 2
    return 1


def low_memory(hw: Hardware) -> bool:
    """Tier-1 class machines: skip llama.cpp's CPU weight repack, which doubles RSS."""
    return hw.ram_gib < 14


def llama_asset_key(hw: Hardware, accel: str = "auto") -> str:
    """Which official llama.cpp build fits this machine."""
    if accel == "auto":
        # Prefer Vulkan for any discrete GPU: small download, works on NVIDIA/AMD/Intel.
        accel = {"cuda": "vulkan", "vulkan": "vulkan"}.get(hw.accel, "cpu")
    if hw.os == "macos":
        return f"macos-{hw.arch}"
    if hw.os == "windows":
        if accel == "cuda" and hw.arch == "x64":
            return "win-cuda-12.4-x64"
        if accel == "vulkan" and hw.arch == "x64":
            return "win-vulkan-x64"
        return f"win-cpu-{hw.arch}"
    if accel == "cuda" and hw.arch == "x64":
        return "ubuntu-cuda-12.8-x64"
    if accel == "vulkan":
        return f"ubuntu-vulkan-{hw.arch}"
    return f"ubuntu-{hw.arch}"

import sys

import pytest

from mi_bot.hardware import GIB, Hardware, Probe, detect, llama_asset_key, low_memory, pick_tier


class FakeProbe(Probe):
    def __init__(self, plat, machine, files=None, cmds=None, win_ram=0, cpus=8):
        self._plat, self._machine = plat, machine
        self.files, self.cmds, self.win_ram, self.cpus = files or {}, cmds or {}, win_ram, cpus

    def platform(self):
        return self._plat

    def machine(self):
        return self._machine

    def read(self, path):
        return self.files.get(path)

    def run(self, argv):
        return self.cmds.get(argv[0])

    def windows_ram(self):
        return self.win_ram

    def cpu_count(self):
        return self.cpus


def test_detect_apple_silicon():
    hw = detect(FakeProbe("darwin", "arm64", cmds={"sysctl": "8589934592\n"}))
    assert (hw.os, hw.arch, hw.accel, hw.ram_bytes) == ("macos", "arm64", "metal", 8 * GIB)


def test_detect_linux_nvidia():
    probe = FakeProbe(
        "linux",
        "x86_64",
        files={"/proc/meminfo": "MemTotal:       16303000 kB\nMemFree: 1 kB\n"},
        cmds={"nvidia-smi": "NVIDIA GeForce RTX 3060, 12288\n"},
    )
    hw = detect(probe)
    assert hw.accel == "cuda" and hw.vram_bytes == 12 * GIB and hw.gpu_name.endswith("3060")
    assert hw.ram_bytes == 16303000 * 1024


def test_detect_linux_vulkan_discrete_only():
    vk = "deviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU\ndeviceName = AMD Radeon RX 7600\n"
    hw = detect(
        FakeProbe(
            "linux",
            "x86_64",
            files={"/proc/meminfo": "MemTotal: 8000000 kB"},
            cmds={"vulkaninfo": vk},
        )
    )
    assert hw.accel == "vulkan" and hw.gpu_name == "AMD Radeon RX 7600"
    igpu = "deviceType = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU\n"
    hw = detect(
        FakeProbe(
            "linux",
            "x86_64",
            files={"/proc/meminfo": "MemTotal: 8000000 kB"},
            cmds={"vulkaninfo": igpu},
        )
    )
    assert hw.accel == "none"


def test_detect_windows_cpu():
    hw = detect(FakeProbe("win32", "AMD64", win_ram=8 * GIB))
    assert (hw.os, hw.arch, hw.accel, hw.ram_gib) == ("windows", "x64", "none", 8.0)


def hw(ram_gib, accel="none", vram_gib=0, os="linux", arch="x64"):
    return Hardware(os, arch, int(ram_gib * GIB), 8, accel, "", int(vram_gib * GIB))


@pytest.mark.parametrize(
    "machine, requested, tier",
    [
        (hw(7.6), None, 1),  # an "8 GB" Linux box reports ~7.6 GiB
        (hw(8, "metal", os="macos", arch="arm64"), None, 1),  # 8 GB Apple Silicon
        (hw(13.5), None, 1),
        (hw(16), None, 2),
        (hw(16, "metal", os="macos", arch="arm64"), None, 2),
        (hw(8, "cuda", vram_gib=8), None, 2),  # GPU with >= 6 GiB VRAM
        (hw(8, "cuda", vram_gib=4), None, 1),
        (hw(64), None, 2),  # tier 3 is opt-in
        (hw(64), 3, 3),
        (hw(16), 1, 1),
    ],
)
def test_pick_tier(machine, requested, tier):
    assert pick_tier(machine, requested) == tier


def test_tier3_needs_ram():
    with pytest.raises(ValueError):
        pick_tier(hw(16), 3)


def test_low_memory_flag():
    assert low_memory(hw(8)) and not low_memory(hw(16))


@pytest.mark.parametrize(
    "machine, accel, key",
    [
        (hw(8, "metal", os="macos", arch="arm64"), "auto", "macos-arm64"),
        (hw(8, os="macos"), "auto", "macos-x64"),
        (hw(8), "auto", "ubuntu-x64"),
        (hw(8, arch="arm64"), "auto", "ubuntu-arm64"),
        (hw(16, "cuda", 8), "auto", "ubuntu-vulkan-x64"),
        (hw(16, "cuda", 8), "cuda", "ubuntu-cuda-12.8-x64"),
        (hw(8, os="windows"), "auto", "win-cpu-x64"),
        (hw(16, "vulkan", os="windows"), "auto", "win-vulkan-x64"),
        (hw(8, os="windows", arch="arm64"), "auto", "win-cpu-arm64"),
    ],
)
def test_asset_choice(machine, accel, key):
    from mi_bot import registry

    assert llama_asset_key(machine, accel) == key
    assert key in registry.load().assets


def test_detect_this_machine_runs():
    real = detect()
    assert real.ram_bytes > 0 and real.cpu_count >= 1


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX system directories")
def test_probe_finds_a_system_tool_that_path_leaves_out(monkeypatch):
    # sysctl lives in /usr/sbin, which the PATH a launcher gives mi may not hold
    monkeypatch.setenv("PATH", "/nonexistent")
    assert Probe().run(["true"]) == ""


@pytest.mark.skipif(sys.platform != "darwin", reason="sysctl is the macOS RAM probe")
def test_detect_reads_mac_ram_without_usr_sbin_on_path(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert detect().ram_bytes > 0

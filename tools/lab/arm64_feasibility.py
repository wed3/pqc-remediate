#!/usr/bin/env python3
"""Read-only disposable-runner feasibility inventory. Does not boot a guest."""

import json
from pathlib import Path
import platform
import shutil
import sys


def assess(architecture, backend, tools, firmware):
    return dict(architecture=architecture, acceleration=backend,
                tools=tools, firmware=firmware, boot_test="not_run",
                candidate=architecture == "aarch64" and backend == "kvm" and all(tools.values()) and bool(firmware),
                production_authorized=False,
                limitations=["existing VM harness is x86-64 only", "no arm64 guest acceptance performed",
                             "CachyOS x86-64 KVM cannot accelerate an arm64 guest"])


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "linux/tests/vm"))
    from host import backend
    tools = {name: bool(shutil.which(name)) for name in
             ("qemu-system-aarch64", "qemu-img", "xorriso", "ssh", "curl")}
    firmware = [str(p) for directory in (Path("/usr/share/AAVMF"), Path("/usr/share/qemu-efi-aarch64"))
                for p in directory.glob("*.fd")]
    print(json.dumps(assess(platform.machine(), backend(), tools, sorted(firmware)), indent=2))


if __name__ == "__main__":
    main()

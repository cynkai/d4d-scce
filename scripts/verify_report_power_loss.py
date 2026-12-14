"""Cut power to a disposable Linux VM during publication and inspect ext4 after reboot."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zlib


INIT = """#!/bin/busybox sh
set -e
/bin/busybox mkdir -p /usr/sbin /usr/bin
/bin/busybox --install -s
mount -t devtmpfs none /dev
mount -t proc none /proc
mount -t sysfs none /sys
modprobe virtio_blk
modprobe ext4
mkdir -p /data /web
mount -t ext4 -o commit=600 /dev/vda /data
mount -t ext4 -o commit=600 /dev/vdb /web
exec /usr/bin/python3 -B -u /power.py guest
"""


def guest():
    import ctypes
    import report_storage as storage

    data, web = Path("/data"), Path("/web")
    report, snapshot = data / "report.json", web / "report_data.js"
    witness = web / "dirty"
    case, phase = Path("/proc/cmdline").read_text().split("test=")[1].split()[0].split(",")
    old, new = {"v": "old"}, {"v": "new"}

    def read_pair():
        left = json.loads(report.read_bytes()) if report.exists() else None
        if snapshot.exists():
            js = snapshot.read_text()
            assert js.startswith(storage.SNAPSHOT_PREFIX) and js.endswith(";")
            right = json.loads(js[len(storage.SNAPSHOT_PREFIX):-1])
        else:
            right = None
        return left, right

    def cut():
        witness.write_text("unsynced")
        print("POWER-CUT")
        while True:
            time.sleep(1)

    if phase == "recover":
        pair = read_pair()
        print("recovered", case, pair, "dirty marker lost:", not witness.exists())
        assert not witness.exists()
        if case in ("success", "split", "shared", "resumed"):
            assert pair == (new, new)
        elif case == "first":
            assert pair == (None, None)
        elif case == "pointer":
            assert pair in ((old, old), (new, new))
        else:
            assert pair == (old, old)
        if case == "shared":
            assert snapshot.read_bytes() == (web / "live" / snapshot.name).read_bytes()
        storage.publish_report_files({"v": "retry"}, data, web)
        assert read_pair() == ({"v": "retry"}, {"v": "retry"})
        print("VERIFIED")
        while True:
            time.sleep(1)

    if case in ("split", "migration"):
        report.write_text(json.dumps(old))
        snapshot.write_text(storage.SNAPSHOT_PREFIX + json.dumps(old) + ";")
    elif case != "first":
        live = web / "live" if case == "shared" else web
        storage.publish_report_files({"v": "earlier"}, data, live)
        storage.publish_report_files(old, data, live)
        if case == "shared":
            snapshot.write_text(storage.SNAPSHOT_PREFIX + '{"v": "bundle"};')
    os.sync()
    replace = Path.replace
    retrying = False

    def replace_then_cut(path, target):
        switching = target.name == "current" and target.is_symlink()
        result = replace(path, target)
        if case == "migration" and target == report:
            cut()
        if (case in ("first", "reuse") or retrying) and path.name == target.name == "report.json":
            cut()
        if switching:
            if case in ("split", "shared"):
                # Let the data disk finish writing its journal ahead of the web disk.
                fd = os.open(data, os.O_RDONLY)
                try:
                    assert ctypes.CDLL(None).syncfs(fd) == 0
                finally:
                    os.close(fd)
                cut()
            if case == "pointer":
                cut()
            if case == "resumed":
                raise InterruptedError("lost writer before directory sync")
        return result

    Path.replace = replace_then_cut
    try:
        storage.publish_report_files(new, data, web)
    except InterruptedError:
        assert case == "resumed"
        retrying = True
        storage.publish_report_files({"v": "interrupted retry"}, data, web)
    assert case == "success"
    cut()


def boot(case, phase):
    args = ["qemu-system-aarch64", "-machine", "virt", "-cpu", "max", "-m", "512",
            "-nodefaults", "-display", "none", "-serial", "stdio", "-no-reboot",
            "-kernel", "kernel", "-initrd", "ramfs",
            "-append", f"console=ttyAMA0 quiet panic=-1 rdinit=/power-init test={case},{phase}"]
    for name in ("data", "web"):
        args += ["-drive", f"if=none,id={name},file={name}.raw,format=raw,cache=writethrough",
                 "-device", f"virtio-blk-pci,drive={name}"]
    expected = "POWER-CUT" if phase == "save" else "VERIFIED"
    with open("console", "w") as log, subprocess.Popen(args, stdout=log, stderr=log) as vm:
        try:
            for _ in range(800):
                output = Path("console").read_text(errors="replace")
                if expected in output.splitlines():
                    if phase == "recover":
                        print(next(line for line in output.splitlines() if line.startswith("recovered ")))
                    return
                if vm.poll() is not None:
                    break
                time.sleep(.05)
            raise AssertionError(Path("console").read_text(errors="replace")[-2000:])
        finally:
            vm.kill()


def prepare():
    # Alpine arm64 packages the kernel as a gzip-compressed EFI zboot image.
    kernel = Path("/boot/vmlinuz-virt").read_bytes()
    assert kernel[4:8] == b"zimg" and kernel[24:28] == b"gzip"
    start = int.from_bytes(kernel[8:12], "little")
    Path("kernel").write_bytes(zlib.decompress(kernel[start:], wbits=31))
    Path("power-init").write_text(INIT)
    Path("power-init").chmod(0o755)
    subprocess.run("""
        set -e
        mkdir -p root
        cd root
        zcat /boot/initramfs-virt | cpio -idmu --quiet
        cp ../power-init /verify/power.py /verify/report_storage.py .
        mkdir -p usr/bin usr/lib
        cp -L /usr/bin/python3 usr/bin/
        cp -a /usr/lib/python3.* /usr/lib/libpython*.so* /usr/lib/libffi.so* usr/lib/
        find . ! -name '*.pyc' | cpio --quiet -o -H newc > ../ramfs
    """, shell=True, check=True)


def run_lab():
    # Only disposable images in this private directory are ever formatted.
    with tempfile.TemporaryDirectory() as directory:
        os.chdir(directory)
        prepare()
        for case in ("split", "first", "migration", "reuse", "pointer", "success", "shared", "resumed"):
            for name in ("data", "web"):
                disk = Path(name + ".raw")
                disk.unlink(missing_ok=True)
                subprocess.run(["mkfs.ext4", "-q", "-F", disk.name, "64M"], check=True)
            boot(case, "save")
            boot(case, "recover")


def main():
    script = Path(__file__).resolve()
    storage = script.parents[1] / "src/report_storage.py"
    subprocess.run([
        "docker", "run", "--rm", "--platform", "linux/arm64",
        "-v", f"{script}:/verify/power.py:ro", "-v", f"{storage}:/verify/report_storage.py:ro",
        "alpine:3.22", "sh", "-ec",
        "apk add --no-cache linux-virt qemu-system-aarch64 python3 e2fsprogs cpio kmod >/dev/null && "
        "python3 -u /verify/power.py lab",
    ], check=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["guest"]:
        guest()
    elif sys.argv[1:] == ["lab"]:
        run_lab()
    else:
        main()

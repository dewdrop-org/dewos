#!/usr/bin/env python3
"""Read-only host preflight & ready-to-run QEMU VFIO launcher for DewOS Step-3 NVIDIA testing.

This script NEVER modifies host configuration, kernel modules, or system files.
- With `--check` (default): inspects host IOMMU groups & NVIDIA PCIe driver binding read-only.
- With `--launch`: only boots QEMU with `-device vfio-pci,host=<bdf>` if the entire IOMMU group is ALREADY bound to `vfio-pci` and `/dev/vfio/vfio` + `/dev/vfio/<group>` are R/W accessible.
"""
import argparse
import os
import pathlib
import subprocess
import sys


def find_nvidia_gpus():
    devs = []
    pci_root = pathlib.Path("/sys/bus/pci/devices")
    if not pci_root.exists():
        return devs
    for dev in sorted(pci_root.iterdir()):
        try:
            vendor = (dev / "vendor").read_text().strip()
            if vendor != "0x10de":
                continue
            cls = (dev / "class").read_text().strip()
            if not (cls.startswith("0x0300") or cls.startswith("0x0302")):
                continue
            dev_id = (dev / "device").read_text().strip()
            drv_link = dev / "driver"
            driver = os.path.basename(os.readlink(drv_link)) if drv_link.is_symlink() else "unbound"
            iommu_link = dev / "iommu_group"
            group = os.path.basename(os.readlink(iommu_link)) if iommu_link.is_symlink() else "none"
            devs.append({
                "bdf": dev.name,
                "device": dev_id,
                "class": cls,
                "driver": driver,
                "iommu_group": group,
            })
        except OSError:
            continue
    return devs


def check_iommu_group_siblings(group):
    """Return list of (bdf, driver) for non-bridge sibling devices NOT bound to vfio-pci."""
    unready = []
    gdir = pathlib.Path(f"/sys/kernel/iommu_groups/{group}/devices")
    if not gdir.exists():
        return [("group-missing", "none")]
    for dev in sorted(gdir.iterdir()):
        try:
            cls = (dev / "class").read_text().strip()
            if cls.startswith("0x0604"):  # PCIe root/downstream bridge
                continue
            drv_link = dev / "driver"
            drv = os.path.basename(os.readlink(drv_link)) if drv_link.is_symlink() else "unbound"
            if drv != "vfio-pci":
                unready.append((dev.name, drv))
        except OSError:
            unready.append((dev.name, "error"))
    return unready


def main():
    ap = argparse.ArgumentParser(description="DewOS Step-3 NVIDIA VFIO preflight & QEMU launcher (read-only)")
    ap.add_argument("--launch", action="store_true", help="Launch QEMU with VFIO passthrough if GPU & IOMMU group are already bound to vfio-pci")
    ap.add_argument("--bdf", default="", help="PCI BDF (e.g. 0000:01:00.0); selects first NVIDIA GPU if omitted")
    ap.add_argument("--kernel", default="build/desktop_test/dewos-desktop-x86_64.elf", help="Path to DewOS x86_64 ELF (with embedded initramfs)")
    args = ap.parse_args()

    gpus = find_nvidia_gpus()
    if not gpus:
        print("nvidia-vfio-preflight: no NVIDIA PCIe GPU (vendor 0x10de, class 0x0300/0x0302) found.")
        return 1

    for g in gpus:
        print(f"Detected NVIDIA GPU: {g['bdf']} (device={g['device']}, class={g['class']}, driver={g['driver']}, iommu_group={g['iommu_group']})")

    target = None
    if not args.bdf:
        target = gpus[0]
    else:
        exact = [g for g in gpus if g["bdf"] == args.bdf]
        if len(exact) == 1:
            target = exact[0]
        else:
            suffix = [g for g in gpus if g["bdf"].endswith(args.bdf)]
            if len(suffix) == 1:
                target = suffix[0]
            elif len(suffix) > 1:
                print(f"ERROR: ambiguous --bdf '{args.bdf}' matches {[g['bdf'] for g in suffix]}.")
                return 1

    if not target:
        print(f"ERROR: requested BDF {args.bdf} not found.")
        return 1

    if target["iommu_group"] == "none":
        print("\nStatus: IOMMU is disabled on this host (no /sys/bus/pci/devices/.../iommu_group).")
        print("VFIO passthrough requires VT-d / AMD-Vi enabled in firmware and kernel.")
        return 0 if not args.launch else 2

    vfio_ctr = pathlib.Path("/dev/vfio/vfio")
    vfio_dev = pathlib.Path(f"/dev/vfio/{target['iommu_group']}")
    unready_siblings = check_iommu_group_siblings(target["iommu_group"])
    ready = (
        target["driver"] == "vfio-pci"
        and not unready_siblings
        and vfio_ctr.exists() and os.access(vfio_ctr, os.R_OK | os.W_OK)
        and vfio_dev.exists() and os.access(vfio_dev, os.R_OK | os.W_OK)
    )
    if not ready:
        print("\nStatus: NOT ready for VFIO passthrough (host display/desktop untouched).")
        if unready_siblings:
            print(f"  Unbound/non-vfio IOMMU group {target['iommu_group']} devices: {unready_siblings}")
        print("When you want to test raw NVIDIA hardware passthrough in DewOS without modifying permanent boot files:")
        print(f"  1. Ensure your desktop is running on your integrated GPU (not {target['bdf']}).")
        print(f"  2. Bind all devices in IOMMU group {target['iommu_group']} to vfio-pci and grant R/W access to {vfio_ctr} and {vfio_dev}.")
        print(f"  3. Run: python3 tools/run_nvidia_vfio.py --launch --bdf {target['bdf']}")
        return 0 if not args.launch else 2

    if not args.launch:
        print(f"\nStatus: READY ({target['bdf']} and IOMMU group {target['iommu_group']} bound to vfio-pci; {vfio_ctr} & {vfio_dev} accessible).")
        print("Run with --launch to boot DewOS with raw NVIDIA GPU passthrough.")
        return 0

    if not pathlib.Path(args.kernel).exists():
        print(f"ERROR: kernel ELF not found at {args.kernel}. Run `just test-desktop` or `just build-all` first.")
        return 1

    if not (os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)):
        print("ERROR: /dev/kvm is not readable/writable; VFIO passthrough requires KVM acceleration.")
        return 1

    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35,accel=kvm",
        "-cpu", "host",
        "-m", "512M",
        "-vga", "std",
        "-device", f"vfio-pci,host={target['bdf']},multifunction=on",
        "-device", "virtio-keyboard-pci",
        "-device", "virtio-mouse-pci",
        "-serial", "stdio",
        "-kernel", args.kernel,
    ]
    print("Launching:", " ".join(cmd))
    return subprocess.call(cmd)


if __name__ == "__main__":
    sys.exit(main())

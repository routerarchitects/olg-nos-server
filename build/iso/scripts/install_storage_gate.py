#!/usr/bin/env python3
"""
OLG PKI 2.0 Installer Storage Preflight (Revised REQ-OLG-STR-03).

Responsibility boundary:
  - Phase 3 preserves storage and enforces safe, deterministic disk layout selection.
  - Phase 2 (after boot) validates factory credentials and hardware identity.
  - No hardware-profile authorization flags or preconfigured disk IDs are required.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

EFI_PART_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
LINUX_FS_PART_TYPE = "0fc63daf-8483-4772-8e79-3d69d8477de4"

MIB = 1024 * 1024
GIB = 1024 * 1024 * 1024
MIN_DISK_BYTES = 64 * GIB
MIN_ROOT_BYTES = 48 * GIB
MAX_ROOT_BYTES = 96 * GIB
ESP_BYTES = 512 * MIB
CERTS_BYTES = 32 * MIB
GPT_OVERHEAD_BYTES = 16 * MIB

ALLOWED_BY_ID_PREFIXES = ("nvme-", "ata-", "virtio-", "scsi-")
REQUIRED_FRESH_IDS = {
    "disk-target",
    "part-esp",
    "part-root",
    "part-certs",
    "format-esp",
    "format-root",
    "format-certs",
    "mount-root",
    "mount-esp",
}
REQUIRED_PRESERVE_IDS = {
    "disk-target",
    "part-esp",
    "part-root",
    "part-certs",
    "format-esp",
    "format-root",
    "mount-root",
    "mount-esp",
}


class StorageGateError(RuntimeError):
    """Structured storage preflight error with a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _run_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def calculate_root_size_bytes(disk_size_bytes: int) -> int:
    """Computes clamp(floor(disk_size / 2), 48 GiB, 96 GiB) and verifies layout fits."""
    if disk_size_bytes < MIN_DISK_BYTES:
        raise StorageGateError(
            "TARGET_DISK_TOO_SMALL",
            f"Disk size {disk_size_bytes} bytes is below minimum 64 GiB ({MIN_DISK_BYTES} bytes)",
        )
    root_size = max(MIN_ROOT_BYTES, min(MAX_ROOT_BYTES, disk_size_bytes // 2))
    required = ESP_BYTES + root_size + CERTS_BYTES + GPT_OVERHEAD_BYTES
    if required > disk_size_bytes:
        raise StorageGateError(
            "TARGET_DISK_TOO_SMALL",
            f"Calculated layout ({required} bytes) exceeds disk capacity ({disk_size_bytes} bytes)",
        )
    return root_size


def enumerate_olg_certs(
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_cmd,
    path_exists: Callable[[str], bool] = os.path.exists,
    is_block_dev: Callable[[str], bool] | None = None,
    realpath_fn: Callable[[str], str] = os.path.realpath,
) -> str | None:
    """
    Runs `blkid -o device -t LABEL=OLG_CERTS`.
    Returns the single OLG_CERTS device path, or None if exit code is 2 (none found).
    """
    res = runner(["blkid", "-o", "device", "-t", "LABEL=OLG_CERTS"])
    if res.returncode == 2 and not res.stdout.strip():
        return None
    if res.returncode != 0:
        raise StorageGateError(
            "STORAGE_INSPECTION_FAILED",
            f"blkid LABEL=OLG_CERTS failed with exit {res.returncode}: {res.stderr.strip()}",
        )

    devices = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if len(devices) > 1:
        raise StorageGateError(
            "DUPLICATE_FACTORY_PARTITIONS",
            f"Found multiple OLG_CERTS partitions: {', '.join(devices)}",
        )
    if len(devices) == 0:
        return None

    dev = devices[0]
    if not path_exists(dev):
        raise StorageGateError("STORAGE_INSPECTION_FAILED", f"Discovered OLG_CERTS path {dev} does not exist")
    if is_block_dev is None:
        try:
            st = os.stat(dev)
            if not stat.S_ISBLK(st.st_mode):
                raise StorageGateError("STORAGE_INSPECTION_FAILED", f"{dev} is not a block device")
        except OSError as exc:
            raise StorageGateError("STORAGE_INSPECTION_FAILED", f"stat {dev} failed: {exc}") from exc
    elif not is_block_dev(dev):
        raise StorageGateError("STORAGE_INSPECTION_FAILED", f"{dev} is not a block device")

    resolved = realpath_fn(dev)
    if not resolved:
        raise StorageGateError("STORAGE_INSPECTION_FAILED", f"realpath failed for {dev}")

    type_res = runner(["lsblk", "-d", "-n", "-o", "TYPE", resolved])
    if type_res.returncode != 0 or type_res.stdout.strip() != "part":
        raise StorageGateError(
            "NONCANONICAL_LAYOUT",
            f"OLG_CERTS device {resolved} must be a partition (got type={type_res.stdout.strip()!r})",
        )
    return resolved


def resolve_stable_disk_by_id(
    disk_realpath: str,
    by_id_dir: Path = Path("/dev/disk/by-id"),
    realpath_fn: Callable[[str], str] = os.path.realpath,
) -> str:
    """Resolves a physical disk path to its single canonical /dev/disk/by-id/ link."""
    if not by_id_dir.is_dir():
        raise StorageGateError("STABLE_DISK_ID_NOT_FOUND", f"Missing {by_id_dir}")

    matches: list[tuple[int, str]] = []
    for entry in sorted(by_id_dir.iterdir()):
        name = entry.name
        if "-part" in name or name.startswith("usb-"):
            continue
        pref_rank = next((i for i, p in enumerate(ALLOWED_BY_ID_PREFIXES) if name.startswith(p)), None)
        if pref_rank is None:
            continue
        if realpath_fn(str(entry)) == disk_realpath:
            matches.append((pref_rank, str(entry)))

    if not matches:
        raise StorageGateError("STABLE_DISK_ID_NOT_FOUND", f"No approved /dev/disk/by-id/ link resolves to {disk_realpath}")
    matches.sort()
    return matches[0][1]


GLOB_METACHARS = ("*", "?", "[", "]")


def _has_glob_metacharacters(value: str) -> bool:
    return any(ch in value for ch in GLOB_METACHARS)


def _read_udev_serial(
    disk_path: str,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]],
) -> str:
    """Reads udev ID_SERIAL (the value Subiquity matches for match.serial) for disk_path."""
    res = runner(["udevadm", "info", "--query=property", f"--name={disk_path}"])
    if res.returncode != 0:
        raise StorageGateError(
            "STORAGE_INSPECTION_FAILED",
            f"udevadm property lookup failed for {disk_path}: {res.stderr.strip()}",
        )
    for line in res.stdout.splitlines():
        if line.startswith("ID_SERIAL="):
            return line.split("=", 1)[1].strip()
    return ""


def resolve_unique_disk_match(
    disk_realpath: str,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_cmd,
) -> tuple[str, str]:
    """
    Resolves a unique hardware serial (ID_SERIAL) for Subiquity `match.serial`.
    Rejects missing serials, glob metacharacters (* ? [ ]), and serials shared by
    any other disk; never emits undocumented keys (like wwn) or volatile /dev/ paths.
    """
    target_serial = _read_udev_serial(disk_realpath, runner)
    if not target_serial:
        raise StorageGateError(
            "STABLE_DISK_ID_NOT_FOUND",
            f"Disk {disk_realpath} has no udev ID_SERIAL for Subiquity match.serial",
        )
    if _has_glob_metacharacters(target_serial):
        raise StorageGateError(
            "STABLE_DISK_ID_NOT_FOUND",
            f"Disk {disk_realpath} ID_SERIAL {target_serial!r} contains glob metacharacters",
        )

    lsblk_data = _run_lsblk_json(["-d", "-o", "PATH,TYPE"], runner)
    all_disks = [
        d.get("path") for d in lsblk_data.get("blockdevices", [])
        if d.get("type") == "disk" and d.get("path")
    ]
    if disk_realpath not in all_disks:
        all_disks.append(disk_realpath)

    for path in all_disks:
        if path == disk_realpath:
            continue
        other_serial = _read_udev_serial(path, runner)
        if other_serial and other_serial == target_serial:
            raise StorageGateError(
                "AMBIGUOUS_INSTALL_DISKS",
                f"Hardware ID_SERIAL {target_serial!r} for {disk_realpath} is duplicated on {path}",
            )

    return "serial", target_serial


def get_installer_backing_disks(
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_cmd,
) -> set[str]:
    """Returns realpaths of disks backing /cdrom, /run/live, or /isodevice."""
    backing: set[str] = set()
    for mnt in ("/cdrom", "/run/live", "/isodevice"):
        mres = runner(["findmnt", "-n", "-o", "SOURCE", "--target", mnt])
        if mres.returncode == 0 and mres.stdout.strip():
            src = mres.stdout.strip().split("[")[0]
            if src.startswith("/dev/"):
                pk = runner(["lsblk", "-no", "PKNAME", src])
                if pk.returncode == 0 and pk.stdout.strip():
                    backing.add(f"/dev/{pk.stdout.strip()}")
                backing.add(src)
    return backing


def _collect_all_mountpoints(node: dict[str, Any]) -> list[str]:
    mounts = [m for m in (node.get("mountpoints") or []) if m]
    for child in node.get("children") or []:
        mounts.extend(_collect_all_mountpoints(child))
    return mounts


def _run_lsblk_json(
    args: list[str],
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]],
) -> dict[str, Any]:
    """Runs lsblk with JSON output and raises StorageGateError on failure."""
    res = runner(["lsblk", "-J", "-b", *args])
    if res.returncode != 0:
        raise StorageGateError("STORAGE_INSPECTION_FAILED", f"lsblk failed: {res.stderr.strip()}")
    try:
        return json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise StorageGateError("STORAGE_INSPECTION_FAILED", f"invalid lsblk JSON: {exc}") from exc


def _write_atomic_text(target_path: Path, content: str, prefix: str = ".tmp-", suffix: str = ".tmp") -> None:
    """Atomically writes text to target_path using mkstemp + fsync + os.replace."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=str(target_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _is_truthy_flag(val: Any) -> bool:
    return str(val or "0").lower() in ("1", "true")


def _has_readonly_descendant(node: dict[str, Any]) -> bool:
    if _is_truthy_flag(node.get("ro")):
        return True
    return any(_has_readonly_descendant(c) for c in (node.get("children") or []))


def _has_active_holders(disk: dict[str, Any]) -> bool:
    """Returns True if any partition under disk has child DM/LVM/crypt/MD holders."""
    for child in disk.get("children") or []:
        if child.get("children"):
            return True
    return False


def _validate_common_disk_safety(
    disk: dict[str, Any],
    installer_disks: set[str],
    require_gpt: bool = False,
) -> None:
    """Applies common safety validation to both fresh and preservation target disks."""
    path = disk.get("path") or ""
    if disk.get("type") != "disk" or not path:
        raise StorageGateError("STORAGE_INSPECTION_FAILED", f"Target device {path!r} is not a whole disk")
    if path in installer_disks:
        raise StorageGateError("INSTALL_MEDIA_SELECTED", f"Target disk {path} is installer media")
    if _is_truthy_flag(disk.get("rm")) or (disk.get("tran") or "").lower() == "usb":
        raise StorageGateError("TARGET_DISK_NOT_STABLE", f"Target disk {path} is removable/USB")
    if _has_readonly_descendant(disk):
        raise StorageGateError("TARGET_DISK_READ_ONLY", f"Target disk {path} or one of its partitions is read-only")
    mounts = _collect_all_mountpoints(disk)
    if mounts:
        raise StorageGateError("NONCANONICAL_LAYOUT", f"Target disk {path} has mounted filesystems: {mounts}")
    if _has_active_holders(disk):
        raise StorageGateError("NONCANONICAL_LAYOUT", f"Target disk {path} has active DM/LVM/crypt holders")
    disk_size = int(disk.get("size") or 0)
    if disk_size < MIN_DISK_BYTES:
        raise StorageGateError("TARGET_DISK_TOO_SMALL", f"Target disk {path} size {disk_size} < 64 GiB")
    if require_gpt:
        pttype = (disk.get("pttype") or "").lower()
        if pttype != "gpt":
            raise StorageGateError("NONCANONICAL_LAYOUT", f"Disk {path} must have GPT partition table (got {pttype!r})")


def validate_canonical_layout(
    disk_realpath: str,
    certs_dev_path: str,
    installer_disks: set[str] | None = None,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_cmd,
) -> dict[int, tuple[int, int]]:
    lsblk_data = _run_lsblk_json(
        ["-o", "NAME,KNAME,PATH,TYPE,SIZE,RM,RO,TRAN,PTTYPE,PARTN,PARTTYPE,FSTYPE,LABEL,MOUNTPOINTS", disk_realpath],
        runner,
    )

    disks = lsblk_data.get("blockdevices", [])
    if len(disks) != 1:
        raise StorageGateError("NONCANONICAL_LAYOUT", f"Expected 1 disk in lsblk output for {disk_realpath}")
    disk = disks[0]

    _validate_common_disk_safety(disk, installer_disks or set(), require_gpt=True)

    children = disk.get("children") or []
    if len(children) != 3 or any(c.get("type") != "part" for c in children):
        raise StorageGateError(
            "NONCANONICAL_LAYOUT",
            f"Expected exactly 3 plain partitions on {disk_realpath}, found {len(children)}",
        )

    p1, p2, p3 = children[0], children[1], children[2]
    for idx, p in enumerate((p1, p2, p3), start=1):
        raw_partn = p.get("partn")
        if raw_partn is None or int(raw_partn) != idx:
            raise StorageGateError("NONCANONICAL_LAYOUT", f"Missing or mismatched partition number at index {idx} (got {raw_partn!r})")

    if (p1.get("parttype") or "").lower() != EFI_PART_TYPE or (p1.get("fstype") or "").lower() != "vfat":
        raise StorageGateError("NONCANONICAL_LAYOUT", "Partition 1 must be vfat EFI System Partition")
    p1_size = int(p1.get("size") or 0)
    if not (480 * MIB <= p1_size <= 550 * MIB):
        raise StorageGateError("NONCANONICAL_LAYOUT", f"Partition 1 size {p1_size} outside 480-550 MiB")

    if (p2.get("parttype") or "").lower() != LINUX_FS_PART_TYPE or (p2.get("fstype") or "").lower() != "ext4":
        raise StorageGateError("NONCANONICAL_LAYOUT", "Partition 2 must be ext4 Linux filesystem")
    p2_size = int(p2.get("size") or 0)
    if p2_size < MIN_ROOT_BYTES:
        raise StorageGateError("NONCANONICAL_LAYOUT", f"Partition 2 size {p2_size} < 48 GiB")

    if (p3.get("parttype") or "").lower() != LINUX_FS_PART_TYPE or (p3.get("fstype") or "").lower() != "ext4":
        raise StorageGateError("NONCANONICAL_LAYOUT", "Partition 3 must be ext4 OLG_CERTS")
    if p3.get("label") != "OLG_CERTS" or p3.get("path") != certs_dev_path:
        raise StorageGateError("NONCANONICAL_LAYOUT", "Partition 3 does not match OLG_CERTS device")
    p3_size = int(p3.get("size") or 0)
    if not (28 * MIB <= p3_size <= 40 * MIB):
        raise StorageGateError("NONCANONICAL_LAYOUT", f"Partition 3 size {p3_size} outside 28-40 MiB")

    return discover_partition_geometry(
        disk_realpath,
        [(p1.get("path") or "", p1_size), (p2.get("path") or "", p2_size), (p3.get("path") or "", p3_size)],
        disk_size_bytes=int(disk.get("size") or 0),
        runner=runner,
    )


def discover_partition_geometry(
    disk_realpath: str,
    expected_partitions: list[tuple[str, int]],
    disk_size_bytes: int = 0,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_cmd,
) -> dict[int, tuple[int, int]]:
    """
    Discovers exact starting offset and size in bytes for partitions 1..3 via `sfdisk -J`,
    validates non-overlapping bounds and size match against lsblk, and returns {partn: (offset_bytes, size_bytes)}.
    """
    res = runner(["sfdisk", "-J", disk_realpath])
    if res.returncode != 0:
        raise StorageGateError("STORAGE_INSPECTION_FAILED", f"sfdisk -J failed on {disk_realpath}: {res.stderr.strip()}")
    try:
        sfdisk_data = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise StorageGateError("STORAGE_INSPECTION_FAILED", f"invalid sfdisk JSON: {exc}") from exc

    pt = sfdisk_data.get("partitiontable") or {}
    sectorsize = int(pt.get("sectorsize") or 0)
    parts = pt.get("partitions") or []
    if sectorsize <= 0 or len(parts) != len(expected_partitions):
        raise StorageGateError(
            "NONCANONICAL_LAYOUT",
            f"Expected {len(expected_partitions)} partitions in sfdisk output on {disk_realpath}, found {len(parts)}",
        )

    by_node = {p.get("node"): p for p in parts if isinstance(p, dict) and p.get("node")}
    geometry: dict[int, tuple[int, int]] = {}
    prev_end = 0
    for idx, (part_path, lsblk_size) in enumerate(expected_partitions, start=1):
        p = by_node.get(part_path)
        if p is None:
            raise StorageGateError("NONCANONICAL_LAYOUT", f"sfdisk missing partition {part_path}")
        start_sec = int(p.get("start") or 0)
        size_sec = int(p.get("size") or 0)
        offset_bytes = start_sec * sectorsize
        size_bytes = size_sec * sectorsize
        if offset_bytes <= 0 or size_bytes <= 0:
            raise StorageGateError("NONCANONICAL_LAYOUT", f"Invalid geometry for {part_path}: offset={offset_bytes}, size={size_bytes}")
        if offset_bytes < prev_end:
            raise StorageGateError("NONCANONICAL_LAYOUT", f"Overlapping partition geometry at {part_path}")
        if lsblk_size > 0 and size_bytes != lsblk_size:
            raise StorageGateError(
                "NONCANONICAL_LAYOUT",
                f"Partition {part_path} size mismatch: sfdisk={size_bytes} vs lsblk={lsblk_size}",
            )
        geometry[idx] = (offset_bytes, size_bytes)
        prev_end = offset_bytes + size_bytes

    if disk_size_bytes > 0 and prev_end > disk_size_bytes:
        raise StorageGateError(
            "NONCANONICAL_LAYOUT",
            f"Partition geometry end {prev_end} exceeds disk size {disk_size_bytes}",
        )

    return geometry


def check_suspected_damaged_factory_layout(disk: dict[str, Any]) -> None:
    """
    Option C suspected-layout protection:
    Detect a 3-partition OLG-like GPT layout independently of filesystem type and label,
    using partition geometry and available GPT metadata (parttype GUIDs).
    If found without a validated OLG_CERTS preservation target, abort automatic install.
    """
    pttype = (disk.get("pttype") or "").lower()
    if pttype and pttype != "gpt":
        return

    children = [c for c in (disk.get("children") or []) if c.get("type") == "part"]
    if len(children) != 3:
        return

    p1, p2, p3 = children[0], children[1], children[2]
    p1_pt = (p1.get("parttype") or "").lower()
    p2_pt = (p2.get("parttype") or "").lower()
    p3_pt = (p3.get("parttype") or "").lower()

    p1_ok = (480 * MIB <= int(p1.get("size") or 0) <= 550 * MIB) and (not p1_pt or p1_pt == EFI_PART_TYPE)
    p2_ok = (int(p2.get("size") or 0) >= MIN_ROOT_BYTES) and (not p2_pt or p2_pt == LINUX_FS_PART_TYPE)
    p3_ok = (28 * MIB <= int(p3.get("size") or 0) <= 40 * MIB) and (not p3_pt or p3_pt == LINUX_FS_PART_TYPE)

    if p1_ok and p2_ok and p3_ok:
        raise StorageGateError(
            "SUSPECTED_DAMAGED_FACTORY_PARTITION",
            f"Disk {disk.get('path')} matches OLG 3-partition GPT geometry without a validated OLG_CERTS partition",
        )


def select_fresh_target_disk(
    installer_disks: set[str],
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_cmd,
    force_fresh: bool = False,
) -> dict[str, Any]:
    """Enumerates eligible internal disks and requires exactly one candidate."""
    lsblk_data = _run_lsblk_json(
        ["-o", "NAME,KNAME,PATH,TYPE,SIZE,RM,RO,TRAN,MOUNTPOINTS,PTTYPE,PARTTYPE,FSTYPE,LABEL,PARTN"],
        runner,
    )

    eligible: list[dict[str, Any]] = []
    saw_installer = False
    saw_readonly = False
    saw_too_small = False

    for dev in lsblk_data.get("blockdevices", []):
        if dev.get("type") != "disk":
            continue
        path = dev.get("path") or ""
        if not path:
            continue
        if path in installer_disks:
            saw_installer = True
            continue
        if str(dev.get("rm") or "0").lower() in ("1", "true") or (dev.get("tran") or "").lower() == "usb":
            continue
        if _collect_all_mountpoints(dev):
            continue
        if str(dev.get("ro") or "0").lower() in ("1", "true"):
            saw_readonly = True
            continue
        if int(dev.get("size") or 0) < MIN_DISK_BYTES:
            saw_too_small = True
            continue
        eligible.append(dev)

    if len(eligible) > 1:
        paths = ", ".join(d.get("path", "") for d in eligible)
        raise StorageGateError("AMBIGUOUS_INSTALL_DISKS", f"Found multiple eligible install disks: {paths}")
    if len(eligible) == 0:
        if saw_readonly:
            raise StorageGateError("TARGET_DISK_READ_ONLY", "Candidate internal disk is read-only")
        if saw_too_small:
            raise StorageGateError("TARGET_DISK_TOO_SMALL", "Candidate internal disk is below 64 GiB minimum")
        if saw_installer:
            raise StorageGateError("INSTALL_MEDIA_SELECTED", "Only live installer media found; no eligible internal disk")
        raise StorageGateError("NO_ELIGIBLE_INSTALL_DISK", "No eligible internal disk found for fresh installation")

    disk = eligible[0]
    _validate_common_disk_safety(disk, installer_disks, require_gpt=False)
    if not force_fresh:
        check_suspected_damaged_factory_layout(disk)
    return disk


def _validate_permitted_keys(by_id: dict[str, dict[str, Any]], permitted_keys: dict[str, set[str]]) -> None:
    for action_id, allowed in permitted_keys.items():
        unknown = sorted(set(by_id[action_id]) - allowed)
        if unknown:
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Action {action_id} has disallowed keys: {unknown}")


def _validate_common_format_and_mount_actions(by_id: dict[str, dict[str, Any]]) -> None:
    fmt_esp, fmt_root = by_id["format-esp"], by_id["format-root"]
    if fmt_esp.get("type") != "format" or fmt_esp.get("volume") != "part-esp" or fmt_esp.get("fstype") != "fat32" or fmt_esp.get("preserve") is not False:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Invalid format-esp definition")
    if fmt_root.get("type") != "format" or fmt_root.get("volume") != "part-root" or fmt_root.get("fstype") != "ext4" or fmt_root.get("preserve") is not False:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Invalid format-root definition")

    mnt_root, mnt_esp = by_id["mount-root"], by_id["mount-esp"]
    if mnt_root.get("type") != "mount" or mnt_root.get("device") != "format-root" or mnt_root.get("path") != "/":
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Invalid mount-root definition")
    if mnt_esp.get("type") != "mount" or mnt_esp.get("device") != "format-esp" or mnt_esp.get("path") != "/boot/efi":
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Invalid mount-esp definition")


def _validate_fresh_config_graph(
    cfg: list[Any],
    by_id: dict[str, dict[str, Any]],
    root_size_bytes: int,
) -> None:
    """Strictly validates the fresh Curtin operation graph: 1 disk, 3 partitions, expected format/mount refs."""
    if any(not isinstance(item, dict) for item in cfg):
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Fresh template contains non-mapping action")

    extra = sorted(set(by_id) - REQUIRED_FRESH_IDS)
    if extra:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Fresh template contains unexpected actions: {extra}")

    for item in cfg:
        if item.get("type") == "mount" and (item.get("device") in ("part-certs", "format-certs") or item.get("path") == "/etc/olg/factory"):
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Fresh template must not mount OLG_CERTS ({item.get('id')})")

    permitted_keys: dict[str, set[str]] = {
        "disk-target": {"id", "type", "match", "ptable", "wipe", "preserve", "grub_device"},
        "part-esp": {"id", "type", "device", "number", "size", "flag", "grub_device", "preserve"},
        "part-root": {"id", "type", "device", "number", "size", "preserve"},
        "part-certs": {"id", "type", "device", "number", "size", "preserve"},
        "format-esp": {"id", "type", "volume", "fstype", "preserve"},
        "format-root": {"id", "type", "volume", "fstype", "preserve"},
        "format-certs": {"id", "type", "volume", "fstype", "label", "preserve"},
        "mount-root": {"id", "type", "device", "path", "options"},
        "mount-esp": {"id", "type", "device", "path", "options"},
    }
    _validate_permitted_keys(by_id, permitted_keys)

    disk = by_id["disk-target"]
    if disk.get("type") != "disk" or disk.get("ptable") != "gpt" or disk.get("preserve") is not False or not disk.get("wipe"):
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Fresh disk-target must be GPT with wipe and preserve: false")

    expected_sizes = {1: "512M", 2: str(root_size_bytes), 3: "32M"}
    for idx, part_id in ((1, "part-esp"), (2, "part-root"), (3, "part-certs")):
        part = by_id[part_id]
        if (
            part.get("type") != "partition"
            or part.get("device") != "disk-target"
            or part.get("number") != idx
            or part.get("preserve") is not False
            or str(part.get("size")) != expected_sizes[idx]
        ):
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Invalid fresh partition definition for {part_id}")

    _validate_common_format_and_mount_actions(by_id)
    fmt_certs = by_id["format-certs"]
    if (
        fmt_certs.get("type") != "format"
        or fmt_certs.get("volume") != "part-certs"
        or fmt_certs.get("fstype") != "ext4"
        or fmt_certs.get("label") != "OLG_CERTS"
        or fmt_certs.get("preserve") is not False
    ):
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Invalid format-certs definition")


def _validate_preserve_config_graph(
    cfg: list[Any],
    by_id: dict[str, dict[str, Any]],
    preserve_geometry: dict[int, tuple[int, int]],
) -> None:
    """Strictly validates the preservation Curtin operation graph, references, and properties."""
    if any(not isinstance(item, dict) for item in cfg):
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Preservation template contains non-mapping action")

    for item in cfg:
        if "wipe" in item and item.get("wipe") is not None:
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Preservation template must not wipe {item.get('id')}")
        t = item.get("type")
        if t == "format" and (item.get("volume") == "part-certs" or item.get("label") == "OLG_CERTS"):
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Preservation template must not format OLG_CERTS ({item.get('id')})")
        if t == "mount" and (item.get("device") in ("part-certs", "format-certs") or item.get("path") == "/etc/olg/factory"):
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Preservation template must not mount OLG_CERTS ({item.get('id')})")

    extra = sorted(set(by_id) - REQUIRED_PRESERVE_IDS)
    if extra:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Preservation template contains unexpected actions: {extra}")

    permitted_keys: dict[str, set[str]] = {
        "disk-target": {"id", "type", "match", "ptable", "preserve", "grub_device"},
        "part-esp": {"id", "type", "device", "number", "offset", "size", "preserve", "flag", "grub_device"},
        "part-root": {"id", "type", "device", "number", "offset", "size", "preserve"},
        "part-certs": {"id", "type", "device", "number", "offset", "size", "preserve"},
        "format-esp": {"id", "type", "volume", "fstype", "preserve"},
        "format-root": {"id", "type", "volume", "fstype", "preserve"},
        "mount-root": {"id", "type", "device", "path", "options"},
        "mount-esp": {"id", "type", "device", "path", "options"},
    }
    _validate_permitted_keys(by_id, permitted_keys)

    disk = by_id["disk-target"]
    if disk.get("type") != "disk" or disk.get("ptable") != "gpt" or disk.get("preserve") is not True:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Preservation disk-target must be GPT with preserve: true")

    for idx, part_id in ((1, "part-esp"), (2, "part-root"), (3, "part-certs")):
        part = by_id[part_id]
        exp_off, exp_sz = preserve_geometry[idx]
        if (
            part.get("type") != "partition"
            or part.get("device") != "disk-target"
            or part.get("number") != idx
            or part.get("preserve") is not True
        ):
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Invalid preserved partition definition for {part_id}")
        if part.get("offset") != exp_off or part.get("size") != exp_sz:
            raise StorageGateError(
                "STORAGE_TEMPLATE_INVALID",
                f"Preservation {part_id} geometry mismatch (got offset={part.get('offset')}, size={part.get('size')})",
            )

    _validate_common_format_and_mount_actions(by_id)


def validate_and_render_template(
    template_path: Path,
    mode: str,
    match_key: str,
    match_value: str,
    root_size_bytes: int | None,
    preserve_geometry: dict[int, tuple[int, int]] | None = None,
) -> str:
    if not template_path.is_file():
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Missing storage template {template_path}")
    if match_key != "serial" or not match_value.strip() or _has_glob_metacharacters(match_value):
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Invalid disk match specifier: {match_key}={match_value!r}")

    raw = (
        template_path.read_text(encoding="utf-8")
        .replace("{disk_match_key}", match_key)
        .replace("{disk_match_value}", match_value)
    )
    if mode == "fresh":
        if root_size_bytes is None:
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", "root_size_bytes is required for fresh template")
        raw = raw.replace("{root_size}", str(root_size_bytes))
    else:
        if not preserve_geometry or any(idx not in preserve_geometry for idx in (1, 2, 3)):
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", "preserve_geometry is required for preservation template")
        for idx in (1, 2, 3):
            off, sz = preserve_geometry[idx]
            raw = raw.replace(f"{{p{idx}_offset}}", str(off)).replace(f"{{p{idx}_size}}", str(sz))

    try:
        import yaml
        doc = yaml.safe_load(raw)
    except Exception as exc:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Invalid Curtin YAML in {template_path}: {exc}") from exc

    if not isinstance(doc, dict) or set(doc.keys()) != {"storage"} or not isinstance(doc.get("storage"), dict):
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Template {template_path} must define only top-level storage mapping")

    storage_obj = doc["storage"]
    allowed_storage_keys = {"version", "swap", "config"}
    disallowed_storage_keys = sorted(set(storage_obj.keys()) - allowed_storage_keys)
    if disallowed_storage_keys:
        raise StorageGateError(
            "STORAGE_TEMPLATE_INVALID",
            f"Template {template_path} contains disallowed storage directives: {disallowed_storage_keys}",
        )
    if storage_obj.get("version") != 2:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Template {template_path} requires storage.version == 2")
    if storage_obj.get("swap") != {"size": 0}:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Template {template_path} requires storage.swap == {{size: 0}}")

    cfg = storage_obj.get("config")
    if not isinstance(cfg, list):
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Template {template_path} missing storage.config list")

    ids = [item.get("id") for item in cfg if isinstance(item, dict)]
    if len(ids) != len(set(ids)):
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Duplicate action IDs in {template_path}")
    if "mount-certs" in ids:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Template {template_path} must not define mount-certs")

    expected_ids = REQUIRED_FRESH_IDS if mode == "fresh" else REQUIRED_PRESERVE_IDS
    if not expected_ids.issubset(set(ids)):
        missing = sorted(expected_ids - set(ids))
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Template {template_path} missing IDs: {missing}")

    by_id = {item["id"]: item for item in cfg if isinstance(item, dict) and "id" in item}
    disk_target = by_id["disk-target"]
    if "path" in disk_target:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "disk-target must use hardware match:, not volatile path:")
    match_cfg = disk_target.get("match")
    if (
        not isinstance(match_cfg, dict)
        or set(match_cfg.keys()) != {"serial"}
        or not isinstance(match_cfg.get("serial"), str)
        or not match_cfg["serial"].strip()
        or _has_glob_metacharacters(match_cfg["serial"])
    ):
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "disk-target must define exact non-glob match.serial")
    if match_cfg["serial"] != match_value:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Rendered disk serial differs from selected disk serial")

    if mode == "fresh":
        assert root_size_bytes is not None
        _validate_fresh_config_graph(cfg, by_id, root_size_bytes)
    else:
        assert preserve_geometry is not None
        _validate_preserve_config_graph(cfg, by_id, preserve_geometry)

    return yaml.safe_dump(doc, sort_keys=False)


def inject_autoinstall(autoinstall_path: Path, rendered_storage_yaml: str) -> None:
    try:
        import yaml
        autoinstall_doc = yaml.safe_load(autoinstall_path.read_text(encoding="utf-8"))
        storage_doc = yaml.safe_load(rendered_storage_yaml) or {}
        if not isinstance(autoinstall_doc, dict) or "storage" not in storage_doc:
            raise StorageGateError("AUTOINSTALL_INJECTION_FAILED", f"Invalid autoinstall/storage structure in {autoinstall_path}")

        if isinstance(autoinstall_doc.get("autoinstall"), dict):
            autoinstall_doc["autoinstall"]["storage"] = storage_doc["storage"]
            wrapped = True
        elif any(k in autoinstall_doc for k in ("version", "storage", "early-commands")):
            # Subiquity writes /autoinstall.yaml without the outer #cloud-config autoinstall: wrapper
            autoinstall_doc["storage"] = storage_doc["storage"]
            wrapped = False
        else:
            raise StorageGateError("AUTOINSTALL_INJECTION_FAILED", f"Invalid autoinstall/storage structure in {autoinstall_path}")

        serialized = yaml.safe_dump(autoinstall_doc, sort_keys=False)
        _write_atomic_text(autoinstall_path, serialized, prefix=".autoinstall-", suffix=".yaml")

        reread = yaml.safe_load(autoinstall_path.read_text(encoding="utf-8")) or {}
        actual_storage = reread.get("autoinstall", {}).get("storage") if wrapped else reread.get("storage")
        if actual_storage != storage_doc["storage"]:
            raise StorageGateError("AUTOINSTALL_INJECTION_FAILED", "Post-write verification of /autoinstall.yaml failed")
    except StorageGateError:
        raise
    except Exception as exc:
        raise StorageGateError("AUTOINSTALL_INJECTION_FAILED", f"Failed to inject storage into {autoinstall_path}: {exc}") from exc


def run_storage_gate(
    fresh_template: Path,
    preserve_template: Path,
    autoinstall_path: Path | None = None,
    output_path: Path | None = None,
    plan_only: bool = False,
    force_fresh: bool = False,
    by_id_dir: Path = Path("/dev/disk/by-id"),
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_cmd,
    path_exists: Callable[[str], bool] = os.path.exists,
    is_block_dev: Callable[[str], bool] | None = None,
    realpath_fn: Callable[[str], str] = os.path.realpath,
) -> dict[str, Any]:
    certs_dev = enumerate_olg_certs(
        runner=runner,
        path_exists=path_exists,
        is_block_dev=is_block_dev,
        realpath_fn=realpath_fn,
    )
    installer_disks = get_installer_backing_disks(runner=runner)

    if certs_dev is not None and not force_fresh:
        pk_res = runner(["lsblk", "-no", "PKNAME", certs_dev])
        if pk_res.returncode != 0 or not pk_res.stdout.strip():
            raise StorageGateError("PARENT_DISK_RESOLUTION_FAILED", f"Failed to resolve parent disk for {certs_dev}")
        parent_disk = f"/dev/{pk_res.stdout.strip()}"
        if parent_disk in installer_disks:
            raise StorageGateError("INSTALL_MEDIA_SELECTED", f"OLG_CERTS parent {parent_disk} is installer media")

        target_by_id = resolve_stable_disk_by_id(parent_disk, by_id_dir=by_id_dir, realpath_fn=realpath_fn)
        match_key, match_value = resolve_unique_disk_match(parent_disk, runner=runner)
        preserve_geometry = validate_canonical_layout(
            parent_disk, certs_dev, installer_disks=installer_disks, runner=runner
        )
        rendered = validate_and_render_template(
            preserve_template, "preserve", match_key, match_value, None, preserve_geometry=preserve_geometry
        )
        plan = {
            "status": "ok",
            "installation": "preservation",
            "target_disk": target_by_id,
            "disk_match": {match_key: match_value},
            "factory_partition": certs_dev,
            "template": preserve_template.name,
        }
    else:
        if force_fresh:
            print(
                "WARNING: --force-fresh enabled: all existing factory credentials on the target disk "
                "will be DESTROYED and factory reprovisioning will be required.",
                file=sys.stderr,
            )
        disk = select_fresh_target_disk(installer_disks, runner=runner, force_fresh=force_fresh)
        parent_disk = disk["path"]
        target_by_id = resolve_stable_disk_by_id(parent_disk, by_id_dir=by_id_dir, realpath_fn=realpath_fn)
        match_key, match_value = resolve_unique_disk_match(parent_disk, runner=runner)
        root_size = calculate_root_size_bytes(int(disk.get("size") or 0))
        rendered = validate_and_render_template(fresh_template, "fresh", match_key, match_value, root_size)
        plan = {
            "status": "ok",
            "installation": "fresh",
            "target_disk": target_by_id,
            "disk_match": {match_key: match_value},
            "root_size_bytes": root_size,
            "template": fresh_template.name,
        }

    if not plan_only:
        if output_path is not None:
            _write_atomic_text(output_path, rendered, prefix=".olg-storage-", suffix=".yaml")
        if autoinstall_path is not None:
            if not autoinstall_path.is_file():
                raise StorageGateError("AUTOINSTALL_INJECTION_FAILED", f"Missing autoinstall file: {autoinstall_path}")
            inject_autoinstall(autoinstall_path, rendered)

    return plan


def main() -> int:
    parser = argparse.ArgumentParser(description="OLG PKI 2.0 Installer Storage Preflight")
    parser.add_argument("--fresh-template", required=True, type=Path)
    parser.add_argument("--preserve-template", required=True, type=Path)
    parser.add_argument("--autoinstall", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--output-json", type=Path, default=None)
    parser.add_argument("--plan-only", action="store_true")
    parser.add_argument(
        "--force-fresh",
        action="store_true",
        help="Technician override: destroy existing/damaged OLG layout on the single eligible disk (requires factory reprovisioning).",
    )
    args = parser.parse_args()

    try:
        plan = run_storage_gate(
            fresh_template=args.fresh_template,
            preserve_template=args.preserve_template,
            autoinstall_path=args.autoinstall,
            output_path=args.output,
            plan_only=args.plan_only,
            force_fresh=args.force_fresh,
        )
        encoded = json.dumps(plan, indent=2)
        if args.output_json is not None and not args.plan_only:
            args.output_json.parent.mkdir(parents=True, exist_ok=True)
            args.output_json.write_text(encoded + "\n", encoding="utf-8")
        print(encoded)
        return 0
    except StorageGateError as exc:
        err_payload = {"status": "error", "code": exc.code, "message": exc.message}
        print(json.dumps(err_payload), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

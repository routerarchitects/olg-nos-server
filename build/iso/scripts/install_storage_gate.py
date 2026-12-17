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


def validate_canonical_layout(
    disk_realpath: str,
    certs_dev_path: str,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_cmd,
) -> int:
    lsblk_data = _run_lsblk_json(
        ["-o", "NAME,KNAME,PATH,TYPE,PARTN,PARTTYPE,FSTYPE,LABEL,SIZE,MOUNTPOINTS,RO", disk_realpath],
        runner,
    )

    disks = lsblk_data.get("blockdevices", [])
    if len(disks) != 1:
        raise StorageGateError("NONCANONICAL_LAYOUT", f"Expected 1 disk in lsblk output for {disk_realpath}")
    disk = disks[0]

    if str(disk.get("ro") or "0").lower() in ("1", "true"):
        raise StorageGateError("TARGET_DISK_READ_ONLY", f"Preservation target disk {disk_realpath} is read-only")

    pttype = (disk.get("pttype") or "").lower()
    if pttype and pttype != "gpt":
        raise StorageGateError("NONCANONICAL_LAYOUT", f"Disk {disk_realpath} is not GPT (got {pttype!r})")

    children = disk.get("children") or []
    if len(children) != 3 or any(c.get("type") != "part" for c in children):
        raise StorageGateError(
            "NONCANONICAL_LAYOUT",
            f"Expected exactly 3 plain partitions on {disk_realpath}, found {len(children)}",
        )

    p1, p2, p3 = children[0], children[1], children[2]
    for idx, p in enumerate((p1, p2, p3), start=1):
        if int(p.get("partn") or idx) != idx:
            raise StorageGateError("NONCANONICAL_LAYOUT", f"Partition order mismatch at index {idx}")
        mounts = [m for m in (p.get("mountpoints") or []) if m]
        if mounts:
            raise StorageGateError("NONCANONICAL_LAYOUT", f"Partition {p.get('path')} unexpectedly mounted at {mounts}")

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

    return p2_size


def check_suspected_damaged_factory_layout(disk: dict[str, Any]) -> None:
    """
    Missing-label protection (Section 10):
    If a disk already has a 3-partition OLG-like layout (ESP + >=48G ext4 + ~32M ext4)
    where partition 3 lacks the OLG_CERTS label, abort rather than wiping.
    """
    children = [c for c in (disk.get("children") or []) if c.get("type") == "part"]
    if len(children) != 3:
        return
    p1, p2, p3 = children[0], children[1], children[2]
    p1_ok = (p1.get("fstype") or "").lower() == "vfat" and (480 * MIB <= int(p1.get("size") or 0) <= 550 * MIB)
    p2_ok = (p2.get("fstype") or "").lower() == "ext4" and int(p2.get("size") or 0) >= MIN_ROOT_BYTES
    p3_ok = (p3.get("fstype") or "").lower() == "ext4" and (28 * MIB <= int(p3.get("size") or 0) <= 40 * MIB)
    if p1_ok and p2_ok and p3_ok and p3.get("label") != "OLG_CERTS":
        raise StorageGateError(
            "SUSPECTED_DAMAGED_FACTORY_PARTITION",
            f"Disk {disk.get('path')} resembles canonical OLG layout but partition 3 lacks OLG_CERTS label",
        )


def select_fresh_target_disk(
    installer_disks: set[str],
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_cmd,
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
    check_suspected_damaged_factory_layout(disk)
    return disk


def validate_and_render_template(template_path: Path, mode: str, target_disk: str, root_size_bytes: int | None) -> str:
    if not template_path.is_file():
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Missing storage template {template_path}")

    raw = template_path.read_text(encoding="utf-8").replace("{target_disk}", target_disk)
    if mode == "fresh":
        if root_size_bytes is None:
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", "root_size_bytes is required for fresh template")
        raw = raw.replace("{root_size}", str(root_size_bytes))

    try:
        import yaml
        doc = yaml.safe_load(raw)
    except Exception as exc:
        raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Invalid Curtin YAML in {template_path}: {exc}") from exc

    cfg = (doc or {}).get("storage", {}).get("config")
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
    if mode == "fresh":
        if by_id["disk-target"].get("preserve") is not False or not by_id["disk-target"].get("wipe"):
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Fresh template must wipe disk-target with preserve: false")
    else:
        if "format-certs" in ids:
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Preservation template must not include format-certs")
        if by_id["disk-target"].get("wipe"):
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Preservation template must not wipe disk-target")
        for req_preserve in ("disk-target", "part-esp", "part-root", "part-certs"):
            if by_id[req_preserve].get("preserve") is not True:
                raise StorageGateError("STORAGE_TEMPLATE_INVALID", f"Preservation template requires preserve: true on {req_preserve}")
        if "size" in by_id["part-root"]:
            raise StorageGateError("STORAGE_TEMPLATE_INVALID", "Preservation template must not recalculate part-root size")

    return raw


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

    if certs_dev is not None:
        pk_res = runner(["lsblk", "-no", "PKNAME", certs_dev])
        if pk_res.returncode != 0 or not pk_res.stdout.strip():
            raise StorageGateError("PARENT_DISK_RESOLUTION_FAILED", f"Failed to resolve parent disk for {certs_dev}")
        parent_disk = f"/dev/{pk_res.stdout.strip()}"
        if parent_disk in installer_disks:
            raise StorageGateError("INSTALL_MEDIA_SELECTED", f"OLG_CERTS parent {parent_disk} is installer media")

        target_by_id = resolve_stable_disk_by_id(parent_disk, by_id_dir=by_id_dir, realpath_fn=realpath_fn)
        validate_canonical_layout(parent_disk, certs_dev, runner=runner)
        # Subiquity's convert_autoinstall_config matches disk.path against probert's /dev/... path
        rendered = validate_and_render_template(preserve_template, "preserve", parent_disk, None)
        plan = {
            "status": "ok",
            "installation": "preservation",
            "target_disk": target_by_id,
            "factory_partition": certs_dev,
            "template": preserve_template.name,
        }
    else:
        disk = select_fresh_target_disk(installer_disks, runner=runner)
        parent_disk = disk["path"]
        target_by_id = resolve_stable_disk_by_id(parent_disk, by_id_dir=by_id_dir, realpath_fn=realpath_fn)
        root_size = calculate_root_size_bytes(int(disk.get("size") or 0))
        rendered = validate_and_render_template(fresh_template, "fresh", parent_disk, root_size)
        plan = {
            "status": "ok",
            "installation": "fresh",
            "target_disk": target_by_id,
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
    args = parser.parse_args()

    try:
        plan = run_storage_gate(
            fresh_template=args.fresh_template,
            preserve_template=args.preserve_template,
            autoinstall_path=args.autoinstall,
            output_path=args.output,
            plan_only=args.plan_only,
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

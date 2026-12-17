#!/usr/bin/env python3
"""Unit tests for Revised Phase 3 storage preflight (REQ-OLG-STR-03)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import install_storage_gate as gate  # noqa: E402


def _canonical_children(disk_path: str = "/dev/nvme0n1", label: str | None = "OLG_CERTS", p2_size: int = 64 * gate.GIB) -> list[dict]:
    return [
        {
            "name": "nvme0n1p1",
            "path": f"{disk_path}p1",
            "type": "part",
            "partn": 1,
            "parttype": gate.EFI_PART_TYPE,
            "fstype": "vfat",
            "size": 512 * gate.MIB,
            "mountpoints": [],
        },
        {
            "name": "nvme0n1p2",
            "path": f"{disk_path}p2",
            "type": "part",
            "partn": 2,
            "parttype": gate.LINUX_FS_PART_TYPE,
            "fstype": "ext4",
            "size": p2_size,
            "mountpoints": [],
        },
        {
            "name": "nvme0n1p3",
            "path": f"{disk_path}p3",
            "type": "part",
            "partn": 3,
            "parttype": gate.LINUX_FS_PART_TYPE,
            "fstype": "ext4",
            "label": label,
            "size": 32 * gate.MIB,
            "mountpoints": [],
        },
    ]


class RevisedPhase3StoragePreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo_autoinstall = Path(__file__).resolve().parent.parent / "autoinstall"
        self.fresh_tpl = self.repo_autoinstall / "curtin-storage-fresh.yaml"
        self.preserve_tpl = self.repo_autoinstall / "curtin-storage-preserve.yaml"

    def _setup_by_id(self, tmp: Path, names: list[str]) -> Path:
        by_id_dir = tmp / "by-id"
        by_id_dir.mkdir(parents=True, exist_ok=True)
        for n in names:
            (by_id_dir / n).write_text("", encoding="utf-8")
        return by_id_dir

    def test_fresh_install_nvme_sata_virtio_scsi_and_root_size(self) -> None:
        cases = [
            ("nvme-PROD_1", "/dev/nvme0n1", 80 * gate.GIB, 48 * gate.GIB),
            ("ata-SSD_2", "/dev/sda", 128 * gate.GIB, 64 * gate.GIB),
            ("virtio-VM_3", "/dev/vda", 256 * gate.GIB, 96 * gate.GIB),
            ("scsi-DISK_4", "/dev/sdb", 64 * gate.GIB, 48 * gate.GIB),
        ]
        for by_id_name, dev_path, disk_size, want_root in cases:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                by_id_dir = self._setup_by_id(tmp, [by_id_name, f"{by_id_name}-part1", "usb-INSTALLER_999"])
                autoinstall = tmp / "autoinstall.yaml"
                autoinstall.write_text("autoinstall:\n  version: 1\n  storage:\n    layout:\n      name: direct\n", encoding="utf-8")

                def runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
                    if cmd[:4] == ["blkid", "-o", "device", "-t"]:
                        return subprocess.CompletedProcess(cmd, 2, "", "")
                    if cmd[:3] == ["findmnt", "-n", "-o"]:
                        return subprocess.CompletedProcess(cmd, 1, "", "")
                    if cmd[:2] == ["lsblk", "-J"]:
                        return subprocess.CompletedProcess(
                            cmd, 0,
                            json.dumps({"blockdevices": [{"name": "disk", "path": dev_path, "type": "disk", "size": disk_size, "rm": 0, "ro": 0, "tran": "nvme", "mountpoints": [], "children": []}]}),
                            "",
                        )
                    return subprocess.CompletedProcess(cmd, 1, "", f"unexpected: {cmd}")

                plan = gate.run_storage_gate(
                    self.fresh_tpl, self.preserve_tpl, autoinstall_path=autoinstall,
                    by_id_dir=by_id_dir, runner=runner, realpath_fn=lambda _: dev_path,
                )
                self.assertEqual(plan["installation"], "fresh")
                self.assertEqual(plan["target_disk"], str(by_id_dir / by_id_name))
                self.assertEqual(plan["root_size_bytes"], want_root)

                merged = yaml.safe_load(autoinstall.read_text(encoding="utf-8"))
                cfg = merged["autoinstall"]["storage"]["config"]
                ids = [a["id"] for a in cfg]
                self.assertNotIn("mount-certs", ids)
                self.assertEqual(cfg[0]["wipe"], "superblock-recursive")

    def test_duplicate_olg_certs_aborts(self) -> None:
        def runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 0, "/dev/nvme0n1p3\n/dev/sda3\n", "")

        with self.assertRaises(gate.StorageGateError) as ctx:
            gate.run_storage_gate(self.fresh_tpl, self.preserve_tpl, runner=runner)
        self.assertEqual(ctx.exception.code, "DUPLICATE_FACTORY_PARTITIONS")

    def test_unexpected_blkid_exit_aborts(self) -> None:
        def runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 4, "", "blkid error")

        with self.assertRaises(gate.StorageGateError) as ctx:
            gate.run_storage_gate(self.fresh_tpl, self.preserve_tpl, runner=runner)
        self.assertEqual(ctx.exception.code, "STORAGE_INSPECTION_FAILED")

    def test_zero_and_multiple_eligible_fresh_disks_abort(self) -> None:
        def zero_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            if cmd[:4] == ["blkid", "-o", "device", "-t"]:
                return subprocess.CompletedProcess(cmd, 2, "", "")
            if cmd[:3] == ["findmnt", "-n", "-o"]:
                return subprocess.CompletedProcess(cmd, 1, "", "")
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"blockdevices": []}), "")

        with self.assertRaises(gate.StorageGateError) as ctx0:
            gate.run_storage_gate(self.fresh_tpl, self.preserve_tpl, runner=zero_runner)
        self.assertEqual(ctx0.exception.code, "NO_ELIGIBLE_INSTALL_DISK")

        def multi_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            if cmd[:4] == ["blkid", "-o", "device", "-t"]:
                return subprocess.CompletedProcess(cmd, 2, "", "")
            if cmd[:3] == ["findmnt", "-n", "-o"]:
                return subprocess.CompletedProcess(cmd, 1, "", "")
            return subprocess.CompletedProcess(cmd, 0, json.dumps({
                "blockdevices": [
                    {"path": "/dev/nvme0n1", "type": "disk", "size": 128 * gate.GIB, "rm": 0, "ro": 0, "mountpoints": []},
                    {"path": "/dev/sda", "type": "disk", "size": 128 * gate.GIB, "rm": 0, "ro": 0, "mountpoints": []},
                ]
            }), "")

        with self.assertRaises(gate.StorageGateError) as ctx2:
            gate.run_storage_gate(self.fresh_tpl, self.preserve_tpl, runner=multi_runner)
        self.assertEqual(ctx2.exception.code, "AMBIGUOUS_INSTALL_DISKS")

    def test_installer_media_excluded_and_usb_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            by_id_dir = self._setup_by_id(tmp, ["usb-ONLY_USB"])

            def installer_only_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
                if cmd[:4] == ["blkid", "-o", "device", "-t"]:
                    return subprocess.CompletedProcess(cmd, 2, "", "")
                if cmd[:3] == ["findmnt", "-n", "-o"]:
                    return subprocess.CompletedProcess(cmd, 0, "/dev/sdb1", "") if cmd[-1] == "/cdrom" else subprocess.CompletedProcess(cmd, 1, "", "")
                if cmd[:3] == ["lsblk", "-no", "PKNAME"]:
                    return subprocess.CompletedProcess(cmd, 0, "sdb\n", "")
                return subprocess.CompletedProcess(cmd, 0, json.dumps({
                    "blockdevices": [{"path": "/dev/sdb", "type": "disk", "size": 128 * gate.GIB, "rm": 0, "ro": 0, "mountpoints": []}]
                }), "")

            with self.assertRaises(gate.StorageGateError) as ctx:
                gate.run_storage_gate(self.fresh_tpl, self.preserve_tpl, by_id_dir=by_id_dir, runner=installer_only_runner)
            self.assertEqual(ctx.exception.code, "INSTALL_MEDIA_SELECTED")

            with self.assertRaises(gate.StorageGateError) as ctx_usb:
                gate.resolve_stable_disk_by_id("/dev/sdb", by_id_dir=by_id_dir, realpath_fn=lambda _: "/dev/sdb")
            self.assertEqual(ctx_usb.exception.code, "STABLE_DISK_ID_NOT_FOUND")

    def test_missing_label_protection_halts(self) -> None:
        def runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            if cmd[:4] == ["blkid", "-o", "device", "-t"]:
                return subprocess.CompletedProcess(cmd, 2, "", "")
            if cmd[:3] == ["findmnt", "-n", "-o"]:
                return subprocess.CompletedProcess(cmd, 1, "", "")
            return subprocess.CompletedProcess(cmd, 0, json.dumps({
                "blockdevices": [{
                    "path": "/dev/nvme0n1", "type": "disk", "size": 128 * gate.GIB, "rm": 0, "ro": 0, "mountpoints": [],
                    "children": _canonical_children("/dev/nvme0n1", label=None),
                }]
            }), "")

        with self.assertRaises(gate.StorageGateError) as ctx:
            gate.run_storage_gate(self.fresh_tpl, self.preserve_tpl, runner=runner)
        self.assertEqual(ctx.exception.code, "SUSPECTED_DAMAGED_FACTORY_PARTITION")

    def test_preservation_install_without_certs_and_noncanonical_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            by_id_dir = self._setup_by_id(tmp, ["nvme-PRESERVE_1"])
            autoinstall = tmp / "autoinstall.yaml"
            autoinstall.write_text("autoinstall:\n  version: 1\n  storage:\n    layout:\n      name: direct\n", encoding="utf-8")

            def preserve_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
                if cmd[:4] == ["blkid", "-o", "device", "-t"]:
                    return subprocess.CompletedProcess(cmd, 0, "/dev/nvme0n1p3\n", "")
                if cmd[:4] == ["lsblk", "-d", "-n", "-o"]:
                    return subprocess.CompletedProcess(cmd, 0, "part\n", "")
                if cmd[:3] == ["findmnt", "-n", "-o"]:
                    return subprocess.CompletedProcess(cmd, 1, "", "")
                if cmd[:3] == ["lsblk", "-no", "PKNAME"]:
                    return subprocess.CompletedProcess(cmd, 0, "nvme0n1\n", "")
                if cmd[:2] == ["lsblk", "-J"]:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({
                        "blockdevices": [{"path": "/dev/nvme0n1", "type": "disk", "pttype": "gpt", "ro": 0, "children": _canonical_children()}]
                    }), "")
                return subprocess.CompletedProcess(cmd, 1, "", f"unexpected: {cmd}")

            plan = gate.run_storage_gate(
                self.fresh_tpl, self.preserve_tpl, autoinstall_path=autoinstall,
                by_id_dir=by_id_dir, runner=preserve_runner,
                path_exists=lambda _: True, is_block_dev=lambda _: True,
                realpath_fn=lambda p: "/dev/nvme0n1" if "by-id" in p else p,
            )
            self.assertEqual(plan["installation"], "preservation")
            self.assertNotIn("root_size_bytes", plan)
            merged = yaml.safe_load(autoinstall.read_text(encoding="utf-8"))
            cfg = merged["autoinstall"]["storage"]["config"]
            ids = [a["id"] for a in cfg]
            self.assertNotIn("format-certs", ids)
            self.assertNotIn("mount-certs", ids)
            self.assertNotIn("wipe", cfg[0])
            self.assertTrue(cfg[0]["preserve"])

            # Extra partition -> NONCANONICAL_LAYOUT
            def extra_part_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["lsblk", "-J"]:
                    children = _canonical_children() + [{"path": "/dev/nvme0n1p4", "type": "part", "partn": 4}]
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({
                        "blockdevices": [{"path": "/dev/nvme0n1", "type": "disk", "pttype": "gpt", "ro": 0, "children": children}]
                    }), "")
                return preserve_runner(cmd)

            with self.assertRaises(gate.StorageGateError) as ctx_nc:
                gate.run_storage_gate(
                    self.fresh_tpl, self.preserve_tpl, by_id_dir=by_id_dir, runner=extra_part_runner,
                    path_exists=lambda _: True, is_block_dev=lambda _: True,
                    realpath_fn=lambda p: "/dev/nvme0n1" if "by-id" in p else p,
                )
            self.assertEqual(ctx_nc.exception.code, "NONCANONICAL_LAYOUT")

    def test_inject_autoinstall_flat_and_wrapped_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            rendered = "storage:\n  version: 2\n  config:\n    - id: disk-target\n      type: disk\n"

            flat_path = tmp_path / "autoinstall-flat.yaml"
            flat_path.write_text("version: 1\nstorage:\n  layout:\n    name: direct\n", encoding="utf-8")
            gate.inject_autoinstall(flat_path, rendered)
            flat_text = flat_path.read_text(encoding="utf-8")
            self.assertIn("version: 2", flat_text)
            self.assertNotIn("autoinstall:", flat_text)

            wrapped_path = tmp_path / "autoinstall-wrapped.yaml"
            wrapped_path.write_text("autoinstall:\n  version: 1\n  storage:\n    layout:\n      name: direct\n", encoding="utf-8")
            gate.inject_autoinstall(wrapped_path, rendered)
            self.assertIn("version: 2", wrapped_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

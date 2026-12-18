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
                    if cmd[:2] == ["udevadm", "info"]:
                        return subprocess.CompletedProcess(cmd, 0, f"ID_SERIAL=HW_{by_id_name}\nID_WWN=eui.0001\n", "")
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
                self.assertEqual(plan["disk_match"], {"serial": f"HW_{by_id_name}"})
                self.assertEqual(plan["root_size_bytes"], want_root)

                merged = yaml.safe_load(autoinstall.read_text(encoding="utf-8"))
                cfg = merged["autoinstall"]["storage"]["config"]
                ids = [a["id"] for a in cfg]
                self.assertNotIn("mount-certs", ids)
                self.assertNotIn("path", cfg[0])
                self.assertEqual(cfg[0]["match"], {"serial": f"HW_{by_id_name}"})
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

    def test_missing_label_and_damaged_signature_protection_and_force_fresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            by_id_dir = self._setup_by_id(tmp, ["nvme-DAMAGED_1"])

            def make_runner(p3_fstype: str | None, p3_label: str | None):
                def _runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
                    if cmd[:4] == ["blkid", "-o", "device", "-t"]:
                        return subprocess.CompletedProcess(cmd, 2, "", "")
                    if cmd[:3] == ["findmnt", "-n", "-o"]:
                        return subprocess.CompletedProcess(cmd, 1, "", "")
                    if cmd[:2] == ["udevadm", "info"]:
                        return subprocess.CompletedProcess(cmd, 0, "ID_SERIAL=WDC_DAMAGED_1\n", "")
                    children = _canonical_children("/dev/nvme0n1", label=p3_label)
                    children[2]["fstype"] = p3_fstype
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({
                        "blockdevices": [{
                            "path": "/dev/nvme0n1", "type": "disk", "pttype": "gpt",
                            "size": 128 * gate.GIB, "rm": 0, "ro": 0, "mountpoints": [],
                            "children": children,
                        }]
                    }), "")
                return _runner

            # 1. Missing label, 2. Damaged filesystem signature, 3. Both missing -> all abort
            for fstype, label in [("ext4", None), (None, "OLG_CERTS"), (None, None)]:
                with self.assertRaises(gate.StorageGateError) as ctx:
                    gate.run_storage_gate(
                        self.fresh_tpl, self.preserve_tpl,
                        by_id_dir=by_id_dir, runner=make_runner(fstype, label),
                        realpath_fn=lambda p: "/dev/nvme0n1" if "by-id" in p else p,
                    )
                self.assertEqual(ctx.exception.code, "SUSPECTED_DAMAGED_FACTORY_PARTITION")

            # 4. Explicit --force-fresh on unambiguously selected damaged OLG disk -> permits fresh
            plan = gate.run_storage_gate(
                self.fresh_tpl, self.preserve_tpl, force_fresh=True,
                by_id_dir=by_id_dir, runner=make_runner(None, None),
                realpath_fn=lambda p: "/dev/nvme0n1" if "by-id" in p else p,
            )
            self.assertEqual(plan["installation"], "fresh")
            self.assertEqual(plan["target_disk"], str(by_id_dir / "nvme-DAMAGED_1"))

            # 5. --force-fresh must NOT bypass ambiguity safety checks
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

            with self.assertRaises(gate.StorageGateError) as ctx_multi:
                gate.run_storage_gate(
                    self.fresh_tpl, self.preserve_tpl, force_fresh=True,
                    by_id_dir=by_id_dir, runner=multi_runner,
                )
            self.assertEqual(ctx_multi.exception.code, "AMBIGUOUS_INSTALL_DISKS")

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
                if cmd[:2] == ["udevadm", "info"]:
                    return subprocess.CompletedProcess(cmd, 0, "ID_SERIAL=WDC_PRESERVE_1\n", "")
                if cmd[:2] == ["lsblk", "-J"]:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({
                        "blockdevices": [{
                            "path": "/dev/nvme0n1", "type": "disk", "pttype": "gpt",
                            "size": 128 * gate.GIB, "rm": 0, "ro": 0, "tran": "nvme",
                            "children": _canonical_children(),
                        }]
                    }), "")
                if cmd[:2] == ["sfdisk", "-J"]:
                    p1_start = 2048
                    p1_sec = (512 * gate.MIB) // 512
                    p2_start = p1_start + p1_sec
                    p2_sec = (64 * gate.GIB) // 512
                    p3_start = p2_start + p2_sec
                    p3_sec = (32 * gate.MIB) // 512
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({
                        "partitiontable": {
                            "sectorsize": 512,
                            "partitions": [
                                {"node": "/dev/nvme0n1p1", "start": p1_start, "size": p1_sec},
                                {"node": "/dev/nvme0n1p2", "start": p2_start, "size": p2_sec},
                                {"node": "/dev/nvme0n1p3", "start": p3_start, "size": p3_sec},
                            ],
                        }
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
            by_id = {a["id"]: a for a in cfg}
            ids = [a["id"] for a in cfg]
            self.assertNotIn("format-certs", ids)
            self.assertNotIn("mount-certs", ids)
            self.assertNotIn("wipe", cfg[0])
            self.assertNotIn("path", cfg[0])
            self.assertEqual(cfg[0]["match"], {"serial": "WDC_PRESERVE_1"})
            self.assertTrue(cfg[0]["preserve"])
            self.assertEqual(by_id["part-esp"]["offset"], 2048 * 512)
            self.assertEqual(by_id["part-esp"]["size"], 512 * gate.MIB)
            self.assertEqual(by_id["part-root"]["size"], 64 * gate.GIB)
            self.assertEqual(by_id["part-certs"]["size"], 32 * gate.MIB)
            self.assertGreater(by_id["part-certs"]["offset"], by_id["part-root"]["offset"])

            # Mismatched sfdisk size -> NONCANONICAL_LAYOUT
            def bad_geom_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["sfdisk", "-J"]:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({
                        "partitiontable": {
                            "sectorsize": 512,
                            "partitions": [
                                {"node": "/dev/nvme0n1p1", "start": 2048, "size": 100},
                                {"node": "/dev/nvme0n1p2", "start": 4096, "size": (64 * gate.GIB) // 512},
                                {"node": "/dev/nvme0n1p3", "start": 999999999, "size": (32 * gate.MIB) // 512},
                            ],
                        }
                    }), "")
                return preserve_runner(cmd)

            with self.assertRaises(gate.StorageGateError) as ctx_geom:
                gate.run_storage_gate(
                    self.fresh_tpl, self.preserve_tpl, by_id_dir=by_id_dir, runner=bad_geom_runner,
                    path_exists=lambda _: True, is_block_dev=lambda _: True,
                    realpath_fn=lambda p: "/dev/nvme0n1" if "by-id" in p else p,
                )
            self.assertEqual(ctx_geom.exception.code, "NONCANONICAL_LAYOUT")

            # Extra partition -> NONCANONICAL_LAYOUT
            def extra_part_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["lsblk", "-J"]:
                    children = _canonical_children() + [{"path": "/dev/nvme0n1p4", "type": "part", "partn": 4}]
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({
                        "blockdevices": [{"path": "/dev/nvme0n1", "type": "disk", "pttype": "gpt", "size": 128 * gate.GIB, "rm": 0, "ro": 0, "tran": "nvme", "children": children}]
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

    def test_unique_hardware_match_rejects_missing_duplicate_or_glob_serial(self) -> None:
        # 1. Missing ID_SERIAL (even if ID_WWN exists) -> STABLE_DISK_ID_NOT_FOUND
        def missing_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["udevadm", "info"]:
                return subprocess.CompletedProcess(cmd, 0, "DEVNAME=/dev/nvme0n1\nID_WWN=eui.1111\n", "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        with self.assertRaises(gate.StorageGateError) as ctx_miss:
            gate.resolve_unique_disk_match("/dev/nvme0n1", runner=missing_runner)
        self.assertEqual(ctx_miss.exception.code, "STABLE_DISK_ID_NOT_FOUND")

        # 2. ID_SERIAL with glob metacharacters (*, ?, []) -> STABLE_DISK_ID_NOT_FOUND
        for bad_serial in ("WDC*123", "WDC?123", "WDC[1]"):
            def glob_runner(cmd: list[str], ser: str = bad_serial) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["udevadm", "info"]:
                    return subprocess.CompletedProcess(cmd, 0, f"ID_SERIAL={ser}\n", "")
                return subprocess.CompletedProcess(cmd, 1, "", "")

            with self.assertRaises(gate.StorageGateError) as ctx_glob:
                gate.resolve_unique_disk_match("/dev/nvme0n1", runner=glob_runner)
            self.assertEqual(ctx_glob.exception.code, "STABLE_DISK_ID_NOT_FOUND")

        # 3. Duplicate ID_SERIAL across two disks -> AMBIGUOUS_INSTALL_DISKS
        def dup_serial_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["udevadm", "info"]:
                return subprocess.CompletedProcess(cmd, 0, "ID_SERIAL=SAME_SERIAL\n", "")
            if cmd[:2] == ["lsblk", "-J"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({
                    "blockdevices": [
                        {"path": "/dev/nvme0n1", "type": "disk"},
                        {"path": "/dev/sda", "type": "disk"},
                    ]
                }), "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        with self.assertRaises(gate.StorageGateError) as ctx_dup:
            gate.resolve_unique_disk_match("/dev/nvme0n1", runner=dup_serial_runner)
        self.assertEqual(ctx_dup.exception.code, "AMBIGUOUS_INSTALL_DISKS")

        # 4. Unique ID_SERIAL across two disks -> selects serial
        def unique_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["udevadm", "info"]:
                if "--name=/dev/nvme0n1" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "ID_SERIAL=WDC_UNIQUE_1\n", "")
                return subprocess.CompletedProcess(cmd, 0, "ID_SERIAL=WDC_OTHER_2\n", "")
            if cmd[:2] == ["lsblk", "-J"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({
                    "blockdevices": [
                        {"path": "/dev/nvme0n1", "type": "disk"},
                        {"path": "/dev/sda", "type": "disk"},
                    ]
                }), "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        key, val = gate.resolve_unique_disk_match("/dev/nvme0n1", runner=unique_runner)
        self.assertEqual((key, val), ("serial", "WDC_UNIQUE_1"))

        # 5. Serial containing YAML escape sequence that alters parsed value -> STORAGE_TEMPLATE_INVALID
        with self.assertRaises(gate.StorageGateError) as ctx_esc:
            gate.validate_and_render_template(self.fresh_tpl, "fresh", "serial", r"WDC\n123", 64 * gate.GIB)
        self.assertEqual(ctx_esc.exception.code, "STORAGE_TEMPLATE_INVALID")

    def test_preserve_graph_validation_blocks_wipes_resizes_and_rogue_actions(self) -> None:
        geom = {
            1: (2048 * 512, 512 * gate.MIB),
            2: (2048 * 512 + 512 * gate.MIB, 64 * gate.GIB),
            3: (2048 * 512 + 512 * gate.MIB + 64 * gate.GIB, 32 * gate.MIB),
        }
        rendered_base = gate.validate_and_render_template(
            self.preserve_tpl, "preserve", "serial", "WDC_TEST_1", None, preserve_geometry=geom
        )
        base_doc = yaml.safe_load(rendered_base)

        def render_and_validate(mutator) -> None:
            doc = json.loads(json.dumps(base_doc))
            mutator(doc["storage"]["config"])
            with tempfile.TemporaryDirectory() as tmp:
                tpl = Path(tmp) / "preserve.yaml"
                tpl.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
                gate.validate_and_render_template(tpl, "preserve", "serial", "WDC_TEST_1", None, preserve_geometry=geom)

        # Positive: unmodified preserve template passes
        render_and_validate(lambda _: None)

        mutators = [
            ("disk wipe", lambda cfg: cfg[0].__setitem__("wipe", "superblock")),
            ("part-certs wipe", lambda cfg: cfg[3].__setitem__("wipe", "superblock")),
            ("part-root resize", lambda cfg: cfg[2].__setitem__("size", 999999)),
            ("alternate-id factory format", lambda cfg: cfg.append({"id": "format-factory", "type": "format", "volume": "part-certs", "fstype": "ext4", "preserve": False})),
            ("alternate-id factory mount", lambda cfg: cfg.append({"id": "mount-factory", "type": "mount", "device": "part-certs", "path": "/etc/olg/factory"})),
            ("bad format-root volume", lambda cfg: cfg[5].__setitem__("volume", "part-certs")),
            ("extra unknown action", lambda cfg: cfg.append({"id": "extra-step", "type": "mount", "device": "format-root", "path": "/mnt"})),
        ]
        for label, mut in mutators:
            with self.subTest(case=label):
                with self.assertRaises(gate.StorageGateError) as ctx:
                    render_and_validate(mut)
                self.assertEqual(ctx.exception.code, "STORAGE_TEMPLATE_INVALID")

        # Parent storage-level directive conflicts (layout, wrong version, bad swap, extra key)
        storage_mutators = [
            ("conflicting layout", lambda st: st.__setitem__("layout", {"name": "direct"})),
            ("wrong version", lambda st: st.__setitem__("version", 1)),
            ("non-zero swap", lambda st: st.__setitem__("swap", {"size": "2G"})),
            ("unexpected storage key", lambda st: st.__setitem__("extra", True)),
        ]
        for label, st_mut in storage_mutators:
            with self.subTest(case=label):
                doc = json.loads(json.dumps(base_doc))
                st_mut(doc["storage"])
                with tempfile.TemporaryDirectory() as tmp:
                    tpl = Path(tmp) / "preserve-bad-storage.yaml"
                    tpl.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
                    with self.assertRaises(gate.StorageGateError) as ctx:
                        gate.validate_and_render_template(tpl, "preserve", "serial", "WDC_TEST_1", None, preserve_geometry=geom)
                    self.assertEqual(ctx.exception.code, "STORAGE_TEMPLATE_INVALID")

    def test_common_disk_safety_and_preserve_metadata_rejections(self) -> None:
        base_disk = {
            "path": "/dev/nvme0n1",
            "type": "disk",
            "pttype": "gpt",
            "size": 128 * gate.GIB,
            "rm": 0,
            "ro": 0,
            "tran": "nvme",
            "mountpoints": [],
            "children": _canonical_children(),
        }

        cases = [
            ("missing pttype", lambda d: d.__setitem__("pttype", None), "NONCANONICAL_LAYOUT"),
            ("non-gpt pttype", lambda d: d.__setitem__("pttype", "dos"), "NONCANONICAL_LAYOUT"),
            ("missing partn", lambda d: d["children"][1].__setitem__("partn", None), "NONCANONICAL_LAYOUT"),
            ("removable target", lambda d: d.__setitem__("rm", 1), "TARGET_DISK_NOT_STABLE"),
            ("usb target", lambda d: d.__setitem__("tran", "usb"), "TARGET_DISK_NOT_STABLE"),
            ("read-only partition", lambda d: d["children"][2].__setitem__("ro", 1), "TARGET_DISK_READ_ONLY"),
            ("mounted descendant", lambda d: d["children"][1].__setitem__("children", [{"path": "/dev/mapper/vg-lv", "mountpoints": ["/mnt"]}]), "NONCANONICAL_LAYOUT"),
            ("active holder", lambda d: d["children"][1].__setitem__("children", [{"path": "/dev/dm-0", "mountpoints": []}]), "NONCANONICAL_LAYOUT"),
            ("disk too small", lambda d: d.__setitem__("size", 32 * gate.GIB), "TARGET_DISK_TOO_SMALL"),
        ]
        for label, mutator, expected_code in cases:
            with self.subTest(case=label):
                disk = json.loads(json.dumps(base_disk))
                mutator(disk)

                def runner(cmd: list[str], d=disk) -> subprocess.CompletedProcess[str]:
                    if cmd[:2] == ["lsblk", "-J"]:
                        return subprocess.CompletedProcess(cmd, 0, json.dumps({"blockdevices": [d]}), "")
                    return subprocess.CompletedProcess(cmd, 1, "", f"unexpected: {cmd}")

                with self.assertRaises(gate.StorageGateError) as ctx:
                    gate.validate_canonical_layout("/dev/nvme0n1", "/dev/nvme0n1p3", runner=runner)
                self.assertEqual(ctx.exception.code, expected_code)

    def test_fresh_graph_validation_blocks_second_disk_wipe_and_bad_refs(self) -> None:
        root_sz = 64 * gate.GIB
        rendered_base = gate.validate_and_render_template(
            self.fresh_tpl, "fresh", "serial", "WDC_FRESH_1", root_sz
        )
        base_doc = yaml.safe_load(rendered_base)

        mutators = [
            ("second disk wipe", lambda cfg: cfg.append({"id": "disk-extra", "type": "disk", "match": {"serial": "OTHER"}, "wipe": "superblock-recursive", "preserve": False})),
            ("wrong root size", lambda cfg: cfg[2].__setitem__("size", "10G")),
            ("wrong format-certs label", lambda cfg: cfg[6].__setitem__("label", "WRONG")),
            ("mount-certs added", lambda cfg: cfg.append({"id": "mount-extra", "type": "mount", "device": "format-certs", "path": "/etc/olg/factory"})),
        ]
        for label, mut in mutators:
            with self.subTest(case=label):
                doc = json.loads(json.dumps(base_doc))
                mut(doc["storage"]["config"])
                with tempfile.TemporaryDirectory() as tmp:
                    tpl = Path(tmp) / "fresh-bad.yaml"
                    tpl.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
                    with self.assertRaises(gate.StorageGateError) as ctx:
                        gate.validate_and_render_template(tpl, "fresh", "serial", "WDC_FRESH_1", root_sz)
                    self.assertEqual(ctx.exception.code, "STORAGE_TEMPLATE_INVALID")


if __name__ == "__main__":
    unittest.main()

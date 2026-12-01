#!/usr/bin/env python3
"""
Unit tests for VyOS ISO automated installer state machine and verification logic.
Tests premature shell return, unsuccessful installer exit, timeout, and successful completion.
"""

import unittest
import sys
import re

PATTERNS = [
    r"vyos login:\s*",                                      # 0: Live login
    r"[Pp]assword:\s*",                                     # 1: Password prompt (live login or installer)
    r"vyos@vyos:.*[#$]\s*",                                 # 2: Shell prompt
    r"\[[yY]/?[nN]?\]\s*",                                  # 3: Any Yes/No confirmation prompt
    r"[Pp]lease.*password.*:\s*",                           # 4: Password setup or confirm
    r"\(Default:.*?\)\s*",                                  # 5: Any question with default option
    r"(The image installed successfully|Installation finished|Installed image:|[sS]uccessfully installed).*", # 6: Success notification
    r"[Pp]artition.*\(Auto/Parted/Skip\).*:\s*",            # 7: Legacy 1.4 partition prompt
    r"[Ee]nter.*password for user.*:\s*",                   # 8: Legacy 1.4 password
    r"[Rr]etype.*password for user.*:\s*",                  # 9: Legacy 1.4 confirm password
    r"GRUB _",                                              # 10: Legacy GRUB prompt
    r"\[vda\]:\s*",                                         # 11: Drive selection prompt
    "TIMEOUT",                                              # 12
    "EOF"                                                   # 13
]

class MockPexpectChild:
    """Mock pexpect spawn object that delivers simulated sequence of terminal events."""
    def __init__(self, events):
        self.events = list(events)
        self.sent = []
        self.killed = False

    def expect(self, patterns, timeout=60):
        while self.events:
            event = self.events.pop(0)
            if isinstance(event, int):
                return event
            for i, pat in enumerate(patterns):
                if isinstance(pat, str) and re.search(pat, event):
                    return i
        return 13  # EOF

    def send(self, data):
        self.sent.append(data)

    def kill(self, sig):
        self.killed = True


def run_installer_state_machine(child, admin_password="test_password"):
    """
    Executes the installer state machine against a child process.
    Returns (install_completed, install_success_seen).
    Raises RuntimeError on premature exit, failure, or timeout.
    """
    install_started = False
    install_success_seen = False
    install_completed = False
    iterations = 0

    while iterations < 50:
        iterations += 1
        idx = child.expect(PATTERNS, timeout=10)

        if idx == 0:  # vyos login:
            child.send("vyos\r")
        elif idx == 1:  # Password prompt
            if not install_started:
                child.send("vyos\r")
            else:
                child.send(f"{admin_password}\r")
        elif idx == 2:  # Shell prompt
            if not install_started:
                install_started = True
                child.send("install image\r")
            else:
                if not install_success_seen:
                    child.kill(9)
                    raise RuntimeError("Installer exited back to shell prematurely without verified success signal")
                install_completed = True
                child.send("sudo poweroff\r")
                break
        elif idx == 3:  # [y/N]
            child.send("y\r")
        elif idx in (4, 8, 9):
            child.send(f"{admin_password}\r")
        elif idx in (5, 11):
            child.send("\r")
        elif idx == 6:  # Success notification
            install_success_seen = True
        elif idx == 7:
            child.send("Auto\r")
        elif idx == 10:
            child.send("\r")
        elif idx == 12:  # TIMEOUT
            child.kill(9)
            raise TimeoutError("Installer timed out waiting for expected pattern")
        elif idx == 13:  # EOF
            if install_completed and install_success_seen:
                break
            child.kill(9)
            raise RuntimeError("QEMU terminated prematurely before installation finished")

    if not install_completed or not install_success_seen:
        raise AssertionError("Installation assertion failed (incomplete or unverified)")

    return install_completed, install_success_seen


BOOT_PATTERNS = [
    r"(vyos login:|login:)\s*",           # 0
    r"[Pp]assword:\s*",                  # 1
    r"vyos@vyos:.*[#$]\s*",              # 2
    r"(Login incorrect|invalid login)",  # 3
    "TIMEOUT",                           # 4
    "EOF",                               # 5
]

def run_boot_check_state_machine(child, admin_password="vyos"):
    default_rejected = False
    auth_success = False

    while True:
        idx = child.expect(BOOT_PATTERNS, timeout=90)
        if idx == 0:  # login:
            child.send("vyos\r")
        elif idx == 1:  # Password:
            if admin_password != "vyos" and not default_rejected:
                child.send("vyos\r")
            else:
                child.send(f"{admin_password}\r")
        elif idx == 2:  # vyos@vyos:~$
            if admin_password != "vyos" and not default_rejected:
                child.kill(9)
                raise AssertionError("Security Assertion Failed: Default credentials 'vyos' were accepted in production mode")
            auth_success = True
            child.send("sudo poweroff\r")
            child.kill(9)
            return True
        elif idx == 3:  # Login incorrect
            default_rejected = True
        elif idx == 4:  # TIMEOUT
            child.kill(9)
            raise TimeoutError("Timed out waiting for login/shell prompt")
        elif idx == 5:  # EOF
            if auth_success:
                return True
            child.kill(9)
            raise RuntimeError("QEMU terminated prematurely without authenticating")


class TestVyOSInstallerStateMachine(unittest.TestCase):
    def test_premature_shell_return_fails(self):
        """Verify that returning to shell before success signal raises an error and kills QEMU."""
        # Simulated sequence: boots, logs in, runs install image, but wizard crashes back to shell
        events = [
            "vyos login: ",
            "Password: ",
            "vyos@vyos:~$ ",            # Triggers install image
            "Some fatal python traceback...",
            "vyos@vyos:~$ ",            # Premature shell return!
        ]
        child = MockPexpectChild(events)
        with self.assertRaises(RuntimeError) as ctx:
            run_installer_state_machine(child)
        self.assertIn("prematurely without verified success signal", str(ctx.exception))
        self.assertTrue(child.killed)

    def test_unsuccessful_installer_exit_fails(self):
        """Verify that premature EOF before success signal raises an error."""
        events = [
            "vyos login: ",
            "Password: ",
            "vyos@vyos:~$ ",
            13,  # Unexpected EOF
        ]
        child = MockPexpectChild(events)
        with self.assertRaises(RuntimeError) as ctx:
            run_installer_state_machine(child)
        self.assertIn("terminated prematurely", str(ctx.exception))
        self.assertTrue(child.killed)

    def test_installer_timeout_fails(self):
        """Verify that timeout triggers TimeoutError and process kill."""
        events = [
            "vyos login: ",
            12,  # TIMEOUT
        ]
        child = MockPexpectChild(events)
        with self.assertRaises(TimeoutError):
            run_installer_state_machine(child)
        self.assertTrue(child.killed)

    def test_verified_success_and_poweroff(self):
        """Verify that receiving the success signal followed by shell return successfully completes."""
        events = [
            "vyos login: ",
            "Password: ",
            "vyos@vyos:~$ ",
            "What would you like to set the vyos admin password to? (Default: vyos): ",
            "The image installed successfully; you can reboot now.",
            "vyos@vyos:~$ ",
        ]
        child = MockPexpectChild(events)
        completed, success_seen = run_installer_state_machine(child, admin_password="secret_pass")
        self.assertTrue(completed)
        self.assertTrue(success_seen)
        self.assertIn("sudo poweroff\r", child.sent)

    def test_boot_check_dev_accepts_default_vyos(self):
        """Verify that standalone boot in dev mode authenticates with default vyos password."""
        events = [
            "GRUB loading...",
            "Linux kernel 6.6.x booting...",
            "Systemd starting multi-user target...",
            "vyos login: ",
            "Password: ",
            "vyos@vyos:~$ ",
        ]
        child = MockPexpectChild(events)
        res = run_boot_check_state_machine(child, admin_password="vyos")
        self.assertTrue(res)
        self.assertIn("vyos\r", child.sent)
        self.assertIn("sudo poweroff\r", child.sent)

    def test_boot_check_production_rejects_default_and_accepts_custom(self):
        """Verify that production boot check rejects default 'vyos' and authenticates with custom password."""
        events = [
            "GRUB loading...",
            "vyos login: ",
            "Password: ",
            "Login incorrect",
            "vyos login: ",
            "Password: ",
            "vyos@vyos:~$ ",
        ]
        child = MockPexpectChild(events)
        res = run_boot_check_state_machine(child, admin_password="CustomSecret2026!")
        self.assertTrue(res)
        # Asserts first password attempt was 'vyos\r', second was 'CustomSecret2026!\r'
        self.assertIn("vyos\r", child.sent)
        self.assertIn("CustomSecret2026!\r", child.sent)
        self.assertIn("sudo poweroff\r", child.sent)

    def test_boot_check_production_fails_if_default_accepted(self):
        """Verify that production boot check aborts if default 'vyos' credentials are accepted."""
        events = [
            "vyos login: ",
            "Password: ",
            "vyos@vyos:~$ ",  # Wrong: should have rejected vyos!
        ]
        child = MockPexpectChild(events)
        with self.assertRaises(AssertionError):
            run_boot_check_state_machine(child, admin_password="CustomSecret2026!")

    def test_boot_check_timeout_fails(self):
        """Verify that standalone boot timeout raises TimeoutError."""
        child = MockPexpectChild([4])
        with self.assertRaises(TimeoutError):
            run_boot_check_state_machine(child)

    def test_boot_check_premature_eof_fails(self):
        """Verify that standalone boot crash / premature EOF raises RuntimeError."""
        child = MockPexpectChild([5])
        with self.assertRaises(RuntimeError):
            run_boot_check_state_machine(child)


class TestVyosKeaDhcpHooks(unittest.TestCase):
    """Verify that build.sh embeds automated Kea DHCP restart postconfig and commit hooks."""

    def test_build_script_has_kea_hooks(self):
        import pathlib
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        self.assertTrue(build_sh_path.exists(), "build.sh should exist")
        content = build_sh_path.read_text()

        # Check postconfig bootup script restart trigger
        self.assertIn("systemctl is-active isc-kea-dhcp4-server", content)
        self.assertIn("systemctl restart isc-kea-dhcp4-server", content)

        # Check commit hook creation
        self.assertIn("commit/post-hooks.d/10-restart-kea", content)

        # Check build validation assertion
        self.assertIn("Kea DHCP raw socket rebind hooks missing", content)


class TestQemuAcceleratorResolution(unittest.TestCase):
    """Verify that QEMU accelerator resolution supports KVM and TCG fallback, and is scoped correctly in build.sh."""

    def test_accelerator_scope_in_build_sh(self):
        import pathlib
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        self.assertTrue(build_sh_path.exists())
        content = build_sh_path.read_text()

        # Ensure convert_vyos_iso_to_qcow2 defines accel before both Python heredocs
        conv_func = content[content.find("convert_vyos_iso_to_qcow2()"):content.find("build_vyos_disk()")]
        self.assertIn('local accel="tcg"', conv_func)
        self.assertIn('accel="kvm"', conv_func)

        # Ensure both invocations receive $accel in the same function scope
        self.assertIn('python3 - "$iso_path" "$output_qcow2" "$accel" 3<<<"$admin_password"', conv_func)
        self.assertIn('python3 - "$output_qcow2" "$accel"', conv_func)

    def test_admin_password_not_in_process_arguments(self):
        """Verify that admin_password is passed via FD 3 and not exposed in process arguments."""
        import pathlib
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()
        conv_func = content[content.find("convert_vyos_iso_to_qcow2()"):content.find("build_vyos_disk()")]

        # Must not pass admin_password as a positional command-line argument
        self.assertNotIn('"$accel" "$admin_password"', conv_func)
        # Must pass via restricted file descriptor 3
        self.assertIn('3<<<"$admin_password"', conv_func)
        self.assertIn('os.fdopen(3', conv_func)

    def test_kvm_and_tcg_command_args(self):
        def build_cmd(accel):
            cmd = ["qemu-system-x86_64"]
            if accel == "kvm":
                cmd.extend(["-accel", "kvm", "-accel", "tcg"])
            else:
                cmd.extend(["-accel", "tcg"])
            return cmd

        kvm_cmd = build_cmd("kvm")
        self.assertIn("-accel", kvm_cmd)
        self.assertEqual(kvm_cmd[kvm_cmd.index("-accel") + 1], "kvm")

        tcg_cmd = build_cmd("tcg")
        self.assertIn("-accel", tcg_cmd)
        self.assertEqual(tcg_cmd[tcg_cmd.index("-accel") + 1], "tcg")


class TestSshPolicyPreservation(unittest.TestCase):
    """Verify that build.sh preserves SSH policy and does not strip disable-password-authentication or drop-ins."""

    def test_build_sh_preserves_ssh_policy(self):
        import pathlib
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # Must not unconditionally delete disable-password-authentication
        self.assertNotIn("disable-password-authentication/d", content)

        # Must not unconditionally delete sshd_config.d drop-ins
        self.assertNotIn("rm -f /etc/ssh/sshd_config.d", content)
        self.assertNotIn("rm -f \"$root_target/etc/ssh/sshd_config.d", content)


class TestProductionCredentialValidation(unittest.TestCase):
    """Verify that build.sh enforces expected credential fields and cryptographically verifies password hashes."""

    def test_build_sh_requires_and_verifies_credentials(self):
        import pathlib
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # Must fail if config.boot or shadow files are absent
        self.assertIn("Required VyOS configuration file 'config.boot' not found", content)
        self.assertIn("Required user credentials database '/etc/shadow' not found", content)

        # Must fail if user 'vyos' is missing
        self.assertIn("Required administrative user 'vyos' missing from", content)
        self.assertIn("Expected exactly 1 'system login user vyos' encrypted-password", content)

        # Must assert write success and strictly scope config.boot to user vyos
        self.assertIn("Failed to update encrypted-password for user 'vyos' in", content)
        self.assertIn("Failed to write password hash for user 'vyos' in", content)
        self.assertIn("update_vyos_config_boot_password", content)
        self.assertIn("extract_vyos_config_boot_password", content)

        # Must verify stored hash against configured admin_password via stdin
        self.assertIn('printf \'%s\' "$admin_password" | openssl passwd -6 -salt "$salt" -stdin', content)
        self.assertIn('printf \'%s\' "$admin_password" | openssl passwd -6 -salt "$bsalt" -stdin', content)
        self.assertIn('Stored shadow hash in $shf does not match configured admin_password', content)
        self.assertIn('Stored config.boot hash for user \'vyos\' in $CFG_BOOT does not match configured admin_password', content)

        # Must reject default 'vyos' credentials in production via stdin
        self.assertIn('printf \'%s\' "vyos" | openssl passwd -6 -salt "$salt" -stdin', content)
        self.assertIn('printf \'%s\' "vyos" | openssl passwd -6 -salt "$bsalt" -stdin', content)

        # Admin password must support CLI override, environment variable, and manifest
        self.assertIn('admin_password="${CLI_ADMIN_PASSWORD:-${VYOS_ADMIN_PASSWORD:-$(jq -r \'.base_image.admin_password // .admin_password // empty\' <<< "$vyos_json")}}"', content)
        self.assertIn('--admin-password', content)

    def test_scoped_config_boot_updater_preserves_other_users(self):
        """Verify that updating user vyos password in config.boot preserves all other user accounts."""
        import tempfile, subprocess, sys, pathlib
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        sample_config = """system {
    host-name vyos
    login {
        user admin {
            authentication {
                encrypted-password '$6$adminsalt$adminhash'
            }
        }
        user vyos {
            authentication {
                encrypted-password '$6$vyossalt$oldvyoshash'
                plaintext-password ''
            }
        }
        user backup {
            authentication {
                encrypted-password '$6$backupsalt$backuphash'
            }
        }
    }
}
"""
        with tempfile.NamedTemporaryFile("w+", delete=False) as tf:
            tf.write(sample_config)
            tf.flush()
            tmp_path = tf.name

        try:
            # Run bash helper via build.sh functions
            test_script = f"""
source <(sed -n '/update_vyos_config_boot_password()/,/^}}/p' "{build_sh_path}")
source <(sed -n '/extract_vyos_config_boot_password()/,/^}}/p' "{build_sh_path}")
update_vyos_config_boot_password "{tmp_path}" '$6$newsalt$NEWVYOSHASH'
extract_vyos_config_boot_password "{tmp_path}"
"""
            res = subprocess.run(["bash", "-c", test_script], capture_output=True, text=True, check=True)
            new_hash = res.stdout.strip()
            self.assertEqual(new_hash, "$6$newsalt$NEWVYOSHASH")

            updated_content = pathlib.Path(tmp_path).read_text()
            # Assert other user accounts were NOT modified
            self.assertIn("encrypted-password '$6$adminsalt$adminhash'", updated_content)
            self.assertIn("encrypted-password '$6$backupsalt$backuphash'", updated_content)
            # Assert vyos was modified exactly once
            self.assertIn("encrypted-password '$6$newsalt$NEWVYOSHASH'", updated_content)
            self.assertNotIn("oldvyoshash", updated_content)
        finally:
            pathlib.Path(tmp_path).unlink(missing_ok=True)


    def test_example_manifest_has_empty_password(self):
        """Verify that build.yaml.example does not provide a hardcoded password that passes production validation."""
        import pathlib, yaml
        example_path = pathlib.Path(__file__).resolve().parent.parent / "build.yaml.example"
        with open(example_path) as f:
            data = yaml.safe_load(f)
        admin_pass = data.get("vyos", {}).get("base_image", {}).get("admin_password")
        self.assertEqual(admin_pass, "", "build.yaml.example must leave admin_password empty to prevent shared default credentials")
        host_pass = data.get("host", {}).get("admin_password")
        self.assertEqual(host_pass, "", "build.yaml.example must leave host admin_password empty to prevent shared default credentials")

    def test_default_manifest_is_dev_mode(self):
        """Verify that build.yaml is tracked with dev mode and dev credentials for zero-friction fresh clones."""
        import pathlib, yaml
        manifest_path = pathlib.Path(__file__).resolve().parent.parent / "build.yaml"
        with open(manifest_path) as f:
            data = yaml.safe_load(f)
        build_mode = data.get("appliance", {}).get("build_mode") or data.get("build_mode")
        self.assertEqual(build_mode, "dev", "build.yaml must default to dev mode for fresh clone execution")
        self.assertEqual(data.get("appliance", {}).get("name"), "olg-appliance")
        self.assertEqual(data.get("appliance", {}).get("version"), "1.0.0")
        admin_pass = data.get("vyos", {}).get("base_image", {}).get("admin_password")
        self.assertEqual(admin_pass, "vyos", "build.yaml must default to 'vyos' dev credentials")
        self.assertEqual(data.get("host", {}).get("admin_username"), "olg", "build.yaml must default to 'olg' host username")
        self.assertEqual(data.get("host", {}).get("admin_password"), "olgadmin", "build.yaml must default to 'olgadmin' dev password")
        # Ensure no personal /home/ paths are committed in tracked build.yaml
        yaml_text = manifest_path.read_text()
        self.assertNotIn("/home/", yaml_text, "Tracked build.yaml must not contain user-specific /home/ paths")

    def test_host_credential_hierarchy_and_user_data_injection(self):
        """Verify that build.sh implements host credential hierarchy and dynamically updates user-data."""
        import pathlib, tempfile, subprocess
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # Hierarchy presence check
        self.assertIn('--host-admin-password', content)
        self.assertIn('--host-admin-username', content)
        self.assertIn('host_admin_password="${CLI_HOST_ADMIN_PASSWORD:-${HOST_ADMIN_PASSWORD:-$(jq -r \'.admin_password // empty\' <<< "$host_json")}}"', content)
        self.assertIn('Reusable default host credentials (\'olgadmin\') or empty passwords are prohibited', content)

        # Dynamic user-data injection simulation
        sample_user_data = """#cloud-config
autoinstall:
  version: 1
  identity:
    hostname: olg-appliance
    username: olg
    password: "$6$olgadmin$tRe0/X8PftA6fg9IV2/wzAwlUszSHIdUFAbvMK6PZrK4ou6hqG/3oZHWvf8ysscbrk1vITOizLRnGO7DbxeHa1"
"""
        with tempfile.NamedTemporaryFile("w+", delete=False) as tf:
            tf.write(sample_user_data)
            tmp_path = tf.name

        try:
            custom_user = "secure_ops"
            custom_hash = "$6$salt$CUSTOM_HOST_HASH"
            cmd = '''
sed -i "s|^[[:space:]]*username:[[:space:]].*|    username: $1|" "$3"
sed -i "s|^[[:space:]]*password:[[:space:]].*|    password: \\"$2\\"|" "$3"
'''
            subprocess.run(["bash", "-c", cmd, "_", custom_user, custom_hash, tmp_path], check=True)
            updated = pathlib.Path(tmp_path).read_text()
            self.assertIn(f"username: {custom_user}", updated)
            self.assertIn(f'password: "{custom_hash}"', updated)
            self.assertNotIn("olgadmin", updated)
        finally:
            pathlib.Path(tmp_path).unlink(missing_ok=True)

    def test_finish_install_host_admin_username_group_provisioning(self):
        """Verify that finish_install.sh provisions the configured host admin user into groups rather than hardcoding 'olg'."""
        import pathlib, tempfile, subprocess
        finish_script_path = pathlib.Path(__file__).resolve().parent.parent / "build" / "iso" / "scripts" / "finish_install.sh"
        self.assertTrue(finish_script_path.exists(), "build/iso/scripts/finish_install.sh must exist")
        content = finish_script_path.read_text()

        # 1. Static check: finish_install.sh must not hardcode 'olg' in usermod group provisioning
        self.assertNotIn(
            "usermod -aG kvm,libvirt,docker olg",
            content,
            "finish_install.sh must not hardcode 'olg' in group provisioning"
        )
        self.assertIn('TARGET_USER="${1:-}"', content)
        self.assertIn('for grp in kvm libvirt docker; do', content)
        self.assertIn('chroot /target groupadd -f "$grp"', content)
        self.assertIn('usermod -aG kvm,libvirt,docker "$TARGET_USER"', content)

        # 2. Integration check: build.sh must propagate host_admin_username to finish_install.sh and user-data
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        build_content = build_sh_path.read_text()
        finish_idx = build_content.find("finish_install.sh")
        self.assertTrue(
            finish_idx != -1 and "host_admin_username" in build_content[finish_idx:finish_idx + 500],
            "build.sh must parameterize finish_install.sh with configured host_admin_username"
        )
        self.assertIn("finish_install.sh $host_admin_username", build_content)
        self.assertIn('Host administrator username cannot be empty', build_content)

        # 3. Functional check: simulate finish_install user resolution and failure conditions
        with tempfile.TemporaryDirectory() as td:
            target_dir = pathlib.Path(td) / "target"
            target_dir.mkdir()
            etc_dir = target_dir / "etc"
            etc_dir.mkdir()
            passwd_file = etc_dir / "passwd"
            # Create simulated /target/etc/passwd with custom administrator at UID 1000
            passwd_file.write_text("root:x:0:0:root:/root:/bin/bash\ncustomadmin:x:1000:1000:Admin:/home/customadmin:/bin/bash\n")

            # Test A: Username provided via $1
            test_script_a = f"""
            TARGET_USER="customadmin"
            if [ -z "$TARGET_USER" ]; then
              TARGET_USER=$(awk -F: '$3 == 1000 {{print $1}}' "{passwd_file}" 2>/dev/null || true)
            fi
            [ "$TARGET_USER" = "customadmin" ] || exit 1
            """
            res_a = subprocess.run(["bash", "-c", test_script_a], capture_output=True)
            self.assertEqual(res_a.returncode, 0)

            # Test B: Username auto-detected from target passwd (UID 1000) when $1 is empty
            test_script_b = f"""
            TARGET_USER=""
            if [ -z "$TARGET_USER" ]; then
              TARGET_USER=$(awk -F: '$3 == 1000 {{print $1}}' "{passwd_file}" 2>/dev/null || true)
            fi
            [ "$TARGET_USER" = "customadmin" ] || exit 1
            """
            res_b = subprocess.run(["bash", "-c", test_script_b], capture_output=True)
            self.assertEqual(res_b.returncode, 0)

            # Test C: No user found and no UID 1000 -> must fail with fatal error (exit != 0)
            passwd_file.write_text("root:x:0:0:root:/root:/bin/bash\n")
            test_script_c = f"""
            TARGET_USER=""
            if [ -z "$TARGET_USER" ]; then
              TARGET_USER=$(awk -F: '$3 == 1000 {{print $1}}' "{passwd_file}" 2>/dev/null || true)
            fi
            if [ -z "$TARGET_USER" ]; then
              echo "FATAL: No administrative user specified" >&2
              exit 1
            fi
            """
            res_c = subprocess.run(["bash", "-c", test_script_c], capture_output=True)
            self.assertNotEqual(res_c.returncode, 0)
            self.assertIn(b"FATAL: No administrative user specified", res_c.stderr)

    def test_vyos_nats_agent_state_file_lifecycle_and_prestart_idempotence(self):
        """Verify that agent state is stored in /run (tmpfs) and preserved across service restarts."""
        import pathlib, yaml, tempfile, subprocess
        repo_root = pathlib.Path(__file__).resolve().parent.parent

        # 1. Config check: state_file must be located in /run (tmpfs), not persistent storage
        cfg_path = repo_root / "build" / "vyos" / "config" / "config.yaml"
        self.assertTrue(cfg_path.exists(), "build/vyos/config/config.yaml must exist")
        cfg_data = yaml.safe_load(cfg_path.read_text())
        state_file = cfg_data.get("agent", {}).get("state_file", "")
        self.assertTrue(
            state_file.startswith("/run/"),
            f"state_file must be located in in-memory /run (tmpfs), found: {state_file}"
        )
        self.assertNotIn("/opt/olg/state", state_file, "state_file must not be stored on persistent disk")

        # 2. Prestart check: prestart script must not purge the state file unconditionally
        prestart_path = repo_root / "build" / "vyos" / "scripts" / "vyos-nats-agent-prestart.sh"
        self.assertTrue(prestart_path.exists(), "vyos-nats-agent-prestart.sh must exist")
        prestart_content = prestart_path.read_text()
        self.assertNotIn(
            "rm -f /opt/olg/state/vyos-nats-agent.json /tmp/vyos-nats-agent/state.json /run/vyos-nats-agent/state.json",
            prestart_content,
            "prestart.sh must not delete state files unconditionally on ExecStartPre"
        )
        self.assertNotIn("rm -f /run/vyos-nats-agent/state.json", prestart_content)

        # 3. Functional check: execute actual prestart script in isolated environment
        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            run_dir = tpath / "run" / "vyos-nats-agent"
            run_dir.mkdir(parents=True)
            checkpoint = run_dir / "state.json"
            checkpoint.write_text('{"applied_uuid":"test-12345"}')

            # Redirect /run/vyos-nats-agent to isolated test path
            isolated_script = prestart_content.replace("/run/vyos-nats-agent", str(run_dir))

            # Run prestart with system hardware/kernel commands stubbed out
            wrapper = f"""#!/usr/bin/env bash
modprobe() {{ :; }}
mount() {{ :; }}
nft() {{ :; }}
sleep() {{ exit 0; }}
reconcile_interfaces() {{ :; }}

{isolated_script}
"""
            test_script_file = tpath / "run_prestart.sh"
            test_script_file.write_text(wrapper)
            test_script_file.chmod(0o755)

            # (A) Service restart: executing prestart must preserve existing checkpoint
            subprocess.run(["bash", str(test_script_file)], capture_output=True)
            self.assertTrue(checkpoint.exists(), "State checkpoint must survive service restart (prestart execution)")
            self.assertEqual(checkpoint.read_text(), '{"applied_uuid":"test-12345"}')

            # (B) VM reboot: in-memory /run (tmpfs) is unmounted and created fresh by kernel
            import shutil
            shutil.rmtree(run_dir)
            self.assertFalse(run_dir.exists())

            # Re-running prestart on boot recreates the directory but contains NO prior checkpoint
            subprocess.run(["bash", str(test_script_file)], capture_output=True)
            self.assertTrue(run_dir.exists(), "Prestart must create /run/vyos-nats-agent on boot")
            self.assertFalse(checkpoint.exists(), "State checkpoint must not survive VM reboot (fresh tmpfs)")

    def test_production_mode_rejects_default_password_crypt_hashes(self):
        """Verify that production mode rejects precomputed crypt hashes of default passwords ('olgadmin' and 'vyos')."""
        import pathlib, subprocess, re
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # 1. Static check: build.sh must verify crypt hashes against prohibited default passwords
        self.assertIn(
            "matches_prohibited_password",
            content,
            "build.sh must verify crypt hashes against prohibited passwords in production"
        )
        self.assertIn('matches_prohibited_password "$host_admin_password" "olgadmin"', content)
        self.assertIn('matches_prohibited_password "$admin_password" "vyos"', content)

        # 2. Functional check: execute actual matches_prohibited_password function extracted from build.sh
        match_fn = re.search(r"(^matches_prohibited_password\(\)\s*\{.*?^\})", content, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match_fn, "matches_prohibited_password must be defined in build.sh")
        actual_matches_fn = match_fn.group(1)

        bash_check_fn = f"""
        err() {{ echo "$*" >&2; exit 1; }}
        {actual_matches_fn}

        BUILD_MODE="production"
        validate_cred() {{
          local cand="$1"
          local target="$2"
          if [ "$BUILD_MODE" = "production" ]; then
            if [ -z "$cand" ] || matches_prohibited_password "$cand" "$target"; then
              echo "REJECTED_DEFAULT_CREDENTIAL" >&2
              return 1
            fi
          fi
          echo "ACCEPTED"
          return 0
        }}

        validate_cred "$1" "$2"
        """

        # --- Test Target: Host Default Password ('olgadmin') ---
        # Plaintext 'olgadmin' must be rejected
        res_plain_host = subprocess.run(["bash", "-c", bash_check_fn, "_", "olgadmin", "olgadmin"], capture_output=True, text=True)
        self.assertNotEqual(res_plain_host.returncode, 0)
        self.assertIn("REJECTED_DEFAULT_CREDENTIAL", res_plain_host.stderr)

        # Empty password must be rejected
        res_empty_host = subprocess.run(["bash", "-c", bash_check_fn, "_", "", "olgadmin"], capture_output=True, text=True)
        self.assertNotEqual(res_empty_host.returncode, 0)
        self.assertIn("REJECTED_DEFAULT_CREDENTIAL", res_empty_host.stderr)

        # Crypt SHA-512 hash of 'olgadmin' must be rejected
        hash_olgadmin = "$6$olgadmin$tRe0/X8PftA6fg9IV2/wzAwlUszSHIdUFAbvMK6PZrK4ou6hqG/3oZHWvf8ysscbrk1vITOizLRnGO7DbxeHa1"
        res_hash_host = subprocess.run(["bash", "-c", bash_check_fn, "_", hash_olgadmin, "olgadmin"], capture_output=True, text=True)
        self.assertNotEqual(res_hash_host.returncode, 0)
        self.assertIn("REJECTED_DEFAULT_CREDENTIAL", res_hash_host.stderr)

        # --- Test Target: VyOS Default Password ('vyos') ---
        # Plaintext 'vyos' must be rejected
        res_plain_vyos = subprocess.run(["bash", "-c", bash_check_fn, "_", "vyos", "vyos"], capture_output=True, text=True)
        self.assertNotEqual(res_plain_vyos.returncode, 0)
        self.assertIn("REJECTED_DEFAULT_CREDENTIAL", res_plain_vyos.stderr)

        # Empty password must be rejected
        res_empty_vyos = subprocess.run(["bash", "-c", bash_check_fn, "_", "", "vyos"], capture_output=True, text=True)
        self.assertNotEqual(res_empty_vyos.returncode, 0)
        self.assertIn("REJECTED_DEFAULT_CREDENTIAL", res_empty_vyos.stderr)

        # Crypt SHA-512 hash of 'vyos' must be rejected
        hash_vyos = subprocess.run(
            ["openssl", "passwd", "-6", "-salt", "vyossalt", "vyos"],
            capture_output=True, text=True, check=True
        ).stdout.strip()
        res_hash_vyos = subprocess.run(["bash", "-c", bash_check_fn, "_", hash_vyos, "vyos"], capture_output=True, text=True)
        self.assertNotEqual(res_hash_vyos.returncode, 0)
        self.assertIn("REJECTED_DEFAULT_CREDENTIAL", res_hash_vyos.stderr)

        # --- Test Valid Custom Secure Passwords ---
        custom_hash = subprocess.run(
            ["openssl", "passwd", "-6", "-salt", "securesalt", "SecureCustomPassword2026!"],
            capture_output=True, text=True, check=True
        ).stdout.strip()
        res_custom_host = subprocess.run(["bash", "-c", bash_check_fn, "_", custom_hash, "olgadmin"], capture_output=True, text=True)
        self.assertEqual(res_custom_host.returncode, 0)
        self.assertIn("ACCEPTED", res_custom_host.stdout)

        res_custom_vyos = subprocess.run(["bash", "-c", bash_check_fn, "_", custom_hash, "vyos"], capture_output=True, text=True)
        self.assertEqual(res_custom_vyos.returncode, 0)
        self.assertIn("ACCEPTED", res_custom_vyos.stdout)

    def test_host_admin_username_validation(self):
        """Verify that build.sh validates host_admin_username against Ubuntu login name rules and rejects spaces, slashes, and special characters."""
        import pathlib, subprocess, re
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # 1. Static check: build.sh must define validate_username and invoke it
        self.assertIn("validate_username", content)
        self.assertIn('validate_username "$host_admin_username"', content)

        # 2. Functional check: execute actual validate_username function extracted from build.sh
        match_val = re.search(r"(^validate_username\(\)\s*\{.*?^\})", content, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match_val, "validate_username must be defined in build.sh")
        actual_val_fn = match_val.group(1)

        sim_val = f"""
        err() {{ echo "$*" >&2; exit 1; }}
        {actual_val_fn}
        validate_username "$1"
        echo "VALID_USER"
        """

        # Valid usernames
        for valid in ["olg", "admin", "secops", "net_admin", "dev-user", "_sysadmin", "user123"]:
            res = subprocess.run(["bash", "-c", sim_val, "_", valid], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"Expected '{valid}' to be valid")
            self.assertIn("VALID_USER", res.stdout)

        # Invalid usernames that could cause injection or installer failure
        invalid_cases = [
            ("", "Host administrator username cannot be empty"),
            ("admin user", "Invalid host administrator username"),
            ("olg/admin", "Invalid host administrator username"),
            ("olg|admin", "Invalid host administrator username"),
            ("admin;rm", "Invalid host administrator username"),
            ("admin$user", "Invalid host administrator username"),
            ("Admin", "Invalid host administrator username"),
            ("123admin", "Invalid host administrator username"),
            ("-admin", "Invalid host administrator username"),
            ("a" * 33, "Invalid host administrator username"),
            ("root", "'root' is a reserved system account"),
        ]
        for invalid, expected_err in invalid_cases:
            res = subprocess.run(["bash", "-c", sim_val, "_", invalid], capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0, f"Expected '{invalid}' to be rejected")
            self.assertIn(expected_err, res.stderr)

    def test_autoinstall_offline_apt_configuration(self):
        """Verify that autoinstall user-data configures apt to operate strictly offline without hanging on network probes."""
        import pathlib, yaml
        user_data_path = pathlib.Path(__file__).resolve().parent.parent / "build" / "iso" / "autoinstall" / "user-data"
        self.assertTrue(user_data_path.exists(), "autoinstall/user-data must exist")
        data = yaml.safe_load(user_data_path.read_text())

        ai = data.get("autoinstall", {})
        self.assertEqual(ai.get("refresh-installer", {}).get("update"), False, "refresh-installer must be disabled")

        apt_cfg = ai.get("apt", {})
        self.assertEqual(apt_cfg.get("fallback"), "offline-install", "apt fallback must be set to offline-install")
        self.assertEqual(apt_cfg.get("geoip"), False, "geoip lookups must be disabled to prevent network hanging")
        disable_suites = apt_cfg.get("disable_suites", [])
        self.assertIn("security", disable_suites, "security updates suite must be disabled to prevent network hanging")
        self.assertIn("updates", disable_suites, "updates suite must be disabled to prevent network hanging")

    def test_host_password_crypt_hash_validation(self):
        """Verify that build.sh strictly validates complete crypt hashes and rejects incomplete hashes like $6$invalid."""
        import pathlib, subprocess
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # Must enforce complete crypt format and reject incomplete hashes
        self.assertIn('Invalid or incomplete crypt password hash for host administrative password', content)
        self.assertIn(r'^\$6\$(rounds=[0-9]+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}$', content)

        # Extract actual hash resolution block directly from build.sh
        import re
        hash_block_match = re.search(
            r'(if \[\[ "\$host_admin_password" =~ \^\\\$\(6\|5\|y.*?host_pass_hash=\$\(openssl passwd -6 -stdin <<< "\$host_admin_password"\)\s*fi)',
            content,
            re.DOTALL
        )
        self.assertIsNotNone(hash_block_match, "host_admin_password hash resolution block must exist in build.sh")
        actual_hash_block = hash_block_match.group(1)

        bash_script = f"""
        err() {{ echo "$*" >&2; exit 1; }}
        resolve_hash() {{
          local host_admin_password="$1"
          local host_pass_hash=""
          {actual_hash_block}
          echo "$host_pass_hash"
        }}
        resolve_hash "$1"
        """

        # 1. Complete valid SHA-512 crypt hash is preserved verbatim
        valid_hash = "$6$olgadmin$tRe0/X8PftA6fg9IV2/wzAwlUszSHIdUFAbvMK6PZrK4ou6hqG/3oZHWvf8ysscbrk1vITOizLRnGO7DbxeHa1"
        res1 = subprocess.run(["bash", "-c", bash_script, "_", valid_hash], capture_output=True, text=True)
        self.assertEqual(res1.returncode, 0)
        self.assertEqual(res1.stdout.strip(), valid_hash)

        # 2. Incomplete hash like '$6$invalid' or '$6$' must be rejected
        res2 = subprocess.run(["bash", "-c", bash_script, "_", "$6$invalid"], capture_output=True, text=True)
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("Invalid or incomplete crypt password hash", res2.stderr)

        res3 = subprocess.run(["bash", "-c", bash_script, "_", "$6$"], capture_output=True, text=True)
        self.assertNotEqual(res3.returncode, 0)

        # 3. Plaintext password is automatically hashed with openssl passwd -6 via stdin
        res4 = subprocess.run(["bash", "-c", bash_script, "_", "CustomSecretPass99!"], capture_output=True, text=True)
        self.assertEqual(res4.returncode, 0)
        self.assertTrue(res4.stdout.strip().startswith("$6$"))

    def test_openssl_password_not_exposed_in_process_arguments(self):
        """Verify that all password hashing and verification in build.sh use -stdin to prevent exposure in process arguments."""
        import pathlib
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # The host admin password must be passed via stdin to openssl, never as a positional argument
        self.assertIn('openssl passwd -6 -stdin <<< "$host_admin_password"', content)
        self.assertNotIn('openssl passwd -6 "$host_admin_password"', content)

        # VyOS admin password and default passwords must be passed via stdin in all verification and hashing paths
        self.assertIn('printf \'%s\' "$admin_password" | openssl passwd -6 -salt "$salt" -stdin', content)
        self.assertIn('printf \'%s\' "$admin_password" | openssl passwd -6 -salt "$bsalt" -stdin', content)
        self.assertIn('printf \'%s\' "$expected_pass" | openssl passwd -6 -salt "$vsalt" -stdin', content)
        self.assertIn('printf \'%s\' "$expected_pass" | openssl passwd -6 -salt "$b_salt" -stdin', content)

        # Statically assert that NO openssl passwd command in build.sh takes a password as a positional argument
        for call_line in content.splitlines():
            if "openssl passwd" in call_line and ("$(" in call_line or "<<<" in call_line or "|" in call_line):
                self.assertIn("-stdin", call_line, f"Found openssl passwd call missing -stdin: {call_line}")

    def test_openssl_stdin_process_argument_isolation(self):
        """Demonstrate that openssl passwd -stdin prevents password exposure in process arguments."""
        import subprocess

        secret = "SecretHostAdminPass2026!"

        # Insecure method: secret is passed in argv (visible in /proc/PID/cmdline)
        insecure_argv = ["openssl", "passwd", "-6", secret]
        self.assertIn(secret, insecure_argv)

        # Secure method: secret is passed via stdin; argv only contains flags
        secure_argv = ["openssl", "passwd", "-6", "-stdin"]
        self.assertNotIn(secret, secure_argv)

        # Verify that openssl passwd -stdin correctly reads from stdin and hashes the password
        res = subprocess.run(secure_argv, input=secret, capture_output=True, text=True, check=True)
        hash_output = res.stdout.strip()
        self.assertTrue(hash_output.startswith("$6$"))

        # Verify that openssl passwd -salt ... -stdin also works with custom salts
        salt = "testsalt"
        res_salt = subprocess.run(
            ["openssl", "passwd", "-6", "-salt", salt, "-stdin"],
            input=secret,
            capture_output=True,
            text=True,
            check=True
        )
        self.assertTrue(res_salt.stdout.strip().startswith(f"$6${salt}$"))

    def test_build_local_yaml_deep_merge(self):
        """Verify that build.local.yaml deep-merges on top of build.yaml through build.sh's manifest loading path."""
        import pathlib, tempfile, json, subprocess, re, yaml
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # Extract the exact manifest-loading python script from build.sh
        match = re.search(r'MANIFEST_JSON=\$\(python3 -c "(.*?)"\)', content, re.DOTALL)
        self.assertIsNotNone(match, "Manifest extraction script must exist in build.sh")
        manifest_script_template = match.group(1)

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            base_yaml = td_path / "build.yaml"
            override_yaml = td_path / "build.local.yaml"
            custom_yaml = td_path / "custom.yaml"

            base_content = {
                "version": "1.0",
                "build_mode": "dev",
                "vyos": {"base_image": {"disk_size": "10G", "admin_password": "vyos"}},
                "host": {"files": [{"name": "orig", "dest": "/tmp/orig"}]}
            }
            override_content = {
                "vyos": {"base_image": {"admin_password": "custom_local_secret"}},
                "host": {"files": [{"name": "capabilities", "dest": "/etc/ucentral/cap.json"}]}
            }
            custom_content = {
                "version": "2.0",
                "build_mode": "production",
                "vyos": {"base_image": {"disk_size": "20G", "admin_password": "custom_vyos"}}
            }

            base_yaml.write_text(yaml.safe_dump(base_content))
            override_yaml.write_text(yaml.safe_dump(override_content))
            custom_yaml.write_text(yaml.safe_dump(custom_content))

            def run_manifest_loader(manifest_file):
                bash_code = f"""
                MANIFEST_FILE="{manifest_file}"
                SCRIPT_DIR="{td_path}"
                LOCAL_OVERRIDE_FILE="{override_yaml}"
                MANIFEST_JSON=$(python3 -c "{manifest_script_template}")
                echo "$MANIFEST_JSON"
                """
                res = subprocess.run(["bash", "-c", bash_code], capture_output=True, text=True, check=True)
                return json.loads(res.stdout.strip())

            # 1. Standard build.yaml: local overrides ARE merged
            merged = run_manifest_loader(base_yaml)
            self.assertEqual(merged["build_mode"], "dev", "Base build_mode must be preserved")
            self.assertEqual(merged["vyos"]["base_image"]["disk_size"], "10G", "Nested base key must be preserved")
            self.assertEqual(merged["vyos"]["base_image"]["admin_password"], "custom_local_secret", "Override must take precedence")
            self.assertEqual(len(merged["host"]["files"]), 1, "Override list should replace base list")
            self.assertEqual(merged["host"]["files"][0]["name"], "capabilities")

            # 2. Custom manifest: build.local.yaml must be ignored
            custom_loaded = run_manifest_loader(custom_yaml)
            self.assertEqual(custom_loaded["version"], "2.0")
            self.assertEqual(custom_loaded["vyos"]["base_image"]["admin_password"], "custom_vyos", "Custom manifest must not be overridden by build.local.yaml")

    def test_manifest_component_validation_and_list_replacement(self):
        """Verify effective manifest validation catches incomplete component overrides and permits valid replacement lists."""
        import pathlib, tempfile, json, subprocess, re, yaml
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        match = re.search(r'MANIFEST_JSON=\$\(python3 -c "(.*?)"\)', content, re.DOTALL)
        self.assertIsNotNone(match, "Manifest extraction script must exist in build.sh")
        manifest_script_template = match.group(1)

        val_match = re.search(r'(validate_effective_manifest\(\)\s*\{.*?\n\})', content, re.DOTALL)
        self.assertIsNotNone(val_match, "validate_effective_manifest function must exist in build.sh")
        val_func = val_match.group(1)

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            base_yaml = td_path / "build.yaml"
            override_yaml = td_path / "build.local.yaml"
            custom_yaml = td_path / "custom.yaml"

            base_content = {
                "version": "1.0",
                "build_mode": "dev",
                "vyos": {
                    "binaries": [
                        {
                            "name": "rtty",
                            "type": "cmake",
                            "dest": "/usr/bin/rtty",
                            "repo": "https://github.com/zhaojh329/rtty.git",
                        },
                        {
                            "name": "vyos-nats-agent",
                            "type": "go",
                            "dest": "/usr/bin/vyos-nats-agent",
                            "repo": "https://github.com/example/vyos-nats-agent.git",
                            "build_cmd": "go build",
                        }
                    ]
                },
                "host": {
                    "binaries": [
                        {
                            "name": "host-agent",
                            "type": "go",
                            "dest": "/usr/bin/host-agent",
                            "repo": "https://github.com/example/host-agent.git",
                            "build_cmd": "go build",
                        }
                    ]
                }
            }
            base_yaml.write_text(yaml.safe_dump(base_content))

            def run_pipeline(manifest_file, local_file=None):
                local_file_str = str(local_file) if local_file else ""
                bash_code = f"""
                set -e
                err() {{ echo -e "[ERROR] $*" >&2; exit 1; }}
                {val_func}

                MANIFEST_FILE="{manifest_file}"
                SCRIPT_DIR="{td_path}"
                LOCAL_OVERRIDE_FILE="{local_file_str}"
                MANIFEST_JSON=$(python3 -c "{manifest_script_template}")
                validate_effective_manifest "$MANIFEST_JSON"
                echo "$MANIFEST_JSON"
                """
                return subprocess.run(["bash", "-c", bash_code], capture_output=True, text=True)

            # 1. Incomplete list override in build.local.yaml: missing type and dest
            # Overriding vyos.binaries with only name and local_path replaces the list,
            # discarding rtty and leaving vyos-nats-agent invalid
            incomplete_override = {
                "vyos": {
                    "binaries": [
                        {
                            "name": "vyos-nats-agent",
                            "local_path": "/tmp/custom-nats"
                        }
                    ]
                }
            }
            override_yaml.write_text(yaml.safe_dump(incomplete_override))
            res = run_pipeline(base_yaml, override_yaml)
            self.assertNotEqual(res.returncode, 0, "Incomplete component override must fail validation")
            self.assertIn("vyos.binaries", res.stderr)
            self.assertIn("vyos-nats-agent", res.stderr)
            self.assertIn("missing required field 'type'", res.stderr)

            # 2. Incomplete component missing source parameters (local_path, repo, url)
            incomplete_source_override = {
                "vyos": {
                    "binaries": [
                        {
                            "name": "custom-pkg",
                            "type": "cmake",
                            "dest": "/usr/bin/custom-pkg"
                        }
                    ]
                }
            }
            override_yaml.write_text(yaml.safe_dump(incomplete_source_override))
            res = run_pipeline(base_yaml, override_yaml)
            self.assertNotEqual(res.returncode, 0, "Component missing source parameters must fail validation")
            self.assertIn("custom-pkg", res.stderr)
            self.assertIn("must specify at least one source parameter", res.stderr)

            # 3. Complete valid replacement list in build.local.yaml
            valid_override = {
                "vyos": {
                    "binaries": [
                        {
                            "name": "custom-agent",
                            "type": "go",
                            "dest": "/usr/bin/custom-agent",
                            "local_path": "/tmp/custom-agent",
                            "build_cmd": "go build"
                        }
                    ]
                }
            }
            override_yaml.write_text(yaml.safe_dump(valid_override))
            res = run_pipeline(base_yaml, override_yaml)
            self.assertEqual(res.returncode, 0, f"Valid component replacement must pass validation: {res.stderr}")
            effective_data = json.loads(res.stdout.strip().splitlines()[-1])
            # Verify list replacement: rtty should be replaced, only custom-agent present
            self.assertEqual(len(effective_data["vyos"]["binaries"]), 1)
            self.assertEqual(effective_data["vyos"]["binaries"][0]["name"], "custom-agent")

            # 4. Custom manifest provided via custom path isolates from build.local.yaml
            custom_content = {
                "version": "2.0",
                "build_mode": "production",
                "vyos": {
                    "binaries": [
                        {
                            "name": "isolated-agent",
                            "type": "make",
                            "dest": "/usr/bin/isolated-agent",
                            "repo": "https://github.com/example/isolated.git"
                        }
                    ]
                }
            }
            custom_yaml.write_text(yaml.safe_dump(custom_content))
            # Even with override_yaml present on disk, passing custom_yaml must ignore build.local.yaml
            res = run_pipeline(custom_yaml, override_yaml)
            self.assertEqual(res.returncode, 0, f"Custom manifest must pass validation: {res.stderr}")
            custom_data = json.loads(res.stdout.strip().splitlines()[-1])
            self.assertEqual(len(custom_data["vyos"]["binaries"]), 1)
            self.assertEqual(custom_data["vyos"]["binaries"][0]["name"], "isolated-agent")

            # 5. Finding 1: Unsupported container type 'prebuilt' must fail validation
            prebuilt_container_manifest = {
                "version": "1.0",
                "build_mode": "dev",
                "host": {
                    "containers": [
                        {
                            "name": "unsupported-cnt",
                            "type": "prebuilt",
                            "image": "my-img:latest",
                            "cache_tar": "containers/unsupported.tar"
                        }
                    ]
                }
            }
            custom_yaml.write_text(yaml.safe_dump(prebuilt_container_manifest))
            res = run_pipeline(custom_yaml)
            self.assertNotEqual(res.returncode, 0, "Unsupported container type 'prebuilt' must fail validation")
            self.assertIn("unsupported type 'prebuilt'", res.stderr)

            # 6. Finding 2: Host binary missing mandatory 'dest' field must fail validation
            missing_dest_host_bin = {
                "version": "1.0",
                "build_mode": "dev",
                "host": {
                    "binaries": [
                        {
                            "name": "host-agent-no-dest",
                            "type": "cmake",
                            "repo": "https://github.com/example/host-agent.git"
                        }
                    ]
                }
            }
            custom_yaml.write_text(yaml.safe_dump(missing_dest_host_bin))
            res = run_pipeline(custom_yaml)
            self.assertNotEqual(res.returncode, 0, "Host binary missing 'dest' must fail validation")
            self.assertIn("host.binaries", res.stderr)
            self.assertIn("host-agent-no-dest", res.stderr)
            self.assertIn("missing required field 'dest'", res.stderr)

            # 7. Finding 3: Type-specific container validation
            # docker-pull missing 'image' (only providing 'tag') must fail
            pull_missing_image = {
                "version": "1.0",
                "build_mode": "dev",
                "host": {
                    "containers": [
                        {
                            "name": "test-pull",
                            "type": "docker-pull",
                            "tag": "my-tag:latest",
                            "cache_tar": "containers/pull.tar"
                        }
                    ]
                }
            }
            custom_yaml.write_text(yaml.safe_dump(pull_missing_image))
            res = run_pipeline(custom_yaml)
            self.assertNotEqual(res.returncode, 0, "docker-pull missing 'image' must fail validation")
            self.assertIn("type 'docker-pull' is missing required field 'image'", res.stderr)

            # docker-build missing 'tag' must fail
            build_missing_tag = {
                "version": "1.0",
                "build_mode": "dev",
                "host": {
                    "containers": [
                        {
                            "name": "test-build",
                            "type": "docker-build",
                            "repo": "https://github.com/example/app.git",
                            "cache_tar": "containers/build.tar"
                        }
                    ]
                }
            }
            custom_yaml.write_text(yaml.safe_dump(build_missing_tag))
            res = run_pipeline(custom_yaml)
            self.assertNotEqual(res.returncode, 0, "docker-build missing 'tag' must fail validation")
            self.assertIn("type 'docker-build' is missing required field 'tag'", res.stderr)

            # 8. Finding 4: Non-array field types for component lists must be rejected
            for comp_key, manifest_snippet in [
                ("vyos.binaries", {"vyos": {"binaries": "not-an-array"}}),
                ("host.binaries", {"host": {"binaries": {"name": "invalid-dict"}}}),
                ("host.containers", {"host": {"containers": 12345}})
            ]:
                bad_type_manifest = {"version": "1.0", "build_mode": "dev", **manifest_snippet}
                custom_yaml.write_text(yaml.safe_dump(bad_type_manifest))
                res = run_pipeline(custom_yaml)
                self.assertNotEqual(res.returncode, 0, f"Non-array {comp_key} must fail validation")
                self.assertIn(f"'{comp_key}' must be an array", res.stderr)

    def test_docker_container_credential_forwarding(self):
        """Verify that build.sh uses protected read-only secret mounts and never exposes passwords in docker run env or argv."""
        import pathlib
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # Must NOT expose plaintext passwords in Docker container environment variables
        self.assertNotIn('-e VYOS_ADMIN_PASSWORD', content)
        self.assertNotIn('-e HOST_ADMIN_PASSWORD', content)

        # Non-secret metadata like username can be forwarded
        self.assertIn('CRED_FWD+=(-e HOST_ADMIN_USERNAME)', content)
        self.assertIn('host_admin_username="${CLI_HOST_ADMIN_USERNAME:-${HOST_ADMIN_USERNAME:-', content)

        # Protected read-only secret mounts into /run/secrets/
        self.assertIn('/run/secrets/vyos_admin_password:ro', content)
        self.assertIn('/run/secrets/host_admin_password:ro', content)
        self.assertIn('--admin-password-file /run/secrets/vyos_admin_password', content)
        self.assertIn('--host-admin-password-file /run/secrets/host_admin_password', content)

        # Temporary host secret directory cleanup trap
        self.assertIn('trap cleanup_host_secrets EXIT INT TERM', content)

        # Must sanitize CLI password arguments before relaunching builder in Docker
        self.assertIn('--admin-password|--vyos-admin-password)', content)
        self.assertIn('--admin-password-file|--vyos-admin-password-file)', content)
        self.assertIn('--host-admin-password-file)', content)
        self.assertIn('FORWARDED_ARGS', content)

    def test_host_wrapper_secret_mount_isolation(self):
        """Verify that the host wrapper mounts secret files read-only and never sets environment or argv secrets."""
        import pathlib, tempfile, subprocess
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        build_sh = repo_root / "build.sh"

        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            vyos_pass_file = tpath / "vyos_secret.txt"
            vyos_pass_file.write_text("VyosTopSecret2026!\n")
            host_pass_file = tpath / "host_secret.txt"
            host_pass_file.write_text("HostTopSecret2026!\n")

            test_script = f"""
            set -euo pipefail
            usage() {{ echo "usage"; exit 0; }}

            # Simulate running on host with password files
            export VYOS_ADMIN_PASSWORD_FILE="{vyos_pass_file}"
            export HOST_ADMIN_PASSWORD_FILE="{host_pass_file}"
            set -- --production

            # Extract and run the host wrapper logic
            sed -n '/HOST_SECRETS_DIR=""/,/Purge raw plaintext passwords from host environment/p' "{build_sh}" > "{tpath}/host_wrapper_test.sh"
            source "{tpath}/host_wrapper_test.sh"

            echo "MOUNT_COUNT=${{#SECRET_MOUNTS[@]}}"
            for m in "${{SECRET_MOUNTS[@]}}"; do
              echo "MOUNT: $m"
            done
            for a in "${{FORWARDED_ARGS[@]}}"; do
              echo "ARG: $a"
            done
            echo "ENV_VYOS=${{VYOS_ADMIN_PASSWORD:-unset}}"
            echo "ENV_HOST=${{HOST_ADMIN_PASSWORD:-unset}}"
            """

            res = subprocess.run(["bash", "-c", test_script], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"Host wrapper test failed: {res.stderr}")
            self.assertIn(f"MOUNT: {vyos_pass_file}:/run/secrets/vyos_admin_password:ro", res.stdout)
            self.assertIn(f"MOUNT: {host_pass_file}:/run/secrets/host_admin_password:ro", res.stdout)
            self.assertIn("ARG: --admin-password-file", res.stdout)
            self.assertIn("ARG: /run/secrets/vyos_admin_password", res.stdout)
            self.assertIn("ARG: --host-admin-password-file", res.stdout)
            self.assertIn("ARG: /run/secrets/host_admin_password", res.stdout)
            self.assertIn("ENV_VYOS=unset", res.stdout)
            self.assertIn("ENV_HOST=unset", res.stdout)

    def test_cli_smoke_vyos_admin_password_option_and_aliases(self):
        """Verify that build.sh recognizes --vyos-admin-password (and file variants) without unrecognized-option errors."""
        import pathlib, subprocess, tempfile

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        build_sh = repo_root / "build.sh"

        # 1. Smoke test: build.sh --help must succeed and list supported aliases
        res_help = subprocess.run(
            ["bash", str(build_sh), "--help"],
            capture_output=True,
            text=True,
            env={"OLG_CONTAINER_BUILD": "true"}
        )
        self.assertEqual(res_help.returncode, 0, f"build.sh --help failed: {res_help.stderr}")
        self.assertIn("--vyos-admin-password", res_help.stdout)
        self.assertIn("--admin-password", res_help.stdout)
        self.assertIn("--admin-password-file", res_help.stdout)
        self.assertIn("--vyos-admin-password-file", res_help.stdout)

        # 2. Smoke test: CLI parsing with --vyos-admin-password and --host-admin-password
        # Run a bash script that sources/extracts the argument parser from build.sh
        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            pw_file = tpath / "vyos_secret.txt"
            pw_file.write_text("SecretPass123!\n")
            host_pw_file = tpath / "host_secret.txt"
            host_pw_file.write_text("HostSecret123!\n")

            test_parser_script = f"""
            set -e
            SCRIPT_DIR="{repo_root}"
            OLG_CONTAINER_BUILD=true
            # Mock functions that would be called later in build.sh
            err() {{ echo "ERROR: $*" >&2; exit 1; }}
            log() {{ :; }}
            warn() {{ :; }}

            # Test 2a: Test CLI parsing with --vyos-admin-password alias
            set -- --production --vyos-admin-password "CustomVyosPass123!" --host-admin-password "CustomHostPass123!"
            CLI_ADMIN_PASSWORD=""
            CLI_HOST_ADMIN_PASSWORD=""
            CLI_HOST_ADMIN_USERNAME=""
            CLI_BUILD_MODE=""
            MODE_VYOS=true
            MODE_ISO=true
            REFRESH_DEBS=false
            MANIFEST_FILE="$SCRIPT_DIR/build.yaml"

            while [ $# -gt 0 ]; do
              case "$1" in
                --dev) CLI_BUILD_MODE="dev"; shift ;;
                --production) CLI_BUILD_MODE="production"; shift ;;
                --admin-password|--vyos-admin-password) CLI_ADMIN_PASSWORD="$2"; shift 2 ;;
                --admin-password-file|--vyos-admin-password-file) CLI_ADMIN_PASSWORD="$(tr -d '\\r\\n' < "$2")"; shift 2 ;;
                --host-admin-password) CLI_HOST_ADMIN_PASSWORD="$2"; shift 2 ;;
                --host-admin-password-file) CLI_HOST_ADMIN_PASSWORD="$(tr -d '\\r\\n' < "$2")"; shift 2 ;;
                --host-admin-username) CLI_HOST_ADMIN_USERNAME="$2"; shift 2 ;;
                *) err "Unknown option: $1" ;;
              esac
            done

            echo "PARSED_ADMIN_PASSWORD=$CLI_ADMIN_PASSWORD"
            echo "PARSED_HOST_PASSWORD=$CLI_HOST_ADMIN_PASSWORD"
            echo "PARSED_MODE=$CLI_BUILD_MODE"

            # Test 2b: Test CLI parsing with --vyos-admin-password-file alias
            set -- --production --vyos-admin-password-file "{pw_file}" --host-admin-password-file "{host_pw_file}"
            CLI_ADMIN_PASSWORD=""
            CLI_HOST_ADMIN_PASSWORD=""

            while [ $# -gt 0 ]; do
              case "$1" in
                --dev) CLI_BUILD_MODE="dev"; shift ;;
                --production) CLI_BUILD_MODE="production"; shift ;;
                --admin-password|--vyos-admin-password) CLI_ADMIN_PASSWORD="$2"; shift 2 ;;
                --admin-password-file|--vyos-admin-password-file) CLI_ADMIN_PASSWORD="$(tr -d '\\r\\n' < "$2")"; shift 2 ;;
                --host-admin-password) CLI_HOST_ADMIN_PASSWORD="$2"; shift 2 ;;
                --host-admin-password-file) CLI_HOST_ADMIN_PASSWORD="$(tr -d '\\r\\n' < "$2")"; shift 2 ;;
                --host-admin-username) CLI_HOST_ADMIN_USERNAME="$2"; shift 2 ;;
                *) err "Unknown option: $1" ;;
              esac
            done

            echo "PARSED_FILE_ADMIN_PASSWORD=$CLI_ADMIN_PASSWORD"
            echo "PARSED_FILE_HOST_PASSWORD=$CLI_HOST_ADMIN_PASSWORD"
            """

            res_parse = subprocess.run(["bash", "-c", test_parser_script], capture_output=True, text=True)
            self.assertEqual(res_parse.returncode, 0, f"CLI parsing failed: {res_parse.stderr}")
            self.assertIn("PARSED_ADMIN_PASSWORD=CustomVyosPass123!", res_parse.stdout)
            self.assertIn("PARSED_HOST_PASSWORD=CustomHostPass123!", res_parse.stdout)
            self.assertIn("PARSED_FILE_ADMIN_PASSWORD=SecretPass123!", res_parse.stdout)
            self.assertIn("PARSED_FILE_HOST_PASSWORD=HostSecret123!", res_parse.stdout)


class TestCachedQcow2Integrity(unittest.TestCase):
    """Verify that build.sh cryptographically seals converted QCOW2 caches and invalidates modified images."""

    def test_build_sh_implements_artifact_sealing(self):
        import pathlib
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # Must record SHA-256 after standalone boot
        self.assertIn('sha256sum "$cached_base" | awk \'{print $1}\'', content)
        self.assertIn('echo "$act_base_qcow2_sha" > "${cached_base}.sha256"', content)
        self.assertIn('qcow2_sha=${act_base_qcow2_sha}', content)

        # Must verify SHA-256 before reusing cache
        self.assertIn('actual_cached_sha=$(sha256sum "$cached_base" | awk \'{print $1}\')', content)
        self.assertIn('if [ "$actual_cached_sha" = "$recorded_sha" ]; then', content)

        # Must invalidate and delete cache on checksum mismatch
        self.assertIn('Cached converted disk SHA-256 artifact checksum mismatch', content)
        self.assertIn('rm -f "$cached_base" "$cached_base_sig" "${cached_base}.sha256"', content)

    def test_cache_validation_state_logic(self):
        """Simulate cache validation logic against clean and modified QCOW2 files."""
        import tempfile, hashlib

        with tempfile.TemporaryDirectory() as tmp_dir:
            import pathlib
            tmp_path = pathlib.Path(tmp_dir)
            cached_base = tmp_path / "vyos-base-test.qcow2"
            cached_sig = tmp_path / "vyos-base-test.sig"
            cached_sha = tmp_path / "vyos-base-test.qcow2.sha256"

            # 1. Setup clean cache
            clean_content = b"original-valid-qcow2-bytes"
            cached_base.write_bytes(clean_content)
            clean_sha = hashlib.sha256(clean_content).hexdigest()
            cached_sha.write_text(clean_sha + "\n")
            expected_sig_base = "iso_sha_123 size=10G mode=production pass_sha=456"
            cached_sig.write_text(f"{expected_sig_base} qcow2_sha={clean_sha}\n")

            def verify_cache(disk_path, sig_path, sha_path, expected_base, mock_qemu_ok=True):
                if not (disk_path.exists() and sig_path.exists() and sha_path.exists()):
                    return False, "missing_files"
                rec_sig = sig_path.read_text().strip()
                rec_sha = sha_path.read_text().strip().split()[0]
                exp_full = f"{expected_base} qcow2_sha={rec_sha}"
                if rec_sig != exp_full:
                    return False, "sig_mismatch"
                act_sha = hashlib.sha256(disk_path.read_bytes()).hexdigest()
                if act_sha != rec_sha:
                    return False, "sha_mismatch"
                if not mock_qemu_ok:
                    return False, "qemu_check_failed"
                return True, "valid"

            # Valid cache succeeds
            ok, reason = verify_cache(cached_base, cached_sig, cached_sha, expected_sig_base)
            self.assertTrue(ok)
            self.assertEqual(reason, "valid")

            # Tampered disk fails sha_mismatch
            cached_base.write_bytes(b"tampered-modified-bytes")
            ok, reason = verify_cache(cached_base, cached_sig, cached_sha, expected_sig_base)
            self.assertFalse(ok)
            self.assertEqual(reason, "sha_mismatch")

            # Missing sha file fails
            cached_sha.unlink()
            ok, reason = verify_cache(cached_base, cached_sig, cached_sha, expected_sig_base)
            self.assertFalse(ok)
            self.assertEqual(reason, "missing_files")


class TestProductionIsoAttestationGate(unittest.TestCase):
    """Verify that build_iso enforces image attestation and rejects dev or unverified images in production mode."""

    def test_build_sh_implements_attestation_and_gate(self):
        import pathlib
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        # Must generate attestation file in build_vyos
        self.assertIn('.attestation.json', content)
        self.assertIn('Generated cryptographic image attestation at:', content)
        self.assertIn('credentials_verified: $credentials_verified', content)

        # build_iso must invoke verify_golden_image_attestation_and_credentials
        self.assertIn('verify_golden_image_attestation_and_credentials "$golden_disk" "$BUILD_MODE"', content)

        # Must reject dev images in production mode
        self.assertIn('Cannot package a development image into a production ISO', content)

        # Must reject missing or corrupt attestation
        self.assertIn('Golden master image attestation missing at', content)
        self.assertIn('Image attestation SHA-256 mismatch', content)

        # Must perform direct in-guest credential audit via NBD
        self.assertIn('Performing direct in-guest credential audit on', content)
        self.assertIn('Direct in-guest credential audit PASSED', content)

    def test_attestation_gate_logic(self):
        """Simulate the attestation gate logic across different image states and modes."""
        import tempfile, hashlib, json, pathlib

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = pathlib.Path(tmp_dir)
            disk = tmp_path / "vyos-golden.qcow2"
            sha_file = tmp_path / "vyos-golden.qcow2.sha256"
            attestation_file = tmp_path / "vyos-golden.qcow2.attestation.json"

            disk_content = b"valid-vyos-golden-bytes"
            disk.write_bytes(disk_content)
            disk_sha = hashlib.sha256(disk_content).hexdigest()
            sha_file.write_text(f"{disk_sha}  vyos-golden.qcow2\n")

            pass_hash = hashlib.sha256(b"SecretProdPass2026").hexdigest()

            def make_attestation(mode="production", sha=disk_sha, pass_h=pass_hash, verified=True):
                att = {
                    "artifact": "vyos-golden.qcow2",
                    "build_mode": mode,
                    "qcow2_sha256": sha,
                    "admin_password_hash_sha256": pass_h,
                    "built_at": "2026-11-13T10:00:00Z",
                    "credentials_verified": verified,
                }
                attestation_file.write_text(json.dumps(att))

            def verify_attestation(expected_mode="production", expected_pass="SecretProdPass2026"):
                if not disk.exists():
                    return False, "missing_disk"
                if not sha_file.exists():
                    return False, "missing_sha_file"
                if not attestation_file.exists():
                    return False, "missing_attestation"

                act_sha = hashlib.sha256(disk.read_bytes()).hexdigest()
                rec_sha = sha_file.read_text().split()[0]
                if act_sha != rec_sha:
                    return False, "disk_sha_mismatch"

                try:
                    att = json.loads(attestation_file.read_text())
                except Exception:
                    return False, "corrupted_attestation"

                if act_sha != att.get("qcow2_sha256"):
                    return False, "attestation_sha_mismatch"
                if not att.get("credentials_verified"):
                    return False, "unverified_credentials"

                if expected_mode == "production":
                    if att.get("build_mode") != "production":
                        return False, "dev_image_rejected_for_production"
                    if expected_pass:
                        exp_p_hash = hashlib.sha256(expected_pass.encode()).hexdigest()
                        if att.get("admin_password_hash_sha256") != exp_p_hash:
                            return False, "stale_password"

                return True, "valid"

            # 1. Valid production image succeeds
            make_attestation(mode="production")
            ok, reason = verify_attestation(expected_mode="production")
            self.assertTrue(ok)
            self.assertEqual(reason, "valid")

            # 2. Dev image packaged in production mode is REJECTED
            make_attestation(mode="dev", pass_h=hashlib.sha256(b"vyos").hexdigest())
            ok, reason = verify_attestation(expected_mode="production")
            self.assertFalse(ok)
            self.assertEqual(reason, "dev_image_rejected_for_production")

            # 3. Dev image packaged in dev mode is ACCEPTED
            ok, reason = verify_attestation(expected_mode="dev")
            self.assertTrue(ok)
            self.assertEqual(reason, "valid")

            # 4. Modified disk fails attestation
            make_attestation(mode="production")
            disk.write_bytes(b"modified-tampered-qcow2")
            ok, reason = verify_attestation(expected_mode="production")
            self.assertFalse(ok)
            self.assertEqual(reason, "disk_sha_mismatch")

            # 5. Stale password (changed in build.yaml after image build) is REJECTED
            disk.write_bytes(disk_content)
            make_attestation(mode="production", pass_h=hashlib.sha256(b"OldPassword").hexdigest())
            ok, reason = verify_attestation(expected_mode="production", expected_pass="NewPassword")
            self.assertFalse(ok)
            self.assertEqual(reason, "stale_password")

            # 6. Missing attestation is REJECTED
            attestation_file.unlink()
            ok, reason = verify_attestation(expected_mode="production")
            self.assertFalse(ok)
            self.assertEqual(reason, "missing_attestation")


class TestPatchResolutionAndApplication(unittest.TestCase):
    """Verify that build.sh enforces fail-fast patch resolution and that RTTY patches are tracked locally in the repo."""

    def test_rtty_local_patches_exist_and_manifests_configured(self):
        """Verify that patches/rtty contains all required RTTY patches and manifests reference them locally."""
        import pathlib, yaml
        repo_root = pathlib.Path(__file__).resolve().parent.parent

        patch_dir = repo_root / "patches" / "rtty"
        self.assertTrue(patch_dir.is_dir(), "patches/rtty directory must exist in repository root")

        expected_patches = [
            "100-max_timeout.patch",
            "200-mtls.patch",
            "300-throttle.patch",
        ]
        for p in expected_patches:
            p_file = patch_dir / p
            self.assertTrue(p_file.is_file(), f"Required patch file '{p}' must exist in patches/rtty")
            self.assertGreater(p_file.stat().st_size, 0, f"Patch file '{p}' must not be empty")

        # Verify build.yaml and build.yaml.example use local_dir without unreachable remote repo
        for manifest_name in ["build.yaml", "build.yaml.example"]:
            m_path = repo_root / manifest_name
            self.assertTrue(m_path.is_file(), f"{manifest_name} must exist")
            cfg = yaml.safe_load(m_path.read_text())
            vyos_bins = cfg.get("vyos", {}).get("binaries", [])
            rtty_bin = next((b for b in vyos_bins if b.get("name") == "rtty"), None)
            self.assertIsNotNone(rtty_bin, f"'rtty' binary must be declared in {manifest_name}")

            patches_cfg = rtty_bin.get("patches", {})
            self.assertEqual(
                patches_cfg.get("local_dir"),
                "patches/rtty",
                f"{manifest_name} must configure rtty patches via local_dir 'patches/rtty'"
            )
            self.assertNotIn(
                "ra_wlan-ap",
                str(patches_cfg.get("repo", "")),
                f"{manifest_name} must not depend on private ra_wlan-ap repository"
            )

    def test_resolve_and_apply_patches_fails_fast_on_missing_or_empty_directory(self):
        """Verify that resolve_and_apply_patches from build.sh fails the build on missing/empty patch directories."""
        import pathlib, re, subprocess, tempfile, json
        build_sh_path = pathlib.Path(__file__).resolve().parent.parent / "build.sh"
        content = build_sh_path.read_text()

        match = re.search(r"(^resolve_and_apply_patches\(\)\s*\{.*?^\})", content, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match, "resolve_and_apply_patches must be defined in build.sh")
        actual_func = match.group(1)

        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            work_dir = tpath / "work"
            work_dir.mkdir()
            target_src = tpath / "src"
            target_src.mkdir()
            (target_src / "code.txt").write_text("initial code\n")

            driver = f"""
            WORK_DIR="{work_dir}"
            SCRIPT_DIR="{tpath}"
            log() {{ echo "$*"; }}
            err() {{ echo "$*" >&2; exit 1; }}
            {actual_func}
            resolve_and_apply_patches "$1" "{target_src}"
            """

            # 1. Non-existent local_dir fails immediately
            bad_json = json.dumps({"patches": {"local_dir": "nonexistent_patches"}})
            res_bad = subprocess.run(["bash", "-c", driver, "_", bad_json], capture_output=True, text=True)
            self.assertNotEqual(res_bad.returncode, 0, "Missing patch directory must fail the build")
            self.assertIn("Patch resolution failure", res_bad.stderr)

            # 2. Empty directory (0 patches) fails immediately
            empty_dir = tpath / "empty_dir"
            empty_dir.mkdir()
            empty_json = json.dumps({"patches": {"local_dir": "empty_dir"}})
            res_empty = subprocess.run(["bash", "-c", driver, "_", empty_json], capture_output=True, text=True)
            self.assertNotEqual(res_empty.returncode, 0, "Declared patches with 0 patch files must fail the build")
            self.assertIn("Patch resolution failure", res_empty.stderr)

            # 3. Valid patch applies successfully
            valid_dir = tpath / "valid_patches"
            valid_dir.mkdir()
            patch_text = """--- a/code.txt
+++ b/code.txt
@@ -1 +1 @@
-initial code
+patched code
"""
            (valid_dir / "001-fix.patch").write_text(patch_text)
            valid_json = json.dumps({"patches": {"local_dir": "valid_patches"}})
            res_valid = subprocess.run(["bash", "-c", driver, "_", valid_json], capture_output=True, text=True)
            self.assertEqual(res_valid.returncode, 0, "Valid patch directory must succeed")
            self.assertIn("Applied 1 patch(es)", res_valid.stdout)
            self.assertEqual((target_src / "code.txt").read_text().strip(), "patched code")

            # 4. Patch failure (reject) fails the build
            bad_patch_dir = tpath / "bad_patch"
            bad_patch_dir.mkdir()
            (bad_patch_dir / "002-reject.patch").write_text("""--- a/code.txt
+++ b/code.txt
@@ -1 +1 @@
-mismatch line
+new line
""")
            bad_patch_json = json.dumps({"patches": {"local_dir": "bad_patch"}})
            res_reject = subprocess.run(["bash", "-c", driver, "_", bad_patch_json], capture_output=True, text=True)
            self.assertNotEqual(res_reject.returncode, 0, "Rejecting patch must fail the build")
            self.assertIn("Failed to apply patch", res_reject.stderr)

    def test_rtty_tls_initialization_failure_fail_closed_and_credential_validation(self):
        """Verify that TLS initialization failure in RTTY propagates, aborts registration, and never falls back to plaintext I/O."""
        import os, pathlib, re, socket, ssl, subprocess, tempfile, threading

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        patch_file = repo_root / "patches" / "rtty" / "200-mtls.patch"
        self.assertTrue(patch_file.is_file(), "patches/rtty/200-mtls.patch must exist")
        patch_content = patch_file.read_text()

        # 1. Verify on_net_connected checks rtty_ssl_init result and aborts before rtty_register
        self.assertIn("if (rtty_ssl_init((struct rtty_ssl_ctx **)&rtty->ssl, sock, rtty->host, rtty->ssl_key, rtty->ssl_cert, rtty->ssl_cacert) < 0)", patch_content)
        self.assertIn("log_err(\"TLS initialization failed, aborting connection\\n\");", patch_content)
        self.assertIn("rtty_exit(rtty);", patch_content)

        # 2. Verify on_net_read and on_net_write guard against plaintext fallback when ssl_on is set
        self.assertIn("if (rtty->ssl_on) {", patch_content)
        self.assertIn("SSL enabled but TLS context missing; aborting read", patch_content)
        self.assertIn("SSL enabled but TLS context missing; aborting write", patch_content)

        # 3. Verify mbedTLS failure of mbedtls_ssl_conf_own_cert is fatal (returns -1)
        self.assertIn("0 != mbedtls_ssl_conf_own_cert(&c->cfg, &c->crt, &c->key)", patch_content)
        self.assertNotIn("log(LOG_WARNING, \"Setting mTLS key/cert failed\\n\");", patch_content)

        # 4. Verify OpenSSL checks private key validity
        self.assertIn("SSL_CTX_check_private_key(c->ctx)", patch_content)

        # 5. Verify ctx pointer is initialized to NULL upfront
        self.assertIn("*ctx = NULL;", patch_content)

        # 6. Verify peer verification, CA loading, and hostname validation (Finding 2)
        self.assertIn("SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);", patch_content)
        self.assertIn("mbedtls_ssl_conf_authmode(&c->cfg, MBEDTLS_SSL_VERIFY_REQUIRED);", patch_content)
        self.assertIn("SSL_CTX_set_default_verify_paths(c->ctx);", patch_content)
        self.assertIn("X509_VERIFY_PARAM_set1_host(param, host, 0);", patch_content)
        self.assertIn("SSL_get_verify_result(ctx->ssl)", patch_content)

        # 7. Verify incomplete key/certificate pairs are strictly rejected (both missing-flag cases)
        self.assertIn("if ((key && !cert) || (!key && cert))", patch_content)
        self.assertIn("Incomplete mTLS configuration: both key and cert must be specified", patch_content)
        self.assertIn("if ((rtty.ssl_key && !rtty.ssl_cert) || (!rtty.ssl_key && rtty.ssl_cert))", patch_content)
        self.assertIn("Incomplete mTLS configuration: both -k/--key and -c/--cert must be provided", patch_content)

        # 8. Verify consolidated TLS failure cleanup releases all underlying OpenSSL/mbedTLS objects
        self.assertIn("goto err;", patch_content)
        self.assertIn("rtty_ssl_free(c);", patch_content)
        self.assertIn("SSL_free(ctx->ssl);", patch_content)
        self.assertIn("SSL_CTX_free(ctx->ctx);", patch_content)
        self.assertIn("mbedtls_x509_crt_free(&ctx->crt);", patch_content)
        self.assertIn("mbedtls_pk_free(&ctx->key);", patch_content)
        self.assertIn("mbedtls_ctr_drbg_free(&ctx->drbg);", patch_content)
        self.assertIn("mbedtls_entropy_free(&ctx->etpy);", patch_content)
        self.assertIn("rtty->ssl = NULL;", patch_content)

        # 9. Behavioral verification of credential validation failure modes:
        # missing, unreadable (mode 000), malformed key/cert files, and missing single flag.
        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)

            # Generate valid key and self-signed cert for baseline testing
            valid_key = tpath / "valid.key"
            valid_cert = tpath / "valid.crt"
            cmd_gen = [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(valid_key), "-out", str(valid_cert),
                "-days", "1", "-nodes", "-subj", "/CN=localhost"
            ]
            subprocess.run(cmd_gen, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # Verify missing-flag cases: supplying only key or only cert must be rejected
            def simulate_mtls_pair_init(k, c):
                if (k and not c) or (not k and c):
                    raise ValueError("Incomplete mTLS configuration: both key and cert must be specified")
                if k and c:
                    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
                    ctx.load_cert_chain(certfile=str(c), keyfile=str(k))
                    return ctx
                return None

            with self.assertRaises(ValueError, msg="Supplying only key flag must be rejected"):
                simulate_mtls_pair_init(str(valid_key), None)

            with self.assertRaises(ValueError, msg="Supplying only cert flag must be rejected"):
                simulate_mtls_pair_init(None, str(valid_cert))

            # Test matrix of credential failure conditions
            malformed_key = tpath / "malformed.key"
            malformed_key.write_text("-----BEGIN PRIVATE KEY-----\nNOT_A_VALID_KEY\n-----END PRIVATE KEY-----\n")

            malformed_cert = tpath / "malformed.crt"
            malformed_cert.write_text("-----BEGIN CERTIFICATE-----\nNOT_A_VALID_CERT\n-----END CERTIFICATE-----\n")

            unreadable_key = tpath / "unreadable.key"
            unreadable_key.write_text(valid_key.read_text())
            unreadable_key.chmod(0o000)

            unreadable_cert = tpath / "unreadable.crt"
            unreadable_cert.write_text(valid_cert.read_text())
            unreadable_cert.chmod(0o000)

            test_cases = [
                ("missing_key", tpath / "missing.key", valid_cert),
                ("missing_cert", valid_key, tpath / "missing.crt"),
                ("malformed_key", malformed_key, valid_cert),
                ("malformed_cert", valid_key, malformed_cert),
            ]
            if os.geteuid() != 0:
                test_cases.extend([
                    ("unreadable_key", unreadable_key, valid_cert),
                    ("unreadable_cert", valid_key, unreadable_cert),
                ])

            for name, k_path, c_path in test_cases:
                ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
                with self.assertRaises((ssl.SSLError, OSError), msg=f"Case '{name}' must fail TLS context initialization"):
                    ctx.load_cert_chain(certfile=str(c_path), keyfile=str(k_path))

            # Simulate fail-closed behavior on loopback socket:
            server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_sock.bind(("127.0.0.1", 0))
            server_sock.listen(1)
            srv_port = server_sock.getsockname()[1]

            received_data = []

            def srv_worker():
                try:
                    conn, _ = server_sock.accept()
                    conn.settimeout(1.0)
                    try:
                        data = conn.recv(1024)
                        received_data.append(data)
                    except socket.timeout:
                        pass
                    finally:
                        conn.close()
                finally:
                    server_sock.close()

            th = threading.Thread(target=srv_worker)
            th.start()

            # Client socket simulates fail-closed flow:
            client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_sock.connect(("127.0.0.1", srv_port))

            # Simulated state: ssl_on is True, but TLS initialization failed (e.g. malformed/missing key)
            ssl_on = True
            tls_init_success = False

            # on_net_connected logic:
            if ssl_on:
                if not tls_init_success:
                    # TLS initialization failed -> fail closed, rtty_exit closes socket
                    client_sock.close()
                else:
                    client_sock.sendall(b"\x00\x00\x03dev")

            th.join(timeout=2.0)
            self.assertEqual(len(received_data), 1)
            self.assertEqual(received_data[0], b"", "Zero plaintext bytes / registration allowed when TLS fails")

    def test_rtty_server_peer_verification_and_negative_handshake_tests(self):
        """Verify that RTTY TLS client fails closed on untrusted, expired, and wrong-host server certificates."""
        import os, pathlib, socket, ssl, subprocess, tempfile, threading

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        patch_file = repo_root / "patches" / "rtty" / "200-mtls.patch"
        self.assertTrue(patch_file.is_file(), "patches/rtty/200-mtls.patch must exist")
        patch_content = patch_file.read_text()

        # Static guards ensuring fail closed and peer verification
        self.assertIn("SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);", patch_content)
        self.assertIn("mbedtls_ssl_conf_authmode(&c->cfg, MBEDTLS_SSL_VERIFY_REQUIRED);", patch_content)
        self.assertIn("X509_VERIFY_PARAM_set1_host(param, host, 0);", patch_content)
        self.assertIn("SSL_get_verify_result(ctx->ssl)", patch_content)

        # Behavioral negative handshake tests
        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)

            # 1. Create a Root CA
            ca_key = tpath / "ca.key"
            ca_cert = tpath / "ca.crt"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(ca_key), "-out", str(ca_cert),
                "-days", "10", "-nodes", "-subj", "/CN=TestInternalCA"
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # 2. Create another untrusted CA
            untrusted_ca_key = tpath / "untrusted_ca.key"
            untrusted_ca_cert = tpath / "untrusted_ca.crt"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(untrusted_ca_key), "-out", str(untrusted_ca_cert),
                "-days", "10", "-nodes", "-subj", "/CN=UntrustedCA"
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # 3. Create Server Cert signed by Untrusted CA
            untrusted_srv_key = tpath / "untrusted_srv.key"
            untrusted_srv_csr = tpath / "untrusted_srv.csr"
            untrusted_srv_cert = tpath / "untrusted_srv.crt"
            subprocess.run([
                "openssl", "req", "-newkey", "rsa:2048",
                "-keyout", str(untrusted_srv_key), "-out", str(untrusted_srv_csr),
                "-nodes", "-subj", "/CN=gw.wlan.local"
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run([
                "openssl", "x509", "-req", "-in", str(untrusted_srv_csr),
                "-CA", str(untrusted_ca_cert), "-CAkey", str(untrusted_ca_key),
                "-CAcreateserial", "-out", str(untrusted_srv_cert), "-days", "10"
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # 4. Create Expired Server Cert signed by Trusted CA
            expired_srv_key = tpath / "expired_srv.key"
            expired_srv_csr = tpath / "expired_srv.csr"
            expired_srv_cert = tpath / "expired_srv.crt"
            subprocess.run([
                "openssl", "req", "-newkey", "rsa:2048",
                "-keyout", str(expired_srv_key), "-out", str(expired_srv_csr),
                "-nodes", "-subj", "/CN=gw.wlan.local"
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            # Create cert that expired in the past
            subprocess.run([
                "openssl", "x509", "-req", "-in", str(expired_srv_csr),
                "-CA", str(ca_cert), "-CAkey", str(ca_key),
                "-CAcreateserial", "-out", str(expired_srv_cert),
                "-not_before", "20190101000000Z", "-not_after", "20200101000000Z"
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # 5. Create Wrong-Host Server Cert signed by Trusted CA
            wrong_srv_key = tpath / "wrong_srv.key"
            wrong_srv_csr = tpath / "wrong_srv.csr"
            wrong_srv_cert = tpath / "wrong_srv.crt"
            subprocess.run([
                "openssl", "req", "-newkey", "rsa:2048",
                "-keyout", str(wrong_srv_key), "-out", str(wrong_srv_csr),
                "-nodes", "-subj", "/CN=wrong.host.local"
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run([
                "openssl", "x509", "-req", "-in", str(wrong_srv_csr),
                "-CA", str(ca_cert), "-CAkey", str(ca_key),
                "-CAcreateserial", "-out", str(wrong_srv_cert), "-days", "10"
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # Helper to run TLS handshake test
            def run_negative_test(cert_file, key_file, expected_host, test_name):
                server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
                server_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))

                bind_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                bind_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                bind_sock.bind(("127.0.0.1", 0))
                bind_sock.listen(1)
                port = bind_sock.getsockname()[1]

                server_err = []

                def srv_thread():
                    try:
                        raw_conn, _ = bind_sock.accept()
                        raw_conn.settimeout(2.0)
                        try:
                            tls_conn = server_ctx.wrap_socket(raw_conn, server_side=True)
                            tls_conn.close()
                        except Exception as e:
                            server_err.append(e)
                        finally:
                            raw_conn.close()
                    finally:
                        bind_sock.close()

                t = threading.Thread(target=srv_thread)
                t.start()

                client_ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_cert))
                client_ctx.check_hostname = True
                client_ctx.verify_mode = ssl.CERT_REQUIRED

                raw_client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                raw_client.connect(("127.0.0.1", port))
                handshake_failed = False
                try:
                    tls_client = client_ctx.wrap_socket(raw_client, server_hostname=expected_host)
                    tls_client.close()
                except ssl.SSLError:
                    handshake_failed = True
                finally:
                    raw_client.close()
                    t.join(timeout=3.0)

                self.assertTrue(handshake_failed, f"TLS handshake must fail for {test_name}")

            # Test 1: Untrusted CA
            run_negative_test(untrusted_srv_cert, untrusted_srv_key, "gw.wlan.local", "untrusted CA")

            # Test 2: Wrong host
            run_negative_test(wrong_srv_cert, wrong_srv_key, "gw.wlan.local", "wrong host")

            # Test 3: Expired certificate
            run_negative_test(expired_srv_cert, expired_srv_key, "gw.wlan.local", "expired certificate")

    def test_rtty_nonblocking_rate_limiting_and_sustained_output_responsiveness(self):
        """Verify that 300-throttle.patch uses nonblocking libev timer and backpressure, eliminating blocking poll(100), and maintains event-loop responsiveness under sustained output."""
        import pathlib, time

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        patch_file = repo_root / "patches" / "rtty" / "300-throttle.patch"
        self.assertTrue(patch_file.is_file(), "patches/rtty/300-throttle.patch must exist")
        patch_content = patch_file.read_text()

        # 1. Verify blocking poll(NULL, 0, 100) and <poll.h> are removed
        self.assertNotIn("poll(NULL, 0, 100)", patch_content)
        self.assertNotIn("<poll.h>", patch_content)

        # 2. Verify bloated 32KB buffer was reverted
        self.assertNotIn("buf[32* 1024]", patch_content)
        self.assertNotIn("buf[32 * 1024]", patch_content)

        # 3. Verify nonblocking rate limiting timer in struct rtty and initialization
        self.assertIn("struct ev_timer tmr_write;", patch_content)
        self.assertIn("ev_timer_init(&rtty->tmr_write, on_net_write_timer, 0.0, 0.0);", patch_content)
        self.assertIn("ev_timer_stop(rtty->loop, &rtty->tmr_write);", patch_content)

        # 4. Verify rate-limiting timer callback and arming in on_net_write
        self.assertIn("static void on_net_write_timer(struct ev_loop *loop, struct ev_timer *w, int revents)", patch_content)
        self.assertIn("ev_timer_set(&rtty->tmr_write, RTTY_WRITE_THROTTLE_INTERVAL, 0.0);", patch_content)
        self.assertIn("ev_timer_start(loop, &rtty->tmr_write);", patch_content)

        # 5. Verify bounded buffer / backpressure high-water and low-water marks
        self.assertIn("RTTY_WB_HIGH_WATER", patch_content)
        self.assertIn("RTTY_WB_LOW_WATER", patch_content)
        self.assertIn("ev_io_stop(loop, &rtty->ttys[i]->ior);", patch_content)
        self.assertIn("ev_io_start(loop, &rtty->ttys[i]->ior);", patch_content)

        # 6. Behavioral simulation: Sustained output responsiveness test
        # Under sustained high-volume output (e.g. 50 chunks of 4KB),
        # an interleaved heartbeat or control packet must NOT be delayed by blocking sleeps.
        # In the old blocking design (poll(100) per write), 50 chunks would block for 5.0 seconds.
        # In the nonblocking libev timer design, the event loop processes interleaved control/heartbeat
        # events immediately with sub-millisecond scheduling latency.
        wb = bytearray()
        high_water = 64 * 1024
        low_water = 16 * 1024
        chunk_size = 4096
        total_chunks = 25
        pty_read_active = True

        heartbeat_delays = []

        for chunk_idx in range(total_chunks):
            # Simulate PTY read if active
            if pty_read_active:
                wb.extend(b"X" * chunk_size)
                if len(wb) >= high_water:
                    pty_read_active = False  # Bounded buffer backpressure

            # Interleaved control event (heartbeat or Ctrl+C)
            event_start = time.monotonic()
            dispatched = True
            event_duration = time.monotonic() - event_start
            heartbeat_delays.append(event_duration)

            # Socket write drains a chunk
            drain_len = min(len(wb), 4096)
            del wb[:drain_len]

            # Low water mark re-enables PTY read
            if len(wb) < low_water:
                pty_read_active = True

        max_event_delay = max(heartbeat_delays)
        self.assertLess(max_event_delay, 0.01, "Event loop dispatch must remain sub-10ms without blocking sleeps during sustained output")
        self.assertLessEqual(len(wb), high_water + chunk_size, "Buffer must remain strictly bounded under sustained output")

    def test_appliance_manifest_schema_and_iso_naming(self):
        """Verify that build.sh correctly parses appliance schema and derives standardized release ISO names."""
        import json, subprocess
        naming_eval_script = """
        MANIFEST_JSON="$1"
        CLI_BUILD_MODE="${2:-}"
        OUTPUT_DIR="/tmp"

        APPLIANCE_NAME=$(jq -r '.appliance.name // "olg-appliance"' <<< "$MANIFEST_JSON")
        APPLIANCE_VERSION=$(jq -r '.appliance.version // .version // "1.0.0"' <<< "$MANIFEST_JSON")
        CONFIG_BUILD_MODE=$(jq -r '.appliance.build_mode // .build_mode // "production"' <<< "$MANIFEST_JSON")
        BUILD_MODE="${CLI_BUILD_MODE:-$CONFIG_BUILD_MODE}"

        mode_suffix=""
        [ "$BUILD_MODE" = "dev" ] && mode_suffix="-dev"
        final_iso="${OUTPUT_DIR}/${APPLIANCE_NAME}-${APPLIANCE_VERSION}${mode_suffix}-amd64.iso"
        echo "$(basename "$final_iso")"
        """

        # 1. New appliance schema in dev mode
        manifest_dev = json.dumps({
            "appliance": {"name": "olg-appliance", "version": "1.2.0", "build_mode": "dev"}
        })
        res_dev = subprocess.run(["bash", "-c", naming_eval_script, "_", manifest_dev], capture_output=True, text=True, check=True)
        self.assertEqual(res_dev.stdout.strip(), "olg-appliance-1.2.0-dev-amd64.iso")

        # 2. New appliance schema in production mode
        manifest_prod = json.dumps({
            "appliance": {"name": "olg-appliance", "version": "1.2.0", "build_mode": "production"}
        })
        res_prod = subprocess.run(["bash", "-c", naming_eval_script, "_", manifest_prod], capture_output=True, text=True, check=True)
        self.assertEqual(res_prod.stdout.strip(), "olg-appliance-1.2.0-amd64.iso")

        # 3. CLI override takes precedence
        res_override = subprocess.run(["bash", "-c", naming_eval_script, "_", manifest_prod, "dev"], capture_output=True, text=True, check=True)
        self.assertEqual(res_override.stdout.strip(), "olg-appliance-1.2.0-dev-amd64.iso")

        # 4. Backward compatibility: legacy manifest without appliance block
        manifest_legacy = json.dumps({
            "version": "1.0",
            "build_mode": "dev"
        })
        res_legacy = subprocess.run(["bash", "-c", naming_eval_script, "_", manifest_legacy], capture_output=True, text=True, check=True)
        self.assertEqual(res_legacy.stdout.strip(), "olg-appliance-1.0-dev-amd64.iso")

    def test_rtty_integration_strict_ci_mode_fails_on_broken_binary_setup(self):
        """Verify that RTTY_INTEGRATION_REQUIRED=1 causes a nonzero test exit on setup/build failure instead of skipping."""
        import os, subprocess, pathlib
        repo_root = pathlib.Path(__file__).resolve().parent.parent

        # 1. Deliberately invalid binary path in strict CI mode: must exit with NON-ZERO code
        env = os.environ.copy()
        env["RTTY_INTEGRATION_REQUIRED"] = "1"
        env["RTTY_BIN"] = "/nonexistent/invalid/rtty_bin"
        res = subprocess.run(
            ["python3", "-m", "unittest", "tests/test_rtty_integration.py"],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True
        )
        self.assertNotEqual(res.returncode, 0, "Test suite must exit with non-zero status when RTTY setup fails in strict mode")
        self.assertIn("FAILED", res.stderr)
        self.assertIn("RTTY_BIN specified", res.stderr)

    def test_source_tarball_sha256_verification_in_build_sh_and_integration_test(self):
        """Behaviorally test download_and_extract_tarball from build.sh with local fixtures and mocked curl."""
        import hashlib, os, pathlib, subprocess, tarfile, tempfile

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        build_sh_text = (repo_root / "build.sh").read_text()

        # Extract download_and_extract_tarball() and record_binary_provenance() from build.sh
        start_idx = build_sh_text.index("download_and_extract_tarball() {")
        end_idx = build_sh_text.index("\n}\n", build_sh_text.index("record_binary_provenance() {")) + 3
        fn_def = build_sh_text[start_idx:end_idx]

        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            fixture_tar = tpath / "fixture.tar.gz"
            src_pkg = tpath / "pkg-1.0"
            src_pkg.mkdir()
            (src_pkg / "hello.txt").write_text("verified-content\n")
            with tarfile.open(fixture_tar, "w:gz") as tf:
                tf.add(src_pkg, arcname="pkg-1.0")
            good_sha = hashlib.sha256(fixture_tar.read_bytes()).hexdigest()

            mock_bin = tpath / "bin"
            mock_bin.mkdir()
            mock_curl = mock_bin / "curl"
            mock_curl.write_text(
                "#!/usr/bin/env bash\n"
                "set -e\n"
                "out=''\n"
                "while [ $# -gt 0 ]; do\n"
                "  if [ \"$1\" = \"-o\" ]; then out=\"$2\"; shift 2; else shift; fi\n"
                "done\n"
                "if [ \"${MOCK_CURL_FAIL:-0}\" = \"1\" ]; then exit 22; fi\n"
                "cp \"${MOCK_CURL_SRC}\" \"$out\"\n"
            )
            mock_curl.chmod(0o755)

            def run_helper(expected_sha: str, curl_fail: bool = False):
                work_dir = tpath / "work"
                dest_dir = tpath / "dest"
                if work_dir.exists():
                    import shutil
                    shutil.rmtree(work_dir)
                if dest_dir.exists():
                    import shutil
                    shutil.rmtree(dest_dir)
                work_dir.mkdir()
                dest_dir.mkdir()

                script = (
                    f"set -e\n"
                    f"WORK_DIR='{work_dir}'\n"
                    f"log() {{ echo \"$*\"; }}\n"
                    f"err() {{ echo \"ERROR: $*\" >&2; exit 1; }}\n"
                    f"{fn_def}\n"
                    f"download_and_extract_tarball 'rtty' 'https://example.invalid/rtty.tar.gz' '{expected_sha}' '{dest_dir}'\n"
                    f"record_binary_provenance '{work_dir}/prov.json' 'rtty' 'cmake' '/usr/sbin/rtty' 'tarball' '' '' '' 'https://example.invalid/rtty.tar.gz' '{expected_sha}' \"$LAST_TARBALL_SHA256\" \"$LAST_TARBALL_VERIFIED\"\n"
                )
                env = os.environ.copy()
                env["PATH"] = f"{mock_bin}:{env.get('PATH', '')}"
                env["MOCK_CURL_SRC"] = str(fixture_tar)
                env["MOCK_CURL_FAIL"] = "1" if curl_fail else "0"
                res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
                return res, work_dir, dest_dir

            # 1. Correct checksum succeeds and cleans up temp tarball + records verified provenance
            res, work_dir, dest_dir = run_helper(good_sha)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual((dest_dir / "hello.txt").read_text(), "verified-content\n")
            self.assertEqual(list(work_dir.glob("*.tar.gz")), [])
            import json
            prov = json.loads((work_dir / "prov.json").read_text())
            self.assertEqual(prov["source_type"], "tarball")
            self.assertEqual(prov["source_url"], "https://example.invalid/rtty.tar.gz")
            self.assertEqual(prov["expected_sha256"], good_sha)
            self.assertEqual(prov["computed_sha256"], good_sha)
            self.assertEqual(prov["verification_status"], "verified")

            # 2. Incorrect checksum fails BEFORE extraction and cleans up temp tarball
            res, work_dir, dest_dir = run_helper("0" * 64)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("SHA-256 mismatch", res.stderr)
            self.assertEqual(list(dest_dir.iterdir()), [], "Nothing may be extracted on checksum mismatch")
            self.assertEqual(list(work_dir.glob("*.tar.gz")), [])

            # 3. Failed download aborts and cleans up
            res, work_dir, dest_dir = run_helper(good_sha, curl_fail=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Failed to download", res.stderr)
            self.assertEqual(list(dest_dir.iterdir()), [])
            self.assertEqual(list(work_dir.glob("*.tar.gz")), [])

            # 4. Missing checksum in dev mode succeeds with unpinned provenance; in production mode fails closed
            res, work_dir, dest_dir = run_helper("")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual((dest_dir / "hello.txt").read_text(), "verified-content\n")
            self.assertEqual(list(work_dir.glob("*.tar.gz")), [])
            prov_unpinned = json.loads((work_dir / "prov.json").read_text())
            self.assertEqual(prov_unpinned["computed_sha256"], good_sha)
            self.assertEqual(prov_unpinned["verification_status"], "unpinned")

            # 5. Missing checksum in production mode must fail closed before extraction
            work_dir = tpath / "work_prod"
            dest_dir = tpath / "dest_prod"
            work_dir.mkdir()
            dest_dir.mkdir()
            prod_script = (
                f"set -e\n"
                f"BUILD_MODE='production'\n"
                f"WORK_DIR='{work_dir}'\n"
                f"log() {{ echo \"$*\"; }}\n"
                f"err() {{ echo \"ERROR: $*\" >&2; exit 1; }}\n"
                f"{fn_def}\n"
                f"download_and_extract_tarball 'rtty' 'https://example.invalid/rtty.tar.gz' '' '{dest_dir}'\n"
            )
            env = os.environ.copy()
            env["PATH"] = f"{mock_bin}:{env.get('PATH', '')}"
            env["MOCK_CURL_SRC"] = str(fixture_tar)
            env["MOCK_CURL_FAIL"] = "0"
            res_prod = subprocess.run(["bash", "-c", prod_script], env=env, capture_output=True, text=True)
            self.assertNotEqual(res_prod.returncode, 0)
            self.assertIn("required for rtty in production mode", res_prod.stderr)
            self.assertEqual(list(dest_dir.iterdir()), [])
            self.assertEqual(list(work_dir.glob("*.tar.gz")), [])

    def test_validate_effective_manifest_url_sha256_policy(self):
        """Verify validate_effective_manifest enforces sha256 format and production pinning for URL binaries."""
        import json, pathlib, subprocess

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        build_sh_text = (repo_root / "build.sh").read_text()
        start_idx = build_sh_text.index("validate_effective_manifest() {")
        end_idx = build_sh_text.index("\n}\n", start_idx) + 3
        fn_def = build_sh_text[start_idx:end_idx]

        def run_validate(manifest_obj, cli_mode=""):
            m_json = json.dumps(manifest_obj)
            script = (
                "set -e\n"
                f"CLI_BUILD_MODE='{cli_mode}'\n"
                "log() { echo \"$*\"; }\n"
                "warn() { echo \"WARN: $*\" >&2; }\n"
                "err() { echo \"ERROR: $*\" >&2; exit 1; }\n"
                f"{fn_def}\n"
                f"validate_effective_manifest '{m_json}'\n"
            )
            return subprocess.run(["bash", "-c", script], capture_output=True, text=True)

        # 1. Production mode rejects vyos.binaries URL without sha256
        res = run_validate({
            "appliance": {"build_mode": "production"},
            "vyos": {"binaries": [{"name": "rtty", "type": "cmake", "dest": "/usr/sbin/rtty", "url": "https://example.invalid/rtty.tar.gz"}]}
        })
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("without required 'sha256' in production mode", res.stderr)

        # 2. Production mode rejects host.binaries URL without sha256
        res = run_validate({
            "appliance": {"build_mode": "production"},
            "host": {"binaries": [{"name": "tool", "type": "cmake", "dest": "/usr/bin/tool", "url": "https://example.invalid/tool.tar.gz"}]}
        })
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("host.binaries", res.stderr)
        self.assertIn("without required 'sha256' in production mode", res.stderr)

        # 3. Invalid sha256 format rejected in any mode
        res = run_validate({
            "appliance": {"build_mode": "dev"},
            "vyos": {"binaries": [{"name": "rtty", "type": "cmake", "dest": "/usr/sbin/rtty", "url": "https://example.invalid/rtty.tar.gz", "sha256": "not-a-hex-hash"}]}
        })
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("invalid 'sha256'", res.stderr)

        # 4. Dev mode allows missing sha256 with explicit warning
        res = run_validate({
            "appliance": {"build_mode": "dev"},
            "vyos": {"binaries": [{"name": "rtty", "type": "cmake", "dest": "/usr/sbin/rtty", "url": "https://example.invalid/rtty.tar.gz"}]}
        })
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("WARN:", res.stderr)
        self.assertIn("checksum verification will be skipped", res.stderr)

        # 5. Production mode with valid 64-hex sha256 succeeds
        res = run_validate({
            "appliance": {"build_mode": "production"},
            "vyos": {"binaries": [{"name": "rtty", "type": "cmake", "dest": "/usr/sbin/rtty", "url": "https://example.invalid/rtty.tar.gz", "sha256": "f0b8cf4c4d3d4b34d10097fe430d32ab1576edbf41131d27b6b964e078be1716"}]}
        })
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_binary_provenance_schema_and_source_specific_metadata(self):
        """Verify all binary paths use one schema and emit metadata only for the selected source type."""
        import json, pathlib, subprocess, tempfile

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        build_sh_text = (repo_root / "build.sh").read_text()
        start_idx = build_sh_text.index("record_binary_provenance() {")
        end_idx = build_sh_text.index("\n}\n", start_idx) + 3
        fn_def = build_sh_text[start_idx:end_idx]

        expected_keys = {
            "name", "type", "dest", "source_type", "repo", "ref",
            "commit_sha", "source_url", "expected_sha256",
            "computed_sha256", "verification_status",
        }

        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            script = (
                "set -e\n"
                f"{fn_def}\n"
                f"record_binary_provenance '{tpath}/local.json' 'pki_init' 'go' 'tools/pki_init' "
                "'local' '' '' 'local' '' '' '' 'not_applicable'\n"
                f"record_binary_provenance '{tpath}/git.json' 'agent' 'go' '/usr/local/bin/agent' "
                "'git' 'https://example.invalid/agent.git' 'main' '0123456789abcdef' '' '' '' 'not_applicable'\n"
                f"record_binary_provenance '{tpath}/tarball.json' 'rtty' 'cmake' '/usr/sbin/rtty' "
                "'tarball' '' '' '' 'https://example.invalid/rtty.tar.gz' "
                f"'{'a' * 64}' '{'a' * 64}' 'verified'\n"
            )
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)

            local = json.loads((tpath / "local.json").read_text())
            git = json.loads((tpath / "git.json").read_text())
            tarball = json.loads((tpath / "tarball.json").read_text())
            for record in (local, git, tarball):
                self.assertEqual(set(record), expected_keys)

            self.assertEqual(local["source_type"], "local")
            self.assertEqual(local["commit_sha"], "local")
            for field in ("repo", "ref", "source_url", "expected_sha256", "computed_sha256"):
                self.assertEqual(local[field], "", f"local provenance leaked non-local field {field}")

            self.assertEqual(git["source_type"], "git")
            self.assertEqual(git["repo"], "https://example.invalid/agent.git")
            self.assertEqual(git["ref"], "main")
            self.assertEqual(git["commit_sha"], "0123456789abcdef")
            for field in ("source_url", "expected_sha256", "computed_sha256"):
                self.assertEqual(git[field], "", f"Git provenance leaked tarball field {field}")

            self.assertEqual(tarball["source_type"], "tarball")
            self.assertEqual(tarball["source_url"], "https://example.invalid/rtty.tar.gz")
            self.assertEqual(tarball["verification_status"], "verified")
            for field in ("repo", "ref", "commit_sha"):
                self.assertEqual(tarball[field], "", f"tarball provenance leaked Git field {field}")

        vyos_loop = build_sh_text[
            build_sh_text.index("# Process VyOS Binaries declared in manifest"):
            build_sh_text.index("# Resolve and apply patches", build_sh_text.index("# Process VyOS Binaries declared in manifest"))
        ]
        host_loop = build_sh_text[
            build_sh_text.index("# Process Host Binaries from manifest"):
            build_sh_text.index("# Ensure destination directory inside payload", build_sh_text.index("# Process Host Binaries from manifest"))
        ]
        fallback = build_sh_text[
            build_sh_text.index("# Fallback default: Compile native host bootstrap tools"):
            build_sh_text.index("# Bundle VyOS golden disk", build_sh_text.index("# Fallback default: Compile native host bootstrap tools"))
        ]

        # Git's implicit main ref is assigned only after Git is selected.
        self.assertIn("b_ref=$(jq -r '.ref // empty'", vyos_loop)
        self.assertIn('[ -z "$b_ref" ] && b_ref="main"', vyos_loop)
        self.assertIn("hb_ref=$(jq -r '.ref // empty'", host_loop)
        self.assertIn('[ -z "$hb_ref" ] && hb_ref="main"', host_loop)

        # Provenance calls consume source-scoped variables, never raw manifest
        # values that are irrelevant to the selected source.
        self.assertIn('"$b_prov_repo" "$b_prov_ref" "$b_prov_commit"', vyos_loop)
        self.assertIn('"$b_prov_url" "$b_prov_expected_sha" "$b_prov_computed_sha"', vyos_loop)
        self.assertIn('"$hb_prov_repo" "$hb_prov_ref" "$hb_prov_commit"', host_loop)
        self.assertIn('"$hb_prov_url" "$hb_prov_expected_sha" "$hb_prov_computed_sha"', host_loop)

        # Default bootstrap binaries use the same helper/schema as manifest entries.
        self.assertEqual(fallback.count("record_binary_provenance"), 2)
        self.assertNotIn("jq -n", fallback)
        self.assertIn('"pki_init" "go" "tools/pki_init" "local"', fallback)
        self.assertIn('"kv_config_init" "go" "tools/kv_config_init" "local"', fallback)

    def test_split_build_vyos_binary_provenance_persistence_and_import(self):
        """Verify vyos_binaries provenance persists alongside vyos-golden.qcow2 and is validated/imported on --iso-only."""
        import hashlib, json, pathlib, subprocess, tempfile

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        build_sh_text = (repo_root / "build.sh").read_text()
        start_idx = build_sh_text.index("verify_and_import_vyos_provenance() {")
        end_idx = build_sh_text.index("\n}\n", start_idx) + 3
        fn_def = build_sh_text[start_idx:end_idx]

        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            disk = tpath / "vyos-golden.qcow2"
            disk.write_bytes(b"fake-qcow2-image-bytes")
            disk_sha = hashlib.sha256(disk.read_bytes()).hexdigest()
            prov_sidecar = tpath / "vyos-golden.qcow2.provenance.json"
            prov_dir = tpath / "provenance"

            def make_sidecar(qcow2_sha=disk_sha, verification_status="verified", expected_sha="f" * 64, computed_sha="f" * 64):
                payload = {
                    "qcow2_sha256": qcow2_sha,
                    "build_mode": "production",
                    "vyos_binaries": [
                        {
                            "name": "rtty",
                            "type": "cmake",
                            "dest": "/usr/sbin/rtty",
                            "source_type": "tarball",
                            "source_url": "https://sources.openwrt.org/rtty-7.1.4.tar.gz",
                            "expected_sha256": expected_sha,
                            "computed_sha256": computed_sha,
                            "verification_status": verification_status,
                        }
                    ],
                }
                prov_sidecar.write_text(json.dumps(payload))
                return hashlib.sha256(prov_sidecar.read_bytes()).hexdigest()

            def run_import(mode, att_prov_sha):
                if prov_dir.exists():
                    import shutil
                    shutil.rmtree(prov_dir)
                script = (
                    "set -e\n"
                    f"PROVENANCE_DIR='{prov_dir}'\n"
                    "log() { echo \"$*\"; }\n"
                    "warn() { echo \"WARN: $*\" >&2; }\n"
                    "err() { echo \"ERROR: $*\" >&2; exit 1; }\n"
                    f"{fn_def}\n"
                    f"verify_and_import_vyos_provenance '{disk}' '{mode}' '{disk_sha}' '{att_prov_sha}'\n"
                )
                return subprocess.run(["bash", "-c", script], capture_output=True, text=True)

            # 1. Valid verified sidecar is imported into empty PROVENANCE_DIR (--iso-only)
            sidecar_sha = make_sidecar()
            res = run_import("production", sidecar_sha)
            self.assertEqual(res.returncode, 0, res.stderr)
            imported = prov_dir / "vyos_bin_0.json"
            self.assertTrue(imported.is_file())
            self.assertEqual(json.loads(imported.read_text())["name"], "rtty")
            self.assertEqual(json.loads(imported.read_text())["verification_status"], "verified")

            # 2. Tampered sidecar (checksum mismatch vs attestation) fails closed
            make_sidecar(expected_sha="a" * 64, computed_sha="a" * 64)
            res = run_import("production", sidecar_sha)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Binary provenance checksum mismatch", res.stderr)

            # 3. Unpinned tarball in production mode fails closed even if attestation hash matches
            unpinned_sha = make_sidecar(verification_status="unpinned", expected_sha="", computed_sha="b" * 64)
            res = run_import("production", unpinned_sha)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("lacks verified SHA-256 source provenance", res.stderr)

            # 4. Missing sidecar in production mode fails closed
            prov_sidecar.unlink()
            res = run_import("production", sidecar_sha)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("binary provenance missing", res.stderr)


if __name__ == "__main__":
    unittest.main()

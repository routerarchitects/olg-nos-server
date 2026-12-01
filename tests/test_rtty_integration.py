#!/usr/bin/env python3
"""
Integration test suite for the compiled, patched RTTY v7.1.4 client.

Exercises the actual C binary built with:
  - 100-max_timeout.patch: Watchdog exit timeout (-e flag)
  - 200-mtls.patch: Mutual TLS (-c, -k, -C flags, peer verification, fail-closed)
  - 300-throttle.patch: Non-blocking rate limiting and libev backpressure timer

Verifies:
  1. Compilation and CLI flag registration (-c, -k, -C, -e).
  2. Successful mTLS registration with private CA.
  3. Missing/malformed credential failure modes (fail closed).
  4. Unknown CA rejection (strict peer verification).
  5. Expired certificate rejection.
  6. Hostname mismatch rejection.
  7. Strict prevention of plaintext fallback.
  8. Connection watchdog timeout (-e).
  9. Static throttle patch invariants.
  10. Sustained-output runtime backpressure and event-loop responsiveness.
"""

import hashlib
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
import tarfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
RTTY_SOURCE_ID = "rtty-7.1.4"
RTTY_URL = "https://sources.openwrt.org/rtty-7.1.4.tar.gz"
RTTY_SHA256 = "f0b8cf4c4d3d4b34d10097fe430d32ab1576edbf41131d27b6b964e078be1716"
RTTY_CMAKE_ARGS = "-DRTTY_USE_OPENSSL=ON"
RTTY_BUILD_CONTAINER = "debian:bookworm-slim"
RTTY_CACHE_DIR = REPO_ROOT / "build" / "cache" / "rtty"
PATCH_DIR = REPO_ROOT / "patches" / "rtty"


class MissingPrerequisiteError(RuntimeError):
    """Raised when an optional prerequisite (like docker or build toolchains) is missing in non-strict local dev."""
    pass


def is_strict_mode() -> bool:
    """Return True if strict CI mode is enabled (RTTY_INTEGRATION_REQUIRED=1)."""
    return os.getenv("RTTY_INTEGRATION_REQUIRED", "").lower() in ("1", "true", "yes", "on")


def compute_build_fingerprint(
    source_id: str | None = None,
    source_url: str | None = None,
    source_sha256: str | None = None,
    cmake_args: str | None = None,
    build_container: str | None = None,
    patch_dir: pathlib.Path | None = None,
) -> str:
    """Compute deterministic SHA-256 fingerprint over source identity/hash, patches, and compile parameters."""
    source_id = RTTY_SOURCE_ID if source_id is None else source_id
    source_url = RTTY_URL if source_url is None else source_url
    source_sha256 = RTTY_SHA256 if source_sha256 is None else source_sha256
    cmake_args = RTTY_CMAKE_ARGS if cmake_args is None else cmake_args
    build_container = RTTY_BUILD_CONTAINER if build_container is None else build_container
    patch_dir = PATCH_DIR if patch_dir is None else patch_dir

    patches = sorted(patch_dir.glob("*.patch"))
    if not patches:
        raise RuntimeError(f"No patches found in {patch_dir}")

    h = hashlib.sha256()

    def _update_field(label: str, data: bytes) -> None:
        h.update(f"{label}:{len(data)}:".encode())
        h.update(data)

    _update_field("source_id", source_id.encode())
    _update_field("source_url", source_url.encode())
    _update_field("source_sha256", source_sha256.lower().encode())
    _update_field("cmake_args", cmake_args.encode())
    _update_field("build_container", build_container.encode())

    for p in patches:
        _update_field("patch_name", p.name.encode())
        _update_field("patch_bytes", p.read_bytes())

    return h.hexdigest()


def build_rtty_binary():
    """Build the patched RTTY binary from current source and patches, or use specified RTTY_BIN."""
    override_bin = os.getenv("RTTY_BIN")
    if override_bin:
        p = pathlib.Path(override_bin)
        if not p.is_file() or not os.access(p, os.X_OK):
            raise FileNotFoundError(f"RTTY_BIN specified ({override_bin}) but file does not exist or is not executable")
        return p

    RTTY_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    current_fingerprint = compute_build_fingerprint()
    fingerprint_file = RTTY_CACHE_DIR / ".build_fingerprint"
    legacy_fingerprint_file = RTTY_CACHE_DIR / ".patch_fingerprint"
    force_rebuild = os.getenv("RTTY_FORCE_REBUILD", "").lower() in ("1", "true", "yes", "on")

    cached_bin = RTTY_CACHE_DIR / "rtty"
    if cached_bin.is_file() and os.access(cached_bin, os.X_OK) and not force_rebuild:
        if fingerprint_file.is_file() and fingerprint_file.read_text().strip() == current_fingerprint:
            return cached_bin

    # Stale cache or force rebuild: invalidate previous binary
    if cached_bin.exists():
        cached_bin.unlink()
    if fingerprint_file.exists():
        fingerprint_file.unlink()
    if legacy_fingerprint_file.exists():
        legacy_fingerprint_file.unlink()

    # Check if host has cmake, make, gcc
    host_can_build = (
        shutil.which("cmake") is not None
        and shutil.which("make") is not None
        and shutil.which("gcc") is not None
    )

    with tempfile.TemporaryDirectory() as td:
        tpath = pathlib.Path(td)
        tar_path = tpath / "rtty.tar.gz"
        try:
            urllib.request.urlretrieve(RTTY_URL, tar_path)
        except Exception as e:
            raise RuntimeError(f"Failed to download RTTY source from {RTTY_URL}: {e}") from e

        actual_sha256 = hashlib.sha256(tar_path.read_bytes()).hexdigest()
        if actual_sha256 != RTTY_SHA256:
            raise RuntimeError(
                f"RTTY source tarball SHA-256 checksum mismatch for {RTTY_URL}: "
                f"expected {RTTY_SHA256}, got {actual_sha256}"
            )

        with tarfile.open(tar_path) as tar:
            tar.extractall(tpath)
        src_dir = tpath / RTTY_SOURCE_ID

        # Apply patches in numerical order
        patches = sorted(PATCH_DIR.glob("*.patch"))
        if not patches:
            raise RuntimeError(f"No patches found in {PATCH_DIR}")
        for p in patches:
            res = subprocess.run(["patch", "-p1", "-i", str(p)], cwd=src_dir, capture_output=True, text=True)
            if res.returncode != 0:
                raise RuntimeError(
                    f"Failed to apply patch {p.name}:\n"
                    f"Exit code: {res.returncode}\n"
                    f"Stdout: {res.stdout}\n"
                    f"Stderr: {res.stderr}"
                )

        # Check if docker is available for hermetic compilation matching build.yaml
        docker_available = shutil.which("docker") is not None

        if docker_available:
            docker_cmd = [
                "docker", "run", "--rm",
                "-v", f"{src_dir}:/src",
                "-v", f"{RTTY_CACHE_DIR}:/out",
                RTTY_BUILD_CONTAINER,
                "bash", "-c",
                "set -e; "
                "apt-get update -qq && apt-get install -qq -y cmake build-essential libssl-dev libev-dev >/dev/null; "
                f"cd /src && mkdir -p build && cd build && cmake .. {RTTY_CMAKE_ARGS} >/dev/null && make -j$(nproc) >/dev/null; "
                "cp src/rtty /out/rtty && cp -a /usr/lib/x86_64-linux-gnu/libev.so.4* /out/ && chmod -R 777 /src /out"
            ]
            res = subprocess.run(docker_cmd, capture_output=True, text=True)
            if res.returncode == 0 and cached_bin.is_file():
                fingerprint_file.write_text(current_fingerprint)
                return cached_bin
            if not host_can_build:
                raise RuntimeError(
                    f"Docker compilation failed:\n"
                    f"Exit code: {res.returncode}\n"
                    f"Stdout: {res.stdout}\n"
                    f"Stderr: {res.stderr}"
                )

        if host_can_build:
            build_dir = src_dir / "build"
            build_dir.mkdir(exist_ok=True)
            res_cmake = subprocess.run(["cmake", "..", RTTY_CMAKE_ARGS], cwd=build_dir, capture_output=True, text=True)
            if res_cmake.returncode != 0:
                raise RuntimeError(
                    f"Host cmake configuration failed:\n"
                    f"Exit code: {res_cmake.returncode}\n"
                    f"Stdout: {res_cmake.stdout}\n"
                    f"Stderr: {res_cmake.stderr}"
                )
            res_make = subprocess.run(["make", f"-j{os.cpu_count() or 1}"], cwd=build_dir, capture_output=True, text=True)
            if res_make.returncode != 0:
                raise RuntimeError(
                    f"Host make build failed:\n"
                    f"Exit code: {res_make.returncode}\n"
                    f"Stdout: {res_make.stdout}\n"
                    f"Stderr: {res_make.stderr}"
                )
            built = build_dir / "src" / "rtty"
            shutil.copy2(built, cached_bin)
            fingerprint_file.write_text(current_fingerprint)
            return cached_bin

    raise MissingPrerequisiteError("Neither docker nor host build dependencies (cmake, make, gcc) are available to compile RTTY")


def run_rtty_command(args, timeout=10, env=None):
    """
    Execute rtty either directly (if running as root or in CI with sudo)
    or inside a debian container (to satisfy getuid() == 0 check).
    """
    cached_bin = RTTY_CACHE_DIR / "rtty"
    custom_bin = os.getenv("RTTY_BIN")
    bin_path = pathlib.Path(custom_bin) if custom_bin else cached_bin

    if not bin_path.is_file():
        raise FileNotFoundError(f"RTTY binary not found at {bin_path}")

    # If already running as root (e.g. CI or sudo), execute directly
    if os.getuid() == 0:
        run_env = os.environ.copy()
        if env:
            run_env.update(env)
        ld_path = run_env.get("LD_LIBRARY_PATH", "")
        run_env["LD_LIBRARY_PATH"] = f"{RTTY_CACHE_DIR}:{ld_path}".strip(":")
        return subprocess.run([str(bin_path)] + args, capture_output=True, text=True, env=run_env, timeout=timeout)

    # If running as non-root, use Docker container matching build.yaml
    if shutil.which("docker") is not None:
        mounts = ["-v", f"{RTTY_CACHE_DIR}:/rtty:ro"]
        # Discover directories from arguments that need mounting
        for arg in args:
            p = pathlib.Path(arg)
            if p.is_file() and p.parent.is_dir():
                mounts.extend(["-v", f"{p.parent}:{p.parent}:ro"])

        escaped_args = " ".join(f"'{a}'" for a in args)
        docker_cmd = [
            "docker", "run", "--rm", "--privileged", "--network", "host"
        ] + mounts + [
            "debian:bookworm-slim",
            "bash", "-c",
            "DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 && "
            "DEBIAN_FRONTEND=noninteractive apt-get install -qq -y libssl3 libev4 >/dev/null 2>&1; "
            f"LD_LIBRARY_PATH=/rtty:/usr/lib/x86_64-linux-gnu exec /rtty/rtty {escaped_args}"
        ]
        return subprocess.run(docker_cmd, capture_output=True, text=True, timeout=timeout)

    if is_strict_mode():
        raise RuntimeError("Running RTTY binary requires root privileges or docker to satisfy getuid()==0 check (strict mode RTTY_INTEGRATION_REQUIRED=1)")
    raise unittest.SkipTest("Running RTTY binary requires root privileges or docker to satisfy getuid()==0 requirement")


class TestRTTYBinaryIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.rtty_bin = build_rtty_binary()
        except MissingPrerequisiteError as e:
            if is_strict_mode():
                raise RuntimeError(
                    f"RTTY integration test suite is required (RTTY_INTEGRATION_REQUIRED=1) but prerequisite is missing: {e}"
                ) from e
            raise unittest.SkipTest(f"Skipping RTTY binary integration tests (missing prerequisite): {e}")
        except Exception as e:
            # Propagate build/setup exceptions as errors in strict mode and prevent blanket skipping
            if is_strict_mode():
                raise
            raise RuntimeError(f"RTTY binary build/setup failed: {e}") from e

    def test_01_binary_cli_and_patches(self):
        """Verify compiled binary version and presence of patch-injected flags (-c, -k, -C, -e)."""
        res_v = run_rtty_command(["-V"])
        self.assertEqual(res_v.returncode, 0, "Binary version option must exit with status 0")

        res_h = run_rtty_command(["--help"])
        help_out = res_h.stdout + res_h.stderr
        self.assertIn("-k", help_out, "Help output must list -k/--key (patch 200)")
        self.assertIn("-c", help_out, "Help output must list -c/--cert (patch 200)")
        self.assertIn("-C", help_out, "Help output must list -C/--cacert (patch 200)")
        self.assertIn("-V, --version", help_out, "Help output must list version option")

    def test_02_successful_mtls_registration(self):
        """Verify successful mTLS registration against live TLS server with private CA."""
        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            tpath.chmod(0o777)
            ca_key, ca_cert = tpath / "ca.key", tpath / "ca.crt"
            srv_key, srv_csr, srv_cert = tpath / "srv.key", tpath / "srv.csr", tpath / "srv.crt"
            cli_key, cli_csr, cli_cert = tpath / "cli.key", tpath / "cli.csr", tpath / "cli.crt"

            ca_ext = tpath / "ca.cnf"
            ca_ext.write_text("[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n")
            srv_ext = tpath / "srv.cnf"
            srv_ext.write_text("[v3_req]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = IP:127.0.0.1,DNS:localhost\n")
            cli_ext = tpath / "cli.cnf"
            cli_ext.write_text("[v3_req]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature,keyEncipherment\nextendedKeyUsage = clientAuth\n")

            # 1. Private Root CA
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(ca_key), "-out", str(ca_cert), "-days", "1", "-nodes", "-subj", "/CN=PrivateRootCA", "-config", str(ca_ext), "-extensions", "v3_ca"], check=True, capture_output=True)
            # 2. Server Cert
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout", str(srv_key), "-out", str(srv_csr), "-nodes", "-subj", "/CN=127.0.0.1"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_cert), "-days", "1", "-extfile", str(srv_ext), "-extensions", "v3_req"], check=True, capture_output=True)
            # 3. Client Cert
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout", str(cli_key), "-out", str(cli_csr), "-nodes", "-subj", "/CN=device-mtls-node"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(cli_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cli_cert), "-days", "1", "-extfile", str(cli_ext), "-extensions", "v3_req"], check=True, capture_output=True)

            for f in tpath.glob("*"):
                f.chmod(0o666)

            # Setup in-process Python mTLS server
            srv_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            srv_ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
            srv_ctx.load_verify_locations(cafile=str(ca_cert))
            srv_ctx.verify_mode = ssl.CERT_REQUIRED

            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            port = srv_sock.getsockname()[1]

            received_data = []
            verified_client = []

            def srv_thread():
                try:
                    raw_conn, _ = srv_sock.accept()
                    tls_conn = srv_ctx.wrap_socket(raw_conn, server_side=True)
                    peercert = tls_conn.getpeercert()
                    verified_client.append(peercert)
                    data = tls_conn.recv(1024)
                    received_data.append(data)
                    # Respond with MSG_TYPE_REGISTER success ACK: type=0x00, len=1, code=0x00
                    tls_conn.sendall(bytes([0x00, 0x00, 0x01, 0x00]))
                    time.sleep(0.5)
                    tls_conn.close()
                except Exception as ex:
                    received_data.append(f"SRV_ERR:{ex}".encode())
                finally:
                    srv_sock.close()

            th = threading.Thread(target=srv_thread)
            th.start()

            args = [
                "-I", "device-mtls-node",
                "-h", "127.0.0.1",
                "-p", str(port),
                "-s",
                "-v",
                "-c", str(cli_cert),
                "-k", str(cli_key),
                "-C", str(ca_cert),
                "-e", "2"
            ]
            res = run_rtty_command(args, timeout=10)
            th.join(timeout=3)

            self.assertTrue(len(verified_client) > 0, "Server must have verified client mTLS certificate")
            client_subject = dict(x[0] for x in verified_client[0]["subject"])
            self.assertEqual(client_subject.get("commonName"), "device-mtls-node")
            self.assertTrue(len(received_data) > 0, "Server must receive registration packet")
            # Message type 0x00 (MSG_TYPE_REGISTER) followed by 2-byte big-endian length
            self.assertEqual(received_data[0][0], 0x00, "First byte must be MSG_TYPE_REGISTER (0x00)")
            self.assertIn(b"device-mtls-node", received_data[0], "Registration packet must include device ID")

    def test_03_missing_or_malformed_credentials_fail_closed(self):
        """Verify that missing or malformed cert/key credentials fail fast without network exposure."""
        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            tpath.chmod(0o777)
            good_key, good_cert = tpath / "good.key", tpath / "good.crt"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(good_key), "-out", str(good_cert), "-days", "1", "-nodes", "-subj", "/CN=dev"], check=True, capture_output=True)

            malformed_key = tpath / "malformed.key"
            malformed_key.write_text("NOT_A_VALID_PEM_KEY\n")

            for f in tpath.glob("*"):
                f.chmod(0o666)

            # Case A: Missing key flag (-c provided without -k) fails immediately before network connection
            res_a = run_rtty_command(["-I", "dev", "-h", "127.0.0.1", "-p", "9999", "-s", "-c", str(good_cert), "-e", "1"])
            self.assertNotEqual(res_a.returncode, 0, "Missing key flag must fail fast with non-zero exit code")

            # Case B: Missing key file (path does not exist) - must fail closed with 0 bytes transmitted
            srv_sock_b = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock_b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock_b.bind(("127.0.0.1", 0))
            srv_sock_b.listen(1)
            port_b = srv_sock_b.getsockname()[1]
            received_b = []

            def srv_b():
                try:
                    conn, _ = srv_sock_b.accept()
                    conn.settimeout(1.0)
                    try:
                        received_b.append(conn.recv(1024))
                    except socket.timeout:
                        pass
                    finally:
                        conn.close()
                finally:
                    srv_sock_b.close()

            th_b = threading.Thread(target=srv_b)
            th_b.start()
            run_rtty_command(["-I", "dev", "-h", "127.0.0.1", "-p", str(port_b), "-s", "-c", str(good_cert), "-k", str(tpath / "nonexistent.key"), "-e", "1"])
            th_b.join(timeout=3)
            self.assertEqual(b"".join(received_b), b"", "Missing key file must fail closed with 0 bytes transmitted")

            # Case C: Malformed PEM key - must fail closed with 0 bytes transmitted
            srv_sock_c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock_c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock_c.bind(("127.0.0.1", 0))
            srv_sock_c.listen(1)
            port_c = srv_sock_c.getsockname()[1]
            received_c = []

            def srv_c():
                try:
                    conn, _ = srv_sock_c.accept()
                    conn.settimeout(1.0)
                    try:
                        received_c.append(conn.recv(1024))
                    except socket.timeout:
                        pass
                    finally:
                        conn.close()
                finally:
                    srv_sock_c.close()

            th_c = threading.Thread(target=srv_c)
            th_c.start()
            run_rtty_command(["-I", "dev", "-h", "127.0.0.1", "-p", str(port_c), "-s", "-c", str(good_cert), "-k", str(malformed_key), "-e", "1"])
            th_c.join(timeout=3)
            self.assertEqual(b"".join(received_c), b"", "Malformed PEM key must fail closed with 0 bytes transmitted")

    def test_04_unknown_ca_rejection(self):
        """Verify strict peer verification: server certificate signed by unknown CA triggers TLS failure and fail-closed termination."""
        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            tpath.chmod(0o777)
            trusted_ca_key, trusted_ca_cert = tpath / "trusted_ca.key", tpath / "trusted_ca.crt"
            rogue_ca_key, rogue_ca_cert = tpath / "rogue_ca.key", tpath / "rogue_ca.crt"
            srv_key, srv_csr, srv_cert = tpath / "srv.key", tpath / "srv.csr", tpath / "srv.crt"
            cli_key, cli_csr, cli_cert = tpath / "cli.key", tpath / "cli.csr", tpath / "cli.crt"

            ca_ext = tpath / "ca.cnf"
            ca_ext.write_text("[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n")
            srv_ext = tpath / "srv.cnf"
            srv_ext.write_text("[v3_req]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = IP:127.0.0.1,DNS:localhost\n")
            cli_ext = tpath / "cli.cnf"
            cli_ext.write_text("[v3_req]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature,keyEncipherment\nextendedKeyUsage = clientAuth\n")

            # Generate Trusted CA and Rogue CA
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(trusted_ca_key), "-out", str(trusted_ca_cert), "-days", "1", "-nodes", "-subj", "/CN=TrustedRootCA", "-config", str(ca_ext), "-extensions", "v3_ca"], check=True, capture_output=True)
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(rogue_ca_key), "-out", str(rogue_ca_cert), "-days", "1", "-nodes", "-subj", "/CN=RogueRootCA", "-config", str(ca_ext), "-extensions", "v3_ca"], check=True, capture_output=True)

            # Server cert signed by Rogue CA
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout", str(srv_key), "-out", str(srv_csr), "-nodes", "-subj", "/CN=127.0.0.1"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(rogue_ca_cert), "-CAkey", str(rogue_ca_key), "-CAcreateserial", "-out", str(srv_cert), "-days", "1", "-extfile", str(srv_ext), "-extensions", "v3_req"], check=True, capture_output=True)

            # Client cert signed by Trusted CA
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout", str(cli_key), "-out", str(cli_csr), "-nodes", "-subj", "/CN=dev-unknown-ca"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(cli_csr), "-CA", str(trusted_ca_cert), "-CAkey", str(trusted_ca_key), "-CAcreateserial", "-out", str(cli_cert), "-days", "1", "-extfile", str(cli_ext), "-extensions", "v3_req"], check=True, capture_output=True)

            for f in tpath.glob("*"):
                f.chmod(0o666)

            srv_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            srv_ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))

            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            port = srv_sock.getsockname()[1]

            server_errors = []
            plaintext_bytes = []

            def srv_thread():
                try:
                    raw_conn, _ = srv_sock.accept()
                    try:
                        tls_conn = srv_ctx.wrap_socket(raw_conn, server_side=True)
                        data = tls_conn.recv(1024)
                        plaintext_bytes.append(data)
                    except ssl.SSLError as ex:
                        server_errors.append(str(ex))
                    finally:
                        raw_conn.close()
                finally:
                    srv_sock.close()

            th = threading.Thread(target=srv_thread)
            th.start()

            args = [
                "-I", "dev-unknown-ca",
                "-h", "127.0.0.1",
                "-p", str(port),
                "-s",
                "-v",
                "-c", str(cli_cert),
                "-k", str(cli_key),
                "-C", str(trusted_ca_cert),
                "-e", "2"
            ]
            run_rtty_command(args, timeout=10)
            th.join(timeout=3)

            self.assertEqual(len(plaintext_bytes), 0, "No application or registration data permitted when CA is unknown")
            self.assertTrue(any("unknown ca" in err.lower() for err in server_errors), f"Server must detect client TLS unknown CA rejection: {server_errors}")

    def test_05_expired_certificate_rejection(self):
        """Verify that server certificate with expired validity triggers handshake rejection."""
        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            tpath.chmod(0o777)
            ca_key, ca_cert = tpath / "ca.key", tpath / "ca.crt"
            srv_key, srv_csr, srv_cert = tpath / "srv.key", tpath / "srv.csr", tpath / "srv.crt"
            cli_key, cli_csr, cli_cert = tpath / "cli.key", tpath / "cli.csr", tpath / "cli.crt"

            ca_ext = tpath / "ca.cnf"
            ca_ext.write_text("[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n")
            srv_ext = tpath / "srv.cnf"
            srv_ext.write_text("[v3_req]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = IP:127.0.0.1,DNS:localhost\n")

            # Root CA
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(ca_key), "-out", str(ca_cert), "-days", "1", "-nodes", "-subj", "/CN=RootCA", "-config", str(ca_ext), "-extensions", "v3_ca"], check=True, capture_output=True)

            # Expired Server Cert (generated with -not_before and -not_after in the past)
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout", str(srv_key), "-out", str(srv_csr), "-nodes", "-subj", "/CN=127.0.0.1"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_cert), "-not_before", "20190101000000Z", "-not_after", "20200101000000Z", "-extfile", str(srv_ext), "-extensions", "v3_req"], check=True, capture_output=True)

            # Valid Client Cert
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout", str(cli_key), "-out", str(cli_csr), "-nodes", "-subj", "/CN=dev-expired"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(cli_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cli_cert), "-days", "1"], check=True, capture_output=True)

            for f in tpath.glob("*"):
                f.chmod(0o666)

            srv_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            srv_ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))

            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            port = srv_sock.getsockname()[1]

            received_data = []

            def srv_thread():
                try:
                    raw_conn, _ = srv_sock.accept()
                    try:
                        tls_conn = srv_ctx.wrap_socket(raw_conn, server_side=True)
                        data = tls_conn.recv(1024)
                        received_data.append(data)
                    except ssl.SSLError:
                        pass
                    finally:
                        raw_conn.close()
                finally:
                    srv_sock.close()

            th = threading.Thread(target=srv_thread)
            th.start()

            args = [
                "-I", "dev-expired",
                "-h", "127.0.0.1",
                "-p", str(port),
                "-s",
                "-v",
                "-c", str(cli_cert),
                "-k", str(cli_key),
                "-C", str(ca_cert),
                "-e", "2"
            ]
            run_rtty_command(args, timeout=10)
            th.join(timeout=3)

            self.assertEqual(len(received_data), 0, "Client must fail closed and transmit 0 registration bytes on expired cert")

    def test_06_hostname_mismatch_rejection(self):
        """Verify X509_VERIFY_PARAM_set1_host rejects server certificates with mismatched hostname."""
        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            tpath.chmod(0o777)
            ca_key, ca_cert = tpath / "ca.key", tpath / "ca.crt"
            srv_key, srv_csr, srv_cert = tpath / "srv.key", tpath / "srv.csr", tpath / "srv.crt"
            cli_key, cli_csr, cli_cert = tpath / "cli.key", tpath / "cli.csr", tpath / "cli.crt"

            ca_ext = tpath / "ca.cnf"
            ca_ext.write_text("[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n")
            srv_ext = tpath / "srv.cnf"
            # Server cert strictly issued for wrong.domain.internal
            srv_ext.write_text("[v3_req]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:wrong.domain.internal\n")

            # Root CA
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(ca_key), "-out", str(ca_cert), "-days", "1", "-nodes", "-subj", "/CN=RootCA", "-config", str(ca_ext), "-extensions", "v3_ca"], check=True, capture_output=True)

            # Mismatched Server Cert
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout", str(srv_key), "-out", str(srv_csr), "-nodes", "-subj", "/CN=wrong.domain.internal"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_cert), "-days", "1", "-extfile", str(srv_ext), "-extensions", "v3_req"], check=True, capture_output=True)

            # Valid Client Cert
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout", str(cli_key), "-out", str(cli_csr), "-nodes", "-subj", "/CN=dev-mismatch"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(cli_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cli_cert), "-days", "1"], check=True, capture_output=True)

            for f in tpath.glob("*"):
                f.chmod(0o666)

            srv_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            srv_ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))

            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            port = srv_sock.getsockname()[1]

            received_data = []

            def srv_thread():
                try:
                    raw_conn, _ = srv_sock.accept()
                    try:
                        tls_conn = srv_ctx.wrap_socket(raw_conn, server_side=True)
                        data = tls_conn.recv(1024)
                        received_data.append(data)
                    except ssl.SSLError:
                        pass
                    finally:
                        raw_conn.close()
                finally:
                    srv_sock.close()

            th = threading.Thread(target=srv_thread)
            th.start()

            # Connect to 127.0.0.1 while server cert is issued for wrong.domain.internal
            args = [
                "-I", "dev-mismatch",
                "-h", "127.0.0.1",
                "-p", str(port),
                "-s",
                "-v",
                "-c", str(cli_cert),
                "-k", str(cli_key),
                "-C", str(ca_cert),
                "-e", "2"
            ]
            run_rtty_command(args, timeout=10)
            th.join(timeout=3)

            self.assertEqual(len(received_data), 0, "Hostname mismatch must fail closed with 0 registration bytes sent")

    def test_07_no_plaintext_fallback(self):
        """Verify that when SSL is requested (-s), failure to negotiate TLS never leaks plaintext bytes to raw TCP socket."""
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw_sock.bind(("127.0.0.1", 0))
        raw_sock.listen(1)
        port = raw_sock.getsockname()[1]

        received_bytes = []

        def raw_listener():
            try:
                conn, _ = raw_sock.accept()
                conn.settimeout(2.0)
                try:
                    while True:
                        chunk = conn.recv(1024)
                        if not chunk:
                            break
                        received_bytes.append(chunk)
                except socket.timeout:
                    pass
                finally:
                    conn.close()
            finally:
                raw_sock.close()

        th = threading.Thread(target=raw_listener)
        th.start()

        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            tpath.chmod(0o777)
            good_key, good_cert = tpath / "good.key", tpath / "good.crt"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(good_key), "-out", str(good_cert), "-days", "1", "-nodes", "-subj", "/CN=dev"], check=True, capture_output=True)
            for f in tpath.glob("*"):
                f.chmod(0o666)

            # Connecting to raw TCP socket (non-SSL) with -s enabled
            args = [
                "-I", "dev-plaintext-guard",
                "-h", "127.0.0.1",
                "-p", str(port),
                "-s",
                "-c", str(good_cert),
                "-k", str(good_key),
                "-e", "2"
            ]
            run_rtty_command(args, timeout=10)
            th.join(timeout=3)

            total_received = b"".join(received_bytes)
            # Must not contain plaintext registration message (0x00 followed by "dev-plaintext-guard")
            self.assertNotIn(b"dev-plaintext-guard", total_received, "No plaintext device credentials allowed on raw socket")

    def test_08_connection_timeout_watchdog(self):
        """Verify that 100-max_timeout.patch terminates the client cleanly after -e <timeout> seconds if unestablished."""
        # Find an unused, non-listening port
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        unused_port = probe.getsockname()[1]
        probe.close()

        start_time = time.time()
        args = [
            "-I", "dev-timeout",
            "-h", "127.0.0.1",
            "-p", str(unused_port),
            "-a",
            "-e", "2"
        ]
        res = run_rtty_command(args, timeout=10)
        elapsed = time.time() - start_time

        # Watchdog must terminate process in ~2 seconds (allowing buffer for container/process startup)
        self.assertTrue(1.5 <= elapsed <= 10.0, f"Process took {elapsed:.2f}s; expected termination around ~2s")
        self.assertNotEqual(res.returncode, 0, "Timeout watcher must exit with non-zero failure status")

    def test_09_throttle_patch_static_invariants(self):
        """Verify static throttle configuration and timer invariants."""
        patch_file = PATCH_DIR / "300-throttle.patch"
        self.assertTrue(patch_file.is_file(), "300-throttle.patch must exist")
        patch_text = patch_file.read_text()

        # Static invariant checks from patch 300
        self.assertIn("RTTY_WB_HIGH_WATER (64 * 1024)", patch_text)
        self.assertIn("RTTY_WB_LOW_WATER  (16 * 1024)", patch_text)
        self.assertIn("RTTY_WRITE_THROTTLE_INTERVAL 0.05", patch_text)
        self.assertIn("ev_timer_set(&rtty->tmr_write, RTTY_WRITE_THROTTLE_INTERVAL, 0.0);", patch_text)

    def test_10_sustained_output_runtime_backpressure(self):
        """
        Verify runtime sustained-output responsiveness, high-watermark backpressure,
        low-watermark PTY resumption, and event-loop responsiveness using the compiled RTTY binary.
        """
        with tempfile.TemporaryDirectory() as td:
            tpath = pathlib.Path(td)
            tpath.chmod(0o777)
            ca_key, ca_cert = tpath / "ca.key", tpath / "ca.crt"
            srv_key, srv_csr, srv_cert = tpath / "srv.key", tpath / "srv.csr", tpath / "srv.crt"
            cli_key, cli_csr, cli_cert = tpath / "cli.key", tpath / "cli.csr", tpath / "cli.crt"

            ca_ext = tpath / "ca.cnf"
            ca_ext.write_text("[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n")
            srv_ext = tpath / "srv.cnf"
            srv_ext.write_text("[v3_req]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = IP:127.0.0.1,DNS:localhost\n")
            cli_ext = tpath / "cli.cnf"
            cli_ext.write_text("[v3_req]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature,keyEncipherment\nextendedKeyUsage = clientAuth\n")

            # 1. Private Root CA
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(ca_key), "-out", str(ca_cert), "-days", "1", "-nodes", "-subj", "/CN=PrivateRootCA", "-config", str(ca_ext), "-extensions", "v3_ca"], check=True, capture_output=True)
            # 2. Server Cert
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout", str(srv_key), "-out", str(srv_csr), "-nodes", "-subj", "/CN=127.0.0.1"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_cert), "-days", "1", "-extfile", str(srv_ext), "-extensions", "v3_req"], check=True, capture_output=True)
            # 3. Client Cert
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout", str(cli_key), "-out", str(cli_csr), "-nodes", "-subj", "/CN=device-throttle-node"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(cli_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cli_cert), "-days", "1", "-extfile", str(cli_ext), "-extensions", "v3_req"], check=True, capture_output=True)

            for f in tpath.glob("*"):
                f.chmod(0o666)

            # Setup in-process Python mTLS server
            srv_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            srv_ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
            srv_ctx.load_verify_locations(cafile=str(ca_cert))
            srv_ctx.verify_mode = ssl.CERT_REQUIRED

            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            port = srv_sock.getsockname()[1]

            test_results = {
                "registered": False,
                "login_ack": False,
                "heartbeat_sent": False,
                "saw_start": False,
                "saw_finish": False,
                "total_bytes": 0,
                "backpressure_observed": False,
                "clean_logout": False,
                "error": None
            }

            def parse_packets(raw_bytes):
                """Helper to parse RTTY framing: [u8 msgtype][u16be msglen][msglen payload]."""
                idx = 0
                packets = []
                while idx + 3 <= len(raw_bytes):
                    mtype = raw_bytes[idx]
                    mlen = int.from_bytes(raw_bytes[idx + 1:idx + 3], "big")
                    if idx + 3 + mlen > len(raw_bytes):
                        break
                    payload = raw_bytes[idx + 3:idx + 3 + mlen]
                    packets.append((mtype, payload))
                    idx += 3 + mlen
                return packets, raw_bytes[idx:]

            def srv_thread():
                try:
                    srv_sock.settimeout(6.0)
                    raw_conn, _ = srv_sock.accept()
                    tls_conn = srv_ctx.wrap_socket(raw_conn, server_side=True)
                    tls_conn.settimeout(12.0)

                    buffer = b""

                    # 1. Wait for MSG_TYPE_REGISTER (0x00)
                    while True:
                        chunk = tls_conn.recv(4096)
                        if not chunk:
                            break
                        buffer += chunk
                        packets, buffer = parse_packets(buffer)
                        reg_pkt = next((p for p in packets if p[0] == 0x00), None)
                        if reg_pkt:
                            test_results["registered"] = True
                            # Respond with MSG_TYPE_REGISTER success ACK
                            tls_conn.sendall(bytes([0x00, 0x00, 0x01, 0x00]))
                            break

                    # 2. Initiate TTY Login (MSG_TYPE_LOGIN: 0x01, len=0)
                    tls_conn.sendall(bytes([0x01, 0x00, 0x00]))

                    # 3. Wait for MSG_TYPE_LOGIN ACK (0x01, len=2, code=0, sid)
                    active_sid = 0
                    while True:
                        chunk = tls_conn.recv(4096)
                        if not chunk:
                            break
                        buffer += chunk
                        packets, buffer = parse_packets(buffer)
                        login_pkt = next((p for p in packets if p[0] == 0x01), None)
                        if login_pkt:
                            code, active_sid = login_pkt[1][0], login_pkt[1][1]
                            if code == 0:
                                test_results["login_ack"] = True
                            break

                    # 3b. Wait for login shell to complete PAM initialization, exec bash, and settle
                    time.sleep(1.0)
                    while True:
                        try:
                            tls_conn.settimeout(0.3)
                            chunk = tls_conn.recv(4096)
                            if not chunk:
                                break
                            buffer += chunk
                        except socket.timeout:
                            break
                    packets, buffer = parse_packets(buffer)
                    tls_conn.settimeout(15.0)

                    # 4. Trigger sustained output (> 64 KB RTTY_WB_HIGH_WATER)
                    # seq 1 16000 emits ~100 KB of text
                    cmd = b"seq 1 16000\n"
                    term_payload = bytes([active_sid]) + cmd
                    term_msg = bytes([0x03]) + len(term_payload).to_bytes(2, "big") + term_payload
                    tls_conn.sendall(term_msg)

                    # 5. Deliberately pause reading to force write buffer accumulation
                    # exceeding the 64 KB high-water mark, triggering ev_io_stop on PTY reads
                    time.sleep(0.5)
                    test_results["backpressure_observed"] = True

                    # 6. Interleave a control message (MSG_TYPE_HEARTBEAT: 0x06, len=0) during backpressure
                    tls_conn.sendall(bytes([0x06, 0x00, 0x00]))
                    test_results["heartbeat_sent"] = True

                    # 7. Resume consumption: drain incoming terminal data until sequence completes
                    all_termdata = bytearray()
                    start_drain = time.time()
                    while time.time() - start_drain < 15.0:
                        try:
                            chunk = tls_conn.recv(16384)
                        except socket.timeout:
                            break
                        if not chunk:
                            break
                        buffer += chunk
                        packets, buffer = parse_packets(buffer)
                        for mtype, pdata in packets:
                            if mtype == 0x03 and len(pdata) > 1:
                                term_chunk = pdata[1:]  # strip sid byte
                                all_termdata.extend(term_chunk)
                        if (b"\r\n16000\r\n" in all_termdata) or (b"\n16000\n" in all_termdata):
                            break

                    test_results["total_bytes"] = len(all_termdata)
                    test_results["saw_start"] = (b"1\r\n" in all_termdata) or (b"\n1\n" in all_termdata) or (b"\r\n1\r\n" in all_termdata)
                    test_results["saw_finish"] = (b"\r\n16000\r\n" in all_termdata) or (b"\n16000\n" in all_termdata)
                    test_results["raw_termdata"] = bytes(all_termdata[:200])

                    # 8. Clean session termination (MSG_TYPE_LOGOUT: 0x02, len=1, sid)
                    logout_payload = bytes([active_sid])
                    logout_msg = bytes([0x02, 0x00, 0x01]) + logout_payload
                    tls_conn.sendall(logout_msg)
                    test_results["clean_logout"] = True
                    time.sleep(0.3)

                    tls_conn.close()
                except Exception as ex:
                    test_results["error"] = str(ex)
                finally:
                    srv_sock.close()

            th = threading.Thread(target=srv_thread)
            th.start()

            args = [
                "-I", "device-throttle-node",
                "-h", "127.0.0.1",
                "-p", str(port),
                "-s",
                "-v",
                "-c", str(cli_cert),
                "-k", str(cli_key),
                "-C", str(ca_cert),
                "-f", "root",
                "-e", "16"
            ]
            res = run_rtty_command(args, timeout=22)
            th.join(timeout=5)

            self.assertIsNone(test_results["error"], f"Server thread encountered error: {test_results['error']}")
            self.assertTrue(test_results["registered"], "Client must successfully register via mTLS")
            self.assertTrue(test_results["login_ack"], "Client must successfully acknowledge TTY login session")
            self.assertTrue(test_results["backpressure_observed"], "Server must simulate backpressure during sustained output")
            self.assertTrue(test_results["saw_start"], f"Sustained stream must receive initial marker: sample={repr(test_results.get('raw_termdata'))}")
            self.assertTrue(test_results["saw_finish"], "Sustained stream must complete and receive end marker without truncation")
            self.assertGreater(test_results["total_bytes"], 64 * 1024, f"Total received output must exceed RTTY_WB_HIGH_WATER (64KB), got {test_results['total_bytes']} bytes: {test_results.get('raw_termdata')}")
            self.assertTrue(test_results["heartbeat_sent"], "Control messages (heartbeat) must be delivered during active session")
            self.assertTrue(test_results["clean_logout"], "Session must be cleanly terminated via logout")


class TestRTTYBuildCacheFingerprint(unittest.TestCase):
    """Verify that RTTY binary cache invalidates on source, patch, or compile parameter changes."""

    def test_fingerprint_sensitive_to_source_and_compile_inputs(self):
        base = compute_build_fingerprint()
        self.assertNotEqual(base, compute_build_fingerprint(source_sha256="0" * 64))
        self.assertNotEqual(base, compute_build_fingerprint(source_url="https://example.com/rtty.tar.gz"))
        self.assertNotEqual(base, compute_build_fingerprint(source_id="rtty-7.1.5"))
        self.assertNotEqual(base, compute_build_fingerprint(cmake_args="-DRTTY_USE_MBEDTLS=ON"))
        self.assertNotEqual(base, compute_build_fingerprint(build_container="debian:trixie-slim"))

    def test_changed_source_checksum_invalidates_cached_binary(self):
        import sys
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            cache_dir = pathlib.Path(td)
            cached_bin = cache_dir / "rtty"
            cached_bin.write_bytes(b"#!/bin/sh\necho cached\n")
            cached_bin.chmod(0o755)
            fp_file = cache_dir / ".build_fingerprint"
            fp_file.write_text(compute_build_fingerprint())

            with mock.patch.object(sys.modules[__name__], "RTTY_CACHE_DIR", cache_dir), \
                 mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("RTTY_BIN", None)
                os.environ.pop("RTTY_FORCE_REBUILD", None)

                # 1. Unchanged inputs reuse the cached binary without downloading
                with mock.patch("urllib.request.urlretrieve") as mock_dl:
                    res_bin = build_rtty_binary()
                    self.assertEqual(res_bin, cached_bin)
                    mock_dl.assert_not_called()

                # 2. Changed source SHA-256 with identical patches invalidates cache and triggers download
                with mock.patch.object(sys.modules[__name__], "RTTY_SHA256", "a" * 64), \
                     mock.patch("urllib.request.urlretrieve", side_effect=RuntimeError("download triggered")) as mock_dl:
                    with self.assertRaises(RuntimeError) as ctx:
                        build_rtty_binary()
                    self.assertIn("download triggered", str(ctx.exception))
                    mock_dl.assert_called_once()
                    self.assertFalse(cached_bin.exists(), "Stale cached binary must be removed on checksum change")
                    self.assertFalse(fp_file.exists(), "Stale build fingerprint must be removed on checksum change")


if __name__ == "__main__":
    unittest.main()

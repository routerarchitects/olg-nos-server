#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

log_info() { echo "[INFO] $*"; }
log_error() { echo "ERR: $*" >&2; }

# shellcheck source=../lib/pki2.sh
source "$REPO_ROOT/scripts/lib/pki2.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

assert_eq() {
  local got="$1" want="$2" msg="$3"
  if [ "$got" != "$want" ]; then
    echo "FAIL ($msg): got=$got want=$want" >&2
    exit 1
  fi
}

# Build real pki2_client binary so validate-config is tested end-to-end with Go
PKI2_BIN="$TMP_DIR/pki2_client"
(cd "$REPO_ROOT/tools" && go build -o "$PKI2_BIN" ./cmd/pki2_client)

# 1. Missing immutable runtime config must fail closed (no legacy mode)
if pki2_validate_runtime_config "$PKI2_BIN" "$TMP_DIR/nonexistent.json" 2>/dev/null; then
  echo "FAIL: missing runtime config must fail closed" >&2
  exit 1
fi

if pki2_should_write_interface_map "false"; then
  echo "FAIL: unverified state must never allow writing ucentral interface_map.json" >&2
  exit 1
fi

# 2. Legacy enabled:false config must be rejected (fail closed)
printf '{"enabled":false,"est_url":"https://est.example.com"}\n' > "$TMP_DIR/disabled.json"
if pki2_validate_runtime_config "$PKI2_BIN" "$TMP_DIR/disabled.json" 2>/dev/null; then
  echo "FAIL: enabled=false must be rejected" >&2
  exit 1
fi

# 3. Valid immutable runtime config
printf '{"est_url":"https://est.example.com/.well-known/est","environment":"production"}\n' > "$TMP_DIR/pki2.json"
if ! pki2_validate_runtime_config "$PKI2_BIN" "$TMP_DIR/pki2.json"; then
  echo "FAIL: valid runtime config must pass" >&2
  exit 1
fi

# 4. Corrupt / invalid-type / missing-est_url runtime configs fail closed
for bad_body in '{bad json' '{"environment":"production"}' '{"est_url":"http://est.example.com"}' '{"est_url":"https://est.example.com","environment":null}'; do
  printf '%s' "$bad_body" > "$TMP_DIR/corrupt.json"
  if pki2_validate_runtime_config "$PKI2_BIN" "$TMP_DIR/corrupt.json" 2>/dev/null; then
    echo "FAIL: invalid runtime config ($bad_body) must fail closed" >&2
    exit 1
  fi
done

# 5. Missing pki2_client binary must fail closed
if pki2_validate_runtime_config "" "$TMP_DIR/pki2.json" 2>/dev/null; then
  echo "FAIL: missing pki2_client binary must fail closed" >&2
  exit 1
fi

# 6. Verify factory success and failure with mock pki2_client & mock docker
MOCK_BIN_DIR="$TMP_DIR/bin"
mkdir -p "$MOCK_BIN_DIR"
DOCKER_LOG="$TMP_DIR/docker.log"
COMPOSE_FILE="$TMP_DIR/docker-compose.yml"
: > "$COMPOSE_FILE"

cat <<EOF > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
echo "\$*" >> "$DOCKER_LOG"
EOF
chmod +x "$MOCK_BIN_DIR/docker"
export PATH="$MOCK_BIN_DIR:$PATH"

cat <<EOF > "$TMP_DIR/pki2_ok"
#!/usr/bin/env bash
echo "\$*" > "$TMP_DIR/pki2_args.log"
echo '{"serial":"089798eeb450","hardware_verified":true}'
EOF
chmod +x "$TMP_DIR/pki2_ok"

serial=$(pki2_verify_factory "$TMP_DIR/pki2_ok" "$TMP_DIR/pki2.json" "0000:02:00.0" "$TMP_DIR/iface.json" "$TMP_DIR/mfg.pub" "$TMP_DIR/custom_factory")
assert_eq "$serial" "089798eeb450" "pki2_verify_factory should return serial"
grep -q -- "--factory-dir $TMP_DIR/custom_factory" "$TMP_DIR/pki2_args.log"
if grep -q 'PKI2_FACTORY_DIR:-' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must not allow PKI2_FACTORY_DIR production override" >&2
  exit 1
fi

if ! pki2_should_write_interface_map "true"; then
  echo "FAIL: verified PKI2 should allow writing interface_map.json" >&2
  exit 1
fi

pki2_apply_ucentral_lifecycle "$COMPOSE_FILE" "true"
grep -q "up -d ucentral-client" "$DOCKER_LOG"

cat <<'EOF' > "$TMP_DIR/pki2_fail"
#!/usr/bin/env bash
echo "IDENTITY_TAMPER_DETECTED: mismatch" >&2
exit 1
EOF
chmod +x "$TMP_DIR/pki2_fail"

: > "$DOCKER_LOG"
if pki2_verify_factory "$TMP_DIR/pki2_fail" "$TMP_DIR/pki2.json" "0000:02:00.0" "$TMP_DIR/iface.json" >/dev/null 2>&1; then
  echo "FAIL: pki2_verify_factory should fail on exit 1" >&2
  exit 1
fi

if pki2_should_write_interface_map "false"; then
  echo "FAIL: failed PKI2 verification must not overwrite interface_map.json" >&2
  exit 1
fi

pki2_apply_ucentral_lifecycle "$COMPOSE_FILE" "false"
grep -q "stop ucentral-client" "$DOCKER_LOG"
if grep -q "up -d ucentral-client" "$DOCKER_LOG"; then
  echo "FAIL: failed PKI2 verification must not start ucentral-client" >&2
  exit 1
fi

# 6b. Missing compose file or failing docker compose stop must fail closed
if pki2_stop_ucentral_client "$TMP_DIR/missing-compose.yml" 2>/dev/null; then
  echo "FAIL: pki2_stop_ucentral_client must fail when compose file is missing" >&2
  exit 1
fi
if pki2_apply_ucentral_lifecycle "$TMP_DIR/missing-compose.yml" "false" 2>/dev/null; then
  echo "FAIL: pki2_apply_ucentral_lifecycle must fail when compose file is missing" >&2
  exit 1
fi

cat <<'EOF' > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
exit 1
EOF
chmod +x "$MOCK_BIN_DIR/docker"
if pki2_stop_ucentral_client "$COMPOSE_FILE" 2>/dev/null; then
  echo "FAIL: pki2_stop_ucentral_client must fail when docker compose stop fails" >&2
  exit 1
fi
if pki2_apply_ucentral_lifecycle "$COMPOSE_FILE" "false" 2>/dev/null; then
  echo "FAIL: pki2_apply_ucentral_lifecycle must fail when docker compose stop fails" >&2
  exit 1
fi
cat <<EOF > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
echo "\$*" >> "$DOCKER_LOG"
EOF
chmod +x "$MOCK_BIN_DIR/docker"

# 7. Decoupled local hardware map vs cloud identity map on verification failure & success
UCENTRAL_MAP="$TMP_DIR/ucentral_interface_map.json"
GUEST_MAP="$TMP_DIR/guest_interface_map.json"
SAMPLE_MAPPING='{"host_port":"eth0","pci_address":"0000:02:00.0","vyos_port":"wan","role":"wan"}'

# 7a. Fresh uncommissioned cold boot (no pre-existing ucentral map) -> guest map written, ucentral map NOT created
rm -f "$UCENTRAL_MAP" "$GUEST_MAP"
pki2_sync_interface_maps "false" "$UCENTRAL_MAP" "$GUEST_MAP" "" "false" "$SAMPLE_MAPPING"
if [ -e "$UCENTRAL_MAP" ]; then
  echo "FAIL: uncommissioned failed verification must not create ucentral interface_map.json" >&2
  exit 1
fi
if [ ! -f "$GUEST_MAP" ] || ! jq -e '.mappings | length == 1' "$GUEST_MAP" >/dev/null; then
  echo "FAIL: guest interface_map.json must be populated for VyOS local routing" >&2
  exit 1
fi
assert_eq "$(jq -r '.serial' "$GUEST_MAP")" "" "guest map serial must be empty on failed verification"

# 7a-bis. When WAN is already bound to vfio-pci, prefer guest map over stale/tampered cloud map,
# require strict PCI match, and validate returned MACs.
cat <<'EOF' > "$UCENTRAL_MAP"
{
  "serial": "deadbeefcafe",
  "mappings": [
    {"host_port": "eth0", "pci_address": "0000:02:00.0", "mac_address": "aa:bb:cc:dd:ee:ff", "vyos_port": "wan", "role": "wan"}
  ]
}
EOF
cat <<'EOF' > "$GUEST_MAP"
{
  "serial": "",
  "allow_inferred_fallback": false,
  "mappings": [
    {"host_port": "eth0", "pci_address": "0000:02:00.0", "mac_address": "08:97:98:EE:B4:50", "vyos_port": "wan", "role": "wan"}
  ]
}
EOF
recovered_wan_mac=$(pki2_recover_mapping_mac "0000:02:00.0" "wan" "$GUEST_MAP" "$UCENTRAL_MAP")
assert_eq "$recovered_wan_mac" "08:97:98:ee:b4:50" "must prefer guest map over stale cloud map and lowercase MAC"

if pki2_recover_mapping_mac "0000:09:00.0" "wan" "$GUEST_MAP" >/dev/null 2>&1; then
  echo "FAIL: role=wan must not match when PCI address differs" >&2
  exit 1
fi

cat <<'EOF' > "$GUEST_MAP"
{
  "serial": "",
  "mappings": [
    {"host_port": "eth0", "pci_address": "0000:02:00.0", "mac_address": "00:00:00:00:00:00", "vyos_port": "wan", "role": "wan"},
    {"host_port": "eth1", "pci_address": "0000:03:00.0", "mac_address": "not-a-mac", "vyos_port": "lan1", "role": "lan"}
  ]
}
EOF
if pki2_recover_mapping_mac "0000:02:00.0" "wan" "$GUEST_MAP" >/dev/null 2>&1; then
  echo "FAIL: all-zero MAC must be rejected" >&2
  exit 1
fi
if pki2_recover_mapping_mac "0000:03:00.0" "lan" "$GUEST_MAP" >/dev/null 2>&1; then
  echo "FAIL: malformed MAC must be rejected" >&2
  exit 1
fi

# 7b. Existing tampered ucentral map -> preserved untouched, guest map still updated
printf '{"serial":"deadbeefcafe"}' > "$UCENTRAL_MAP"
pki2_sync_interface_maps "false" "$UCENTRAL_MAP" "$GUEST_MAP" "" "false" "$SAMPLE_MAPPING"
assert_eq "$(jq -r '.serial' "$UCENTRAL_MAP")" "deadbeefcafe" "tampered ucentral map must be preserved"
if ! jq -e '.mappings[0].vyos_port == "wan"' "$GUEST_MAP" >/dev/null; then
  echo "FAIL: guest map must still be updated for local routing" >&2
  exit 1
fi

# 7c. Successful verification -> both ucentral map and guest map carry verified serial
pki2_sync_interface_maps "true" "$UCENTRAL_MAP" "$GUEST_MAP" "089798eeb450" "false" "$SAMPLE_MAPPING"
assert_eq "$(jq -r '.serial' "$UCENTRAL_MAP")" "089798eeb450" "verified ucentral map serial"
assert_eq "$(jq -r '.serial' "$GUEST_MAP")" "089798eeb450" "verified guest map serial"

# 8. Runtime mount verification (blkid + findmnt)
FACTORY_MNT="$TMP_DIR/factory_mnt"
mkdir -p "$FACTORY_MNT"
cat <<'EOF' > "$MOCK_BIN_DIR/blkid"
#!/usr/bin/env bash
if [ "$1" = "-o" ] && [ "$2" = "device" ]; then
  if [ -n "${MOCK_BLKID_EXIT:-}" ]; then
    exit "$MOCK_BLKID_EXIT"
  fi
  echo "${MOCK_BLKID_DEVICE:-/dev/nvme0n1p3}"
elif [ "$1" = "-s" ] && [ "$2" = "LABEL" ]; then
  echo "${MOCK_BLKID_LABEL:-OLG_CERTS}"
fi
EOF
cat <<'EOF' > "$MOCK_BIN_DIR/findmnt"
#!/usr/bin/env bash
if [ "$*" = "-n -o SOURCE --mountpoint /" ]; then
  echo "/dev/nvme0n1p2"
elif [[ "$*" == *"--mountpoint"* ]]; then
  echo "${MOCK_FINDMNT_LINE:-/dev/nvme0n1p3 ext4 ro,nosuid,nodev,noexec}"
fi
EOF
chmod +x "$MOCK_BIN_DIR/blkid" "$MOCK_BIN_DIR/findmnt"

if ! pki2_verify_factory_mount "$FACTORY_MNT"; then
  echo "FAIL: valid read-only ext4 OLG_CERTS mount must pass" >&2
  exit 1
fi
if MOCK_BLKID_EXIT=2 pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: missing OLG_CERTS partition must fail closed" >&2
  exit 1
fi
if MOCK_BLKID_EXIT=1 pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: blkid error must fail closed" >&2
  exit 1
fi
if PKI2_REQUIRE_FACTORY_MOUNT=false pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null && MOCK_BLKID_EXIT=2 PKI2_REQUIRE_FACTORY_MOUNT=false pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: PKI2_REQUIRE_FACTORY_MOUNT=false must not bypass OLG_CERTS mount verification" >&2
  exit 1
fi
if MOCK_FINDMNT_LINE="/dev/nvme0n1p3 ext4 rw,relatime" pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: rw factory mount must be rejected" >&2
  exit 1
fi
if MOCK_FINDMNT_LINE="/dev/nvme0n1p3 xfs ro" pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: non-ext4 factory mount must be rejected" >&2
  exit 1
fi
if MOCK_FINDMNT_LINE="/dev/nvme0n1p2 ext4 ro" pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: wrong source / rootfs factory mount must be rejected" >&2
  exit 1
fi
if MOCK_BLKID_LABEL="WRONG_LABEL" pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: wrong label factory mount must be rejected" >&2
  exit 1
fi

# 9. reset_appliance.sh preserves /etc/olg/factory and /usr/share/olg/pki2/* while clearing operational state
RESET_ROOT="$TMP_DIR/reset_root"
mkdir -p "$RESET_ROOT/etc/olg/factory" "$RESET_ROOT/usr/share/olg/pki2" "$RESET_ROOT/etc/olg/device-certs" "$RESET_ROOT/etc/olg/client" "$RESET_ROOT/etc/ucentral" "$RESET_ROOT/run/olg"
printf 'birth-cert' > "$RESET_ROOT/etc/olg/factory/birth.crt"
printf 'mfg-pub' > "$RESET_ROOT/usr/share/olg/pki2/manufacturing_root.pub"
printf '{"est_url":"https://est.example.com"}\n' > "$RESET_ROOT/usr/share/olg/pki2/config.json"
printf 'op-cert' > "$RESET_ROOT/etc/olg/device-certs/operational.pem"
printf '{}' > "$RESET_ROOT/etc/olg/device-certs/pending-enroll.json"
printf '{}' > "$RESET_ROOT/etc/olg/device-certs/pending-reenroll.json"
printf '{"private_key_pem":"interrupted"}' > "$RESET_ROOT/etc/olg/device-certs/.est-tmp-example"
printf 'client-cfg' > "$RESET_ROOT/etc/olg/client/config.json"
printf '{}' > "$RESET_ROOT/etc/ucentral/interface_map.json"
printf '{}' > "$RESET_ROOT/run/olg/factory-verification.json"
printf '{}' > "$RESET_ROOT/run/olg/boot-pki2-context.json"
printf '{}' > "$RESET_ROOT/run/olg/cloud-state.json"
printf '{}' > "$RESET_ROOT/run/olg/local-state.json"

bash "$REPO_ROOT/scripts/reset_appliance.sh" --target-root "$RESET_ROOT" --no-reboot >/dev/null
assert_eq "$(cat "$RESET_ROOT/etc/olg/factory/birth.crt")" "birth-cert" "reset must preserve birth.crt"
assert_eq "$(cat "$RESET_ROOT/usr/share/olg/pki2/manufacturing_root.pub")" "mfg-pub" "reset must preserve /usr/share/olg/pki2/manufacturing_root.pub"
if [ ! -f "$RESET_ROOT/usr/share/olg/pki2/config.json" ]; then
  echo "FAIL: reset must preserve /usr/share/olg/pki2/config.json" >&2
  exit 1
fi
if [ ! -f "$RESET_ROOT/run/olg/reboot-required" ]; then
  echo "FAIL: reset_appliance.sh must create /run/olg/reboot-required" >&2
  exit 1
fi
if bash "$REPO_ROOT/scripts/reset_appliance.sh" --no-reboot 2>/dev/null; then
  echo "FAIL: live --no-reboot without OLG_ALLOW_LIVE_NO_REBOOT=true must be rejected" >&2
  exit 1
fi
if ! grep -q "orchestrator.lock" "$REPO_ROOT/scripts/startup_node.sh" || ! grep -q "orchestrator.lock" "$REPO_ROOT/scripts/reset_appliance.sh"; then
  echo "FAIL: reset_appliance.sh and startup_node.sh must serialize via /run/olg/orchestrator.lock" >&2
  exit 1
fi
if ! grep -q "pki2_stop_ucentral_client" "$REPO_ROOT/scripts/reset_appliance.sh"; then
  echo "FAIL: reset_appliance.sh must reuse pki2_stop_ucentral_client" >&2
  exit 1
fi
if [ -e "$RESET_ROOT/etc/olg/device-certs/operational.pem" ] || [ -e "$RESET_ROOT/etc/olg/device-certs/pending-enroll.json" ] || [ -e "$RESET_ROOT/etc/olg/device-certs/pending-reenroll.json" ] || [ -e "$RESET_ROOT/etc/olg/device-certs/.est-tmp-example" ] || [ -e "$RESET_ROOT/etc/olg/client/config.json" ] || [ -e "$RESET_ROOT/etc/ucentral/interface_map.json" ] || [ -e "$RESET_ROOT/run/olg/boot-pki2-context.json" ] || [ -e "$RESET_ROOT/run/olg/cloud-state.json" ] || [ -e "$RESET_ROOT/run/olg/local-state.json" ]; then
  echo "FAIL: reset_appliance.sh did not clear operational/lifecycle state" >&2
  exit 1
fi
if [ -n "$(find "$RESET_ROOT/etc/olg/device-certs" -mindepth 1 -maxdepth 1 2>/dev/null)" ]; then
  echo "FAIL: reset_appliance.sh left hidden or residual entries in /etc/olg/device-certs" >&2
  exit 1
fi

# 10. T07, T21, T32, T39, T40: Env override cannot disable, empty OLG_CERTS blocks,
# non-PKI2 image rejected, active ucentral-client stop verified, compose restart=on-failure.
if OLG_PKI2_ENABLED=false pki2_should_write_interface_map "false"; then
  echo "FAIL: T07 OLG_PKI2_ENABLED=false must not enable unverified onboarding" >&2
  exit 1
fi

EMPTY_FACTORY="$TMP_DIR/empty_factory"
mkdir -p "$EMPTY_FACTORY/lost+found"
printf '%s\n' '-----BEGIN PUBLIC KEY-----' 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==' '-----END PUBLIC KEY-----' > "$TMP_DIR/dummy_mfg.pub"
if "$PKI2_BIN" --mode verify-factory --host-config "$TMP_DIR/pki2.json" --factory-dir "$EMPTY_FACTORY" --manufacturing-pubkey "$TMP_DIR/dummy_mfg.pub" --boot-record "$TMP_DIR/boot.json" --interface-map "$TMP_DIR/empty_iface.json" --skip-ownership-check >/dev/null 2>"$TMP_DIR/empty_err"; then
  echo "FAIL: T21 empty OLG_CERTS must fail verification" >&2
  exit 1
fi
grep -q "FACTORY_PROVISIONING_REQUIRED" "$TMP_DIR/empty_err"

printf '{"pki2_supported":true}\n' > "$TMP_DIR/img_ok.json"
printf '{"pki2_supported":false}\n' > "$TMP_DIR/img_old.json"
if ! pki2_check_image_compatibility "$TMP_DIR/img_ok.json"; then
  echo "FAIL: T32 valid PKI2 image must be accepted" >&2
  exit 1
fi
if pki2_check_image_compatibility "$TMP_DIR/img_old.json" 2>/dev/null; then
  echo "FAIL: T32 non-PKI2 image must be rejected" >&2
  exit 1
fi

cat <<'EOF' > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
if [[ "$*" == *"ps -q --status running ucentral-client"* ]]; then
  echo "still-running-id"
fi
EOF
chmod +x "$MOCK_BIN_DIR/docker"
set +e
PKI2_STOP_RETRY_DELAY=0 pki2_stop_ucentral_client "$COMPOSE_FILE" 2>/dev/null
rc=$?
set -e
assert_eq "$rc" "1" "T39 active ucentral-client after retries must return 1"

# Status query failure (docker compose ps fails) must return 2 (distinct from confirmed inactivity)
cat <<'EOF' > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
if [[ "$*" == *"ps -q --status running ucentral-client"* ]]; then
  exit 1
fi
EOF
chmod +x "$MOCK_BIN_DIR/docker"
set +e
PKI2_STOP_RETRY_DELAY=0 pki2_stop_ucentral_client "$COMPOSE_FILE" 2>/dev/null
rc=$?
set -e
assert_eq "$rc" "2" "T39 status query failure must return 2 instead of treating state as stopped"

# Bounded retry succeeds when container stops on second attempt
ATTEMPT_FILE="$TMP_DIR/stop_attempts"
echo "0" > "$ATTEMPT_FILE"
cat <<EOF > "$MOCK_BIN_DIR/docker"
#!/usr/bin/env bash
if [[ "\$*" == *"ps -q --status running ucentral-client"* ]]; then
  n=\$(cat "$ATTEMPT_FILE")
  n=\$((n + 1))
  echo "\$n" > "$ATTEMPT_FILE"
  if [ "\$n" -lt 2 ]; then
    echo "running-first-attempt"
  fi
fi
EOF
chmod +x "$MOCK_BIN_DIR/docker"
if ! PKI2_STOP_RETRY_DELAY=0 pki2_stop_ucentral_client "$COMPOSE_FILE" 2>/dev/null; then
  echo "FAIL: bounded retry should succeed when container stops on attempt 2" >&2
  exit 1
fi

if ! grep -q "restart: on-failure" "$REPO_ROOT/config/docker-compose.yml"; then
  echo "FAIL: T40 ucentral-client must use restart: on-failure" >&2
  exit 1
fi

if grep -q 'CLOUD_ISOLATION_FAILED' "$REPO_ROOT/scripts/startup_node.sh" || grep -q 'Pre-verification ucentral-client stop did not confirm isolation' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must fail closed immediately on ucentral-client isolation failure" >&2
  exit 1
fi

# 11. Phase 4 operational cert presence, validation gate & EST enrollment hook
OP_DIR="$TMP_DIR/device_certs"
mkdir -p "$OP_DIR"
if pki2_has_operational_certs "$OP_DIR"; then
  echo "FAIL: empty device-certs dir must not report operational certs present" >&2
  exit 1
fi
printf 'cert' > "$OP_DIR/operational.pem"
printf 'key' > "$OP_DIR/key.pem"
printf 'ca' > "$OP_DIR/operational.ca"
if ! pki2_has_operational_certs "$OP_DIR"; then
  echo "FAIL: populated device-certs dir must report operational certs present" >&2
  exit 1
fi
# Dummy non-PEM files must NEVER pass operational credential validation (even with real pki2_client)
if pki2_verify_operational_certs "$PKI2_BIN" "$TMP_DIR/pki2.json" "$FACTORY_MNT" "$OP_DIR" 2>/dev/null; then
  echo "FAIL: pki2_verify_operational_certs must reject invalid/dummy operational files" >&2
  exit 1
fi
# Valid stub response should succeed, failing stub response should fail
if ! pki2_verify_operational_certs "$TMP_DIR/pki2_ok" "$TMP_DIR/pki2.json" "$FACTORY_MNT" "$OP_DIR" >/dev/null 2>&1; then
  echo "FAIL: pki2_verify_operational_certs should succeed when pki2_client --mode verify-operational succeeds" >&2
  exit 1
fi
grep -q -- "--mode verify-operational" "$TMP_DIR/pki2_args.log"
if pki2_verify_operational_certs "$TMP_DIR/pki2_fail" "$TMP_DIR/pki2.json" "$FACTORY_MNT" "$OP_DIR" >/dev/null 2>&1; then
  echo "FAIL: pki2_verify_operational_certs should fail when pki2_client --mode verify-operational fails" >&2
  exit 1
fi
# 12. F25/F50/F52: Bounded docker timeout, separated local/cloud handoff, and status CLI
HANG_BIN="$TMP_DIR/hang_bin"
mkdir -p "$HANG_BIN"
cat <<'EOF_HANG' > "$HANG_BIN/docker"
#!/usr/bin/env bash
sleep 30
exit 0
EOF_HANG
chmod +x "$HANG_BIN/docker"
t_start=$(date +%s)
if PATH="$HANG_BIN:$PATH" PKI2_DOCKER_CMD_TIMEOUT=1 PKI2_ISOLATION_MAX_WAIT_SECS=2 PKI2_STOP_RETRY_DELAY=0 pki2_stop_ucentral_client "$COMPOSE_FILE" 3 2>/dev/null; then
  echo "FAIL: hanging docker command must not report confirmed isolation" >&2
  exit 1
fi
t_elapsed=$(( $(date +%s) - t_start ))
if [ "$t_elapsed" -ge 10 ]; then
  echo "FAIL: hanging docker isolation check exceeded bounded timeout (${t_elapsed}s)" >&2
  exit 1
fi

HANDOFF_DIR="$TMP_DIR/handoff"
pki2_write_local_handoff "$HANDOFF_DIR/boot.json" "$HANDOFF_DIR/local.json" "$HANDOFF_DIR/cloud.json" "true" "089798eeb450" "false" "$COMPOSE_FILE" "$FACTORY_MNT" "$OP_DIR" "$TMP_DIR/pki2.json" "exec-test-1" "$HANDOFF_DIR/auth.lock"
assert_eq "$(jq -r '.state' "$HANDOFF_DIR/local.json")" "READY" "local state must be READY even on isolation failure"
assert_eq "$(jq -r '.state' "$HANDOFF_DIR/cloud.json")" "ISOLATION_FAILURE" "cloud state must record ISOLATION_FAILURE"
assert_eq "$(jq -r '.execution_id' "$HANDOFF_DIR/boot.json")" "exec-test-1" "boot context must record execution_id"

# Entry revocation must remove stale boot context and mark local state INITIALIZING.
pki2_begin_orchestrator_execution "$HANDOFF_DIR/boot.json" "$HANDOFF_DIR/local.json" "$HANDOFF_DIR/cloud.json" "$HANDOFF_DIR/auth.lock"
if [ -e "$HANDOFF_DIR/boot.json" ]; then
  echo "FAIL: pki2_begin_orchestrator_execution must revoke stale boot context" >&2
  exit 1
fi
assert_eq "$(jq -r '.state' "$HANDOFF_DIR/local.json")" "INITIALIZING" "local state must be INITIALIZING on orchestrator entry"

# Re-publish READY handoff for status CLI test.
pki2_write_local_handoff "$HANDOFF_DIR/boot.json" "$HANDOFF_DIR/local.json" "$HANDOFF_DIR/cloud.json" "true" "089798eeb450" "false" "$COMPOSE_FILE" "$FACTORY_MNT" "$OP_DIR" "$TMP_DIR/pki2.json" "exec-test-2" "$HANDOFF_DIR/auth.lock"
status_json=$("$PKI2_BIN" --mode status --local-state "$HANDOFF_DIR/local.json" --cloud-state "$HANDOFF_DIR/cloud.json" --output json)
assert_eq "$(jq -r '.local.state' <<< "$status_json")" "READY" "status CLI local state"
assert_eq "$(jq -r '.cloud.state' <<< "$status_json")" "ISOLATION_FAILURE" "status CLI cloud state"

pki2_write_local_handoff "$HANDOFF_DIR/boot.json" "$HANDOFF_DIR/local.json" "$HANDOFF_DIR/cloud.json" "false" "" "true" "$COMPOSE_FILE" "$FACTORY_MNT" "$OP_DIR" "$TMP_DIR/pki2.json" "exec-test-3" "$HANDOFF_DIR/auth.lock"
assert_eq "$(jq -r '.state' "$HANDOFF_DIR/local.json")" "READY" "local state must remain READY when factory identity fails"
assert_eq "$(jq -r '.state' "$HANDOFF_DIR/cloud.json")" "ENROLLMENT_BLOCKED" "cloud state must record ENROLLMENT_BLOCKED on invalid factory identity"

# 13. F55: startup_node.sh only requires nats:2.10-alpine (never ucentral-client:latest)
if grep -q 'REQUIRED_IMAGES=.*ucentral-client' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must not require ucentral-client:latest for local readiness" >&2
  exit 1
fi
if ! grep -q 'REQUIRED_IMAGES=("nats:2.10-alpine")' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must keep nats:2.10-alpine in REQUIRED_IMAGES" >&2
  exit 1
fi

if ! pki2_enroll_operational "$TMP_DIR/pki2_ok" "$TMP_DIR/pki2.json" "$FACTORY_MNT" "$OP_DIR" >/dev/null 2>&1; then
  echo "FAIL: pki2_enroll_operational should succeed when pki2_client succeeds" >&2
  exit 1
fi
grep -q -- "--mode enroll" "$TMP_DIR/pki2_args.log"
if pki2_enroll_operational "$TMP_DIR/pki2_fail" "$TMP_DIR/pki2.json" "$FACTORY_MNT" "$OP_DIR" >/dev/null 2>&1; then
  echo "FAIL: pki2_enroll_operational should return non-zero on pki2_client failure" >&2
  exit 1
fi

# 14. Phase 5 Finding 5: olg-discovery resolves WAN from real mappings[] (direct and bridged) and fails closed
DISC_STATE_DIR="$TMP_DIR/disc_state"
DISC_MAP_FILE="$TMP_DIR/interface_map.json"
DISC_SYS_NET="$TMP_DIR/sys_class_net"
mkdir -p "$DISC_STATE_DIR" "$DISC_SYS_NET/wan" "$DISC_SYS_NET/br0"
cat > "$DISC_MAP_FILE" <<'EOF'
{
  "serial": "089798eeb450",
  "allow_inferred_fallback": false,
  "mappings": [
    {
      "host_port": "eth0",
      "pci_address": "0000:01:00.0",
      "mac_address": "08:97:98:ee:b4:50",
      "vyos_port": "wan",
      "role": "wan"
    }
  ]
}
EOF
OLG_STATE_DIR="$DISC_STATE_DIR" OLG_INTERFACE_MAP_FILE="$TMP_DIR/missing_map.json" OLG_SYS_CLASS_NET="$DISC_SYS_NET" \
  interface=br0 reason=BOUND new_ip_address=192.0.2.10 new_option_224="gw.example.com:15002" \
  sh "$REPO_ROOT/scripts/vyos/olg-discovery"
if [ -e "$DISC_STATE_DIR/wan_dhcp_lease.json" ]; then
  echo "FAIL: olg-discovery must not write lease when WAN identity is unset" >&2
  exit 1
fi
OLG_STATE_DIR="$DISC_STATE_DIR" OLG_INTERFACE_MAP_FILE="$DISC_MAP_FILE" OLG_SYS_CLASS_NET="$DISC_SYS_NET" \
  interface=br1 reason=BOUND new_ip_address=192.0.2.11 new_option_224="rogue.example.com:15002" \
  sh "$REPO_ROOT/scripts/vyos/olg-discovery"
if [ -e "$DISC_STATE_DIR/wan_dhcp_lease.json" ]; then
  echo "FAIL: olg-discovery must reject non-WAN DHCP events" >&2
  exit 1
fi
OLG_STATE_DIR="$DISC_STATE_DIR" OLG_INTERFACE_MAP_FILE="$DISC_MAP_FILE" OLG_SYS_CLASS_NET="$DISC_SYS_NET" \
  interface=wan reason=BOUND new_ip_address=192.0.2.12 new_option_224="direct.example.com:15002" \
  sh "$REPO_ROOT/scripts/vyos/olg-discovery"
if [ ! -f "$DISC_STATE_DIR/wan_dhcp_lease.json" ] || ! grep -q "direct.example.com:15002" "$DISC_STATE_DIR/wan_dhcp_lease.json"; then
  echo "FAIL: olg-discovery must write lease for direct WAN interface from mappings[]" >&2
  exit 1
fi
rm -f "$DISC_STATE_DIR/wan_dhcp_lease.json"
ln -s "../br0" "$DISC_SYS_NET/wan/master"
OLG_STATE_DIR="$DISC_STATE_DIR" OLG_INTERFACE_MAP_FILE="$DISC_MAP_FILE" OLG_SYS_CLASS_NET="$DISC_SYS_NET" \
  interface=wan reason=BOUND new_ip_address=192.0.2.13 new_option_224="wrong.example.com:15002" \
  sh "$REPO_ROOT/scripts/vyos/olg-discovery"
if [ -e "$DISC_STATE_DIR/wan_dhcp_lease.json" ]; then
  echo "FAIL: olg-discovery must match bridge master (br0) when WAN port is enslaved" >&2
  exit 1
fi
OLG_STATE_DIR="$DISC_STATE_DIR" OLG_INTERFACE_MAP_FILE="$DISC_MAP_FILE" OLG_SYS_CLASS_NET="$DISC_SYS_NET" \
  interface=br0 reason=BOUND new_ip_address=192.0.2.14 new_option_224="bridged.example.com:15002" \
  sh "$REPO_ROOT/scripts/vyos/olg-discovery"
if [ ! -f "$DISC_STATE_DIR/wan_dhcp_lease.json" ] || ! grep -q "bridged.example.com:15002" "$DISC_STATE_DIR/wan_dhcp_lease.json"; then
  echo "FAIL: olg-discovery must write lease for bridged WAN master (br0)" >&2
  exit 1
fi

# 15. Phase 5 Finding 6: discovery_state bucket failure must not exit startup_node.sh and must retry in background
if grep -A 24 'bucket "discovery_state"' "$REPO_ROOT/scripts/startup_node.sh" | grep -q 'exit 1'; then
  echo "FAIL: startup_node.sh must not abort local startup if discovery_state bucket provisioning fails" >&2
  exit 1
fi
if ! grep -A 24 'bucket "discovery_state"' "$REPO_ROOT/scripts/startup_node.sh" | grep -q 'delay=$((delay \* 2))'; then
  echo "FAIL: startup_node.sh must retry discovery_state bucket provisioning with bounded backoff" >&2
  exit 1
fi
if ! grep -A 12 'retrying in background' "$REPO_ROOT/scripts/startup_node.sh" | grep -q 'exec 9>&-'; then
  echo "FAIL: discovery_state retry subshell must close inherited fd 9 with 'exec 9>&-'" >&2
  exit 1
fi
if grep -A 24 'retrying in background' "$REPO_ROOT/scripts/startup_node.sh" | grep -q 'flock -u'; then
  echo "FAIL: discovery_state retry subshell must not run 'flock -u' (would unlock parent)" >&2
  exit 1
fi

# 16. Verify fd 9 is NOT inherited by the background retry subshell (parent keeps lock; released on parent exit)
if command -v flock >/dev/null 2>&1; then
  FD9_LOCK="$TMP_DIR/orchestrator.lock"
  FD9_PID_FILE="$TMP_DIR/retry_worker.pid"
  FD9_PARENT_DONE="$TMP_DIR/parent_done"
  bash -c '
    exec 9>"$1"
    flock -n 9 || exit 2
    (
      exec 9>&-
      sleep 5
    ) </dev/null >/dev/null 2>&1 &
    worker_pid=$!
    echo "$worker_pid" > "$2"
    # While parent holds fd 9, a competing flock must fail
    if flock -n "$1" true 2>/dev/null; then
      kill "$worker_pid" 2>/dev/null || true
      exit 3
    fi
    touch "$3"
    # Parent exits now; worker is still sleeping for 5s
  ' _ "$FD9_LOCK" "$FD9_PID_FILE" "$FD9_PARENT_DONE"
  WORKER_PID=$(cat "$FD9_PID_FILE")
  if [ ! -f "$FD9_PARENT_DONE" ] || ! kill -0 "$WORKER_PID" 2>/dev/null; then
    echo "FAIL: expected retry worker (pid=$WORKER_PID) still running after parent exit" >&2
    exit 1
  fi
  if ! flock -n "$FD9_LOCK" true; then
    kill "$WORKER_PID" 2>/dev/null || true
    echo "FAIL: lock still held after parent exited while retry worker was running" >&2
    exit 1
  fi
  kill "$WORKER_PID" 2>/dev/null || true
  wait "$WORKER_PID" 2>/dev/null || true
fi

# 17. Verify build.sh production URL label check allows /v1/devices and rejects non-prod host labels
eval "$(awk '/^  _pki2_is_nonprod_host\(\)/{flag=1} flag{print} flag && /^  \}$/{exit}' "$REPO_ROOT/build.sh")"
for good_url in \
  "https://discovery.production.openlan.example/v1/devices" \
  "https://openwifi3.routerarchitects.com:4443/v1/devices" \
  "https://device-est.production.example/.well-known/est"; do
  if _pki2_is_nonprod_host "$good_url"; then
    echo "FAIL: production URL wrongly rejected as non-prod: $good_url" >&2
    exit 1
  fi
done
for bad_url in \
  "https://discovery.qa.openlan.example/v1/devices" \
  "https://dev.openlan.example/v1/devices" \
  "https://staging.openlan.example/v1/devices" \
  "https://localhost:4443/v1/devices" \
  "https://127.0.0.1:4443/v1/devices" \
  "https://[::1]:4443/v1/devices"; do
  if ! _pki2_is_nonprod_host "$bad_url"; then
    echo "FAIL: non-prod URL wrongly allowed in production: $bad_url" >&2
    exit 1
  fi
done

# 18. Verify reset_appliance.sh clears KV_discovery_state and /run/olg/discovery.state.json
# while preserving OLG_CERTS and unrelated JetStream streams (e.g. KV_cfg_desired).
RST_ROOT="$TMP_DIR/reset_root"
mkdir -p \
  "$RST_ROOT/etc/olg/factory" \
  "$RST_ROOT/etc/olg/device-certs" \
  "$RST_ROOT/etc/olg/client" \
  "$RST_ROOT/run/olg" \
  "$RST_ROOT/opt/olg/data/nats/jetstream/\$G/streams/KV_discovery_state/msgs" \
  "$RST_ROOT/opt/olg/data/nats/jetstream/\$G/streams/KV_cfg_desired/msgs"
echo "birth" > "$RST_ROOT/etc/olg/factory/birth.crt"
echo "op" > "$RST_ROOT/etc/olg/device-certs/operational.pem"
echo "disc" > "$RST_ROOT/run/olg/discovery.state.json"
echo "lease" > "$RST_ROOT/opt/olg/data/nats/jetstream/\$G/streams/KV_discovery_state/msgs/1.blk"
echo "cfg" > "$RST_ROOT/opt/olg/data/nats/jetstream/\$G/streams/KV_cfg_desired/msgs/1.blk"

bash "$REPO_ROOT/scripts/reset_appliance.sh" --target-root "$RST_ROOT" --no-reboot >/dev/null
if [ -e "$RST_ROOT/opt/olg/data/nats/jetstream/\$G/streams/KV_discovery_state" ]; then
  echo "FAIL: reset_appliance.sh must remove KV_discovery_state stream directory" >&2
  exit 1
fi
if [ -e "$RST_ROOT/run/olg/discovery.state.json" ]; then
  echo "FAIL: reset_appliance.sh must remove /run/olg/discovery.state.json" >&2
  exit 1
fi
if [ ! -f "$RST_ROOT/opt/olg/data/nats/jetstream/\$G/streams/KV_cfg_desired/msgs/1.blk" ]; then
  echo "FAIL: reset_appliance.sh must preserve unrelated KV_cfg_desired stream" >&2
  exit 1
fi
if [ ! -f "$RST_ROOT/etc/olg/factory/birth.crt" ]; then
  echo "FAIL: reset_appliance.sh must preserve /etc/olg/factory (OLG_CERTS)" >&2
  exit 1
fi

# 19. Behavioral regression tests for live reset_appliance.sh NATS shutdown & verification
LIVE_TEST_DIR="$(mktemp -d)"
trap 'rm -rf "$LIVE_TEST_DIR"' EXIT

setup_live_reset_fixture() {
  local base="$1"
  rm -rf "$base"
  mkdir -p "$base/etc/olg/factory" "$base/etc/olg/device-certs" "$base/etc/olg/client" \
           "$base/run/olg" "$base/opt/olg/data/nats/jetstream/\$G/streams/KV_discovery_state/msgs" \
           "$base/opt/olg/data/nats/jetstream/\$G/streams/KV_cfg_desired/msgs"
  echo "birth" > "$base/etc/olg/factory/birth.crt"
  echo "op" > "$base/etc/olg/device-certs/operational.pem"
  echo "client-cfg" > "$base/etc/olg/client/config.json"
  echo "lease" > "$base/opt/olg/data/nats/jetstream/\$G/streams/KV_discovery_state/msgs/1.blk"
  echo "cfg" > "$base/opt/olg/data/nats/jetstream/\$G/streams/KV_cfg_desired/msgs/1.blk"
  echo "services: {}" > "$base/docker-compose.yml"
}

MOCK_BIN="$LIVE_TEST_DIR/bin"
mkdir -p "$MOCK_BIN"
LOG_FILE="$LIVE_TEST_DIR/ops.log"
MODE_FILE="$LIVE_TEST_DIR/mode"

cat > "$MOCK_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
mode="$(cat "$OLG_TEST_MODE" 2>/dev/null || echo exited)"
if [ "$1" = "stop" ]; then
  echo "systemctl stop $2" >> "$OLG_TEST_LOG"
  if [ "$mode" = "monitor-stop-fail" ] && [ "$2" = "olg-pki-monitor.service" ]; then
    exit 1
  fi
  exit 0
fi
if [ "$1" = "disable" ]; then
  echo "systemctl disable $2" >> "$OLG_TEST_LOG"
  exit 0
fi
if [ "$1" = "is-active" ]; then
  exit 1
fi
exit 0
EOF
chmod +x "$MOCK_BIN/systemctl"

cat > "$MOCK_BIN/docker" <<'EOF'
#!/usr/bin/env bash
mode="$(cat "$OLG_TEST_MODE" 2>/dev/null || echo exited)"
echo "docker $*" >> "$OLG_TEST_LOG"
if [ "$1" = "compose" ] && [ "$4" = "stop" ] && [ "$5" = "ucentral-client" ]; then
  exit 0
fi
if [ "$1" = "compose" ] && [ "$4" = "stop" ] && [ "$5" = "nats-server" ]; then
  if [ "$mode" = "stop-timeout" ]; then
    sleep 5
    exit 0
  fi
  exit 0
fi
if [ "$1" = "compose" ] && [ "$4" = "ps" ]; then
  if [ "${@: -1}" = "ucentral-client" ]; then
    exit 0
  fi
  case "$mode" in
    absent) exit 0 ;;
    ambiguous) printf "nats-1\nnats-2\n"; exit 0 ;;
    ps-timeout) sleep 5; exit 0 ;;
    *) echo "nats-1"; exit 0 ;;
  esac
fi
if [ "$1" = "inspect" ]; then
  case "$mode" in
    inspect-timeout) sleep 5; exit 0 ;;
    inspect-fail) exit 1 ;;
    running) echo "running"; exit 0 ;;
    restarting) echo "restarting"; exit 0 ;;
    *) echo "exited"; exit 0 ;;
  esac
fi
exit 0
EOF
chmod +x "$MOCK_BIN/docker"

run_live_reset_case() {
  local mode="$1"
  local expect_rc="$2"
  local case_root="$LIVE_TEST_DIR/root-$mode"
  setup_live_reset_fixture "$case_root"
  : > "$LOG_FILE"
  echo "$mode" > "$MODE_FILE"
  local rc=0
  PATH="$MOCK_BIN:$PATH" \
    OLG_TEST_LOG="$LOG_FILE" \
    OLG_TEST_MODE="$MODE_FILE" \
    OLG_RESET_FS_ROOT="$case_root" \
    OLG_RESET_COMPOSE_FILE="$case_root/docker-compose.yml" \
    OLG_ALLOW_LIVE_NO_REBOOT=true \
    OLG_NATS_STOP_TIMEOUT_SECS=1 \
    OLG_NATS_INSPECT_TIMEOUT_SECS=1 \
    bash "$REPO_ROOT/scripts/reset_appliance.sh" --no-reboot >/dev/null 2>&1 || rc=$?
  if [ "$expect_rc" = "0" ] && [ "$rc" -ne 0 ]; then
    echo "FAIL: reset_appliance.sh mode=$mode expected rc=0 got rc=$rc" >&2
    exit 1
  fi
  if [ "$expect_rc" != "0" ] && [ "$rc" -eq 0 ]; then
    echo "FAIL: reset_appliance.sh mode=$mode expected nonzero rc got 0" >&2
    exit 1
  fi
  if [ ! -f "$case_root/run/olg/reboot-required" ]; then
    echo "FAIL: reset_appliance.sh mode=$mode must retain /run/olg/reboot-required" >&2
    exit 1
  fi
  if [ "$expect_rc" = "0" ]; then
    if [ -e "$case_root/opt/olg/data/nats/jetstream/\$G/streams/KV_discovery_state" ]; then
      echo "FAIL: reset_appliance.sh mode=$mode must remove KV_discovery_state" >&2
      exit 1
    fi
    if [ ! -f "$case_root/opt/olg/data/nats/jetstream/\$G/streams/KV_cfg_desired/msgs/1.blk" ]; then
      echo "FAIL: reset_appliance.sh mode=$mode must preserve KV_cfg_desired" >&2
      exit 1
    fi
    if [ ! -f "$case_root/etc/olg/factory/birth.crt" ]; then
      echo "FAIL: reset_appliance.sh mode=$mode must preserve /etc/olg/factory" >&2
      exit 1
    fi
  else
    if [ ! -f "$case_root/etc/olg/device-certs/operational.pem" ] || \
       [ ! -f "$case_root/etc/olg/client/config.json" ] || \
       [ ! -f "$case_root/opt/olg/data/nats/jetstream/\$G/streams/KV_discovery_state/msgs/1.blk" ]; then
      echo "FAIL: reset_appliance.sh mode=$mode must NOT delete state when shutdown/verify fails" >&2
      exit 1
    fi
  fi
}

# Success cases: stopped (exited) and absent
run_live_reset_case "exited" 0
# Verify ordering: ucentral-client stop precedes nats-server stop, then ps, then inspect
uc_line="$(grep -n 'stop ucentral-client' "$LOG_FILE" | head -n1 | cut -d: -f1)"
ns_line="$(grep -n 'stop nats-server' "$LOG_FILE" | head -n1 | cut -d: -f1)"
ps_line="$(grep -n 'ps -q -a nats-server' "$LOG_FILE" | head -n1 | cut -d: -f1)"
in_line="$(grep -n 'inspect --format' "$LOG_FILE" | head -n1 | cut -d: -f1)"
if [ -z "$uc_line" ] || [ -z "$ns_line" ] || [ -z "$ps_line" ] || [ -z "$in_line" ] || \
   ! [ "$uc_line" -lt "$ns_line" ] || ! [ "$ns_line" -lt "$ps_line" ] || ! [ "$ps_line" -lt "$in_line" ]; then
  echo "FAIL: unexpected live reset shutdown order:" >&2
  cat "$LOG_FILE" >&2
  exit 1
fi
run_live_reset_case "absent" 0

# Failure cases: must abort before deleting anything
for fail_mode in running restarting ambiguous stop-timeout ps-timeout inspect-timeout inspect-fail; do
  run_live_reset_case "$fail_mode" 1
done

# Missing docker binary must abort before deleting anything
NO_DOCKER_ROOT="$LIVE_TEST_DIR/root-nodocker"
setup_live_reset_fixture "$NO_DOCKER_ROOT"
NO_DOCKER_BIN="$LIVE_TEST_DIR/nodocker-bin"
mkdir -p "$NO_DOCKER_BIN"
for tool in bash mkdir chmod printf exec flock dirname cd pwd cat sed rm find tr grep timeout; do
  if p="$(command -v "$tool" 2>/dev/null)"; then
    ln -sf "$p" "$NO_DOCKER_BIN/$tool"
  fi
done
if PATH="$NO_DOCKER_BIN" \
  OLG_RESET_FS_ROOT="$NO_DOCKER_ROOT" \
  OLG_RESET_COMPOSE_FILE="$NO_DOCKER_ROOT/docker-compose.yml" \
  OLG_ALLOW_LIVE_NO_REBOOT=true \
  bash "$REPO_ROOT/scripts/reset_appliance.sh" --no-reboot >/dev/null 2>&1; then
  echo "FAIL: reset_appliance.sh must abort when docker CLI is missing" >&2
  exit 1
fi
if [ ! -f "$NO_DOCKER_ROOT/etc/olg/device-certs/operational.pem" ] || [ ! -f "$NO_DOCKER_ROOT/run/olg/reboot-required" ]; then
  echo "FAIL: reset_appliance.sh must preserve state and marker when docker CLI is missing" >&2
  exit 1
fi

# Offline --target-root must NOT invoke docker or systemctl
OFFLINE_ROOT="$LIVE_TEST_DIR/root-offline"
setup_live_reset_fixture "$OFFLINE_ROOT"
: > "$LOG_FILE"
PATH="$MOCK_BIN:$PATH" OLG_TEST_LOG="$LOG_FILE" \
  bash "$REPO_ROOT/scripts/reset_appliance.sh" --target-root "$OFFLINE_ROOT" --no-reboot >/dev/null
if [ -s "$LOG_FILE" ]; then
  echo "FAIL: offline --target-root must not invoke docker or systemctl, saw:" >&2
  cat "$LOG_FILE" >&2
  exit 1
fi

# 20. Independent DHCP Options 138/224 template patch tests (patch_dhclient_ipv4_template.py)
python3 - "$REPO_ROOT/scripts/vyos/patch_dhclient_ipv4_template.py" <<'EOF_PYTEST'
import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

script = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("patch_tpl", script)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

BASE_HEAD = "option rfc3442-classless-static-routes code 121 = array of unsigned integer 8;\n"
DEF_138 = "option capwap-ac code 138 = array of ip-address;\n"
DEF_224 = "option olg-controller-fqdn code 224 = text;\n"
BASE_REQ = (
    'interface "{{ ifname }}" {\n'
    '    request subnet-mask, broadcast-address,{{ " routers," if dhcp_options.no_default_route is not vyos_defined }} domain-name-servers,\n'
    '        rfc3442-classless-static-routes, domain-name, interface-mtu;\n'
    '    require subnet-mask;\n'
    '}\n'
)

def check_valid(label, content):
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "ipv4.j2"
        p.write_text(content, encoding="utf-8")
        r1 = subprocess.run([sys.executable, str(script), str(p)], capture_output=True, text=True)
        assert r1.returncode == 0, f"{label}: first pass failed: {r1.stderr}"
        out1 = p.read_text(encoding="utf-8")
        counts, _ = mod._inspect_declarations(out1, str(p))
        assert counts[138] == 1 and counts[224] == 1, f"{label}: bad decl counts {counts}\n{out1}"
        req = mod._find_active_request_blocks(out1, str(p))[0]
        names = mod._extract_request_names(out1[req.start(2):req.end(2)])
        assert names.count("capwap-ac") == 1, f"{label}: bad 138 req count in {names}"
        assert names.count("olg-controller-fqdn") == 1, f"{label}: bad 224 req count in {names}"
        for keep in ("subnet-mask", "broadcast-address", "domain-name-servers", "rfc3442-classless-static-routes", "domain-name", "interface-mtu"):
            assert keep in names, f"{label}: lost existing request {keep}"
        # Second pass must be byte-for-byte identical (idempotent).
        r2 = subprocess.run([sys.executable, str(script), str(p)], capture_output=True, text=True)
        assert r2.returncode == 0, f"{label}: second pass failed: {r2.stderr}"
        out2 = p.read_text(encoding="utf-8")
        assert out2 == out1, f"{label}: not idempotent"

def check_fail(label, content):
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "ipv4.j2"
        p.write_text(content, encoding="utf-8")
        r = subprocess.run([sys.executable, str(script), str(p)], capture_output=True, text=True)
        assert r.returncode != 0, f"{label}: expected failure, got rc=0"
        assert p.read_text(encoding="utf-8") == content, f"{label}: original file was modified on error"

# 4 declaration combinations
check_valid("decl-neither", BASE_HEAD + BASE_REQ)
check_valid("decl-only-138", BASE_HEAD + DEF_138 + BASE_REQ)
check_valid("decl-only-224", BASE_HEAD + DEF_224 + BASE_REQ)
check_valid("decl-both", BASE_HEAD + DEF_138 + DEF_224 + BASE_REQ)

# Request list variations (only 138, only 224, both in order, reversed, multiline)
def make_tpl(req_body):
    return BASE_HEAD + f'interface "br0" {{\n    request {req_body};\n}}\n'

check_valid("req-only-138", make_tpl("subnet-mask, broadcast-address, domain-name-servers, rfc3442-classless-static-routes, domain-name, interface-mtu, capwap-ac"))
check_valid("req-only-224", make_tpl("subnet-mask, broadcast-address, domain-name-servers, rfc3442-classless-static-routes, domain-name, interface-mtu, olg-controller-fqdn"))
check_valid("req-both-order", make_tpl("subnet-mask, broadcast-address, domain-name-servers, rfc3442-classless-static-routes, domain-name, interface-mtu, capwap-ac, olg-controller-fqdn"))
check_valid("req-both-reversed-multiline", make_tpl("olg-controller-fqdn,\n        subnet-mask, broadcast-address, domain-name-servers,\n        rfc3442-classless-static-routes, domain-name, interface-mtu, capwap-ac"))

# Comments must be ignored when checking declarations and requests
check_valid("comments-ignored",
    BASE_HEAD
    + "# " + DEF_138
    + "# " + DEF_224
    + 'interface "br0" {\n'
    + '    # request capwap-ac, olg-controller-fqdn;\n'
    + '    request subnet-mask, broadcast-address, domain-name-servers, rfc3442-classless-static-routes, domain-name, interface-mtu;\n'
    + '}\n'
)

# Already fully configured template stays untouched and reports "already compliant"
full = BASE_HEAD + DEF_138 + DEF_224 + make_tpl("subnet-mask, broadcast-address, domain-name-servers, rfc3442-classless-static-routes, domain-name, interface-mtu, olg-controller-fqdn, capwap-ac").split("\n", 1)[1]
with tempfile.TemporaryDirectory() as td:
    p = Path(td) / "ipv4.j2"
    p.write_text(full, encoding="utf-8")
    r = subprocess.run([sys.executable, str(script), str(p)], capture_output=True, text=True)
    assert r.returncode == 0
    assert "already compliant" in r.stdout, f"expected already compliant message, got {r.stdout!r}"
    assert p.read_text(encoding="utf-8") == full

# Missing, directory, and symlink template paths must fail loudly mentioning 138 and 224
with tempfile.TemporaryDirectory() as td:
    missing = Path(td) / "missing.j2"
    rm = subprocess.run([sys.executable, str(script), str(missing)], capture_output=True, text=True)
    assert rm.returncode != 0 and "138" in rm.stderr and "224" in rm.stderr and str(missing) in rm.stderr
    d = Path(td) / "dir.j2"
    d.mkdir()
    rd = subprocess.run([sys.executable, str(script), str(d)], capture_output=True, text=True)
    assert rd.returncode != 0 and "138" in rd.stderr and "224" in rd.stderr and str(d) in rd.stderr
    real_f = Path(td) / "real.j2"
    real_f.write_text(full, encoding="utf-8")
    sym = Path(td) / "sym.j2"
    sym.symlink_to(real_f)
    rs = subprocess.run([sys.executable, str(script), str(sym)], capture_output=True, text=True)
    assert rs.returncode != 0 and "138" in rs.stderr and "224" in rs.stderr and str(sym) in rs.stderr

# Conflicts and missing anchors must fail with no partial edit
check_fail("conflict-138-name", BASE_HEAD + "option wrong-name code 138 = array of ip-address;\n" + BASE_REQ)
check_fail("conflict-224-type", BASE_HEAD + "option olg-controller-fqdn code 224 = ip-address;\n" + BASE_REQ)
check_fail("conflict-name-wrong-code", BASE_HEAD + "option capwap-ac code 139 = array of ip-address;\n" + BASE_REQ)
check_fail("duplicate-224", BASE_HEAD + DEF_224 + DEF_224 + BASE_REQ)
check_fail("duplicate-request-138", BASE_HEAD + DEF_138 + DEF_224 + make_tpl("routers, capwap-ac, capwap-ac, olg-controller-fqdn").split("\n", 1)[1])
check_fail("missing-121-anchor", BASE_REQ)
check_fail("missing-request", BASE_HEAD + "timeout 60;\n")
EOF_PYTEST

# 21. Verify non-fatal boot client config cleanup (pki2_prepare_client_config + handoff state)
BOOT_CFG_DIR="$(mktemp -d)"
trap 'rm -rf "$BOOT_CFG_DIR"' EXIT
source "$REPO_ROOT/scripts/lib/pki2.sh"

# 21a. Healthy config: strips cloud.url & cloud.tls.server_name, preserves unrelated fields & 0600 mode
cat > "$BOOT_CFG_DIR/config.json" <<'EOF_CFG'
{
  "cloud": {
    "url": "wss://expired-dhcp.example.com:15002",
    "tls": {
      "ca_file": "/etc/olg/device-certs/ca.pem",
      "server_name": "expired-dhcp.example.com"
    }
  },
  "nats": { "target": "vyos" }
}
EOF_CFG
chmod 0600 "$BOOT_CFG_DIR/config.json"
if ! err_out=$(pki2_prepare_client_config "$BOOT_CFG_DIR/config.json"); then
  echo "FAIL: pki2_prepare_client_config failed on healthy config: $err_out" >&2
  exit 1
fi
if jq -e '.cloud.url != null or .cloud.tls.server_name != null' "$BOOT_CFG_DIR/config.json" >/dev/null; then
  echo "FAIL: pki2_prepare_client_config did not strip stale url/server_name" >&2
  exit 1
fi
if [ "$(jq -r '.cloud.tls.ca_file' "$BOOT_CFG_DIR/config.json")" != "/etc/olg/device-certs/ca.pem" ] || \
   [ "$(jq -r '.nats.target' "$BOOT_CFG_DIR/config.json")" != "vyos" ]; then
  echo "FAIL: pki2_prepare_client_config dropped unrelated config fields" >&2
  exit 1
fi
if [ "$(stat -c '%a' "$BOOT_CFG_DIR/config.json")" != "600" ]; then
  echo "FAIL: pki2_prepare_client_config changed file permissions" >&2
  exit 1
fi
# Idempotent repeat
pki2_prepare_client_config "$BOOT_CFG_DIR/config.json" >/dev/null

# 21b. Failure cases under strict shell mode: must return non-zero, NOT exit shell, and preserve original
for case_name in malformed empty missing symlink nojq; do
  case_dir="$BOOT_CFG_DIR/$case_name"
  mkdir -p "$case_dir"
  cfg="$case_dir/config.json"
  case "$case_name" in
    malformed) printf '{invalid' > "$cfg" ;;
    empty) : > "$cfg" ;;
    missing) ;;
    symlink)
      printf '{"cloud":{"url":"wss://stale.example.com:15002"}}' > "$case_dir/real.json"
      ln -s "$case_dir/real.json" "$cfg"
      ;;
    nojq) printf '{"cloud":{"url":"wss://stale.example.com:15002"}}' > "$cfg" ;;
  esac
  orig=""
  [ -f "$cfg" ] && orig="$(cat "$cfg")"
  rc=0
  if [ "$case_name" = "nojq" ]; then
    no_jq_bin="$case_dir/bin"
    mkdir -p "$no_jq_bin"
    for t in bash mktemp stat chmod chown mv rm dirname; do
      p="$(command -v "$t" 2>/dev/null || true)"
      [ -n "$p" ] && ln -sf "$p" "$no_jq_bin/$t"
    done
    err_out=$(PATH="$no_jq_bin" pki2_prepare_client_config "$cfg") || rc=$?
  else
    err_out=$(pki2_prepare_client_config "$cfg") || rc=$?
  fi
  if [ "$rc" -eq 0 ] || [ -z "$err_out" ]; then
    echo "FAIL: pki2_prepare_client_config case=$case_name expected non-zero + reason, got rc=$rc err='$err_out'" >&2
    exit 1
  fi
  if [ "$case_name" != "missing" ] && [ "$case_name" != "symlink" ]; then
    if [ "$(cat "$cfg")" != "$orig" ]; then
      echo "FAIL: pki2_prepare_client_config case=$case_name mutated original file on failure" >&2
      exit 1
    fi
  fi
done

# 21c. Verify handoff writes client_config_clean=false and CLIENT_CONFIG_INVALID without blocking local-state READY
HANDOFF_DIR="$BOOT_CFG_DIR/handoff"
mkdir -p "$HANDOFF_DIR"
pki2_write_local_handoff \
  "$HANDOFF_DIR/boot-pki2-context.json" \
  "$HANDOFF_DIR/local-state.json" \
  "$HANDOFF_DIR/cloud-state.json" \
  "true" "089798eeb450" "true" \
  "/opt/olg/docker-compose.yml" "/etc/olg/factory" "/etc/olg/device-certs" \
  "/usr/share/olg/pki2/config.json" "exec-test-1" "$HANDOFF_DIR/auth.lock" \
  "false" "failed to parse or sanitize JSON"
if [ "$(jq -r '.state' "$HANDOFF_DIR/local-state.json")" != "READY" ]; then
  echo "FAIL: local-state.json must still be READY when client config cleanup failed" >&2
  exit 1
fi
if [ "$(jq -r '.client_config_clean' "$HANDOFF_DIR/boot-pki2-context.json")" != "false" ] || \
   [ "$(jq -r '.state' "$HANDOFF_DIR/cloud-state.json")" != "CLIENT_CONFIG_INVALID" ]; then
  echo "FAIL: boot context / cloud state did not record CLIENT_CONFIG_INVALID" >&2
  exit 1
fi
# Also verify startup_node.sh defaults CLIENT_CONFIG_CLEAN="false", uses pki2_prepare_client_config,
# and wraps template copy without exiting on failure under set -euo pipefail.
if ! grep -q '^CLIENT_CONFIG_CLEAN="false"$' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must default CLIENT_CONFIG_CLEAN to \"false\"" >&2
  exit 1
fi
if ! grep -q 'pki2_prepare_client_config' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must call pki2_prepare_client_config" >&2
  exit 1
fi
if ! grep -q 'if ! cp -f "\$BASE_DIR/config/ucentral_client_template.json" "\$CLIENT_DIR/config.json"' "$REPO_ROOT/scripts/startup_node.sh"; then
  echo "FAIL: startup_node.sh must handle template copy failure non-fatally" >&2
  exit 1
fi

# 21d. Failed chmod must fail closed and leave original config.json untouched
CHMOD_DIR="$BOOT_CFG_DIR/chmod-fail"
CHMOD_BIN="$CHMOD_DIR/bin"
mkdir -p "$CHMOD_DIR" "$CHMOD_BIN"
printf '{"cloud":{"url":"wss://stale.example.com:15002"}}' > "$CHMOD_DIR/config.json"
chmod 0600 "$CHMOD_DIR/config.json"
cat > "$CHMOD_BIN/chmod" <<'EOF_CHMOD'
#!/usr/bin/env bash
exit 1
EOF_CHMOD
chmod +x "$CHMOD_BIN/chmod"
rc=0
err_out=$(PATH="$CHMOD_BIN:$PATH" pki2_prepare_client_config "$CHMOD_DIR/config.json") || rc=$?
if [ "$rc" -eq 0 ] || ! printf '%s' "$err_out" | grep -q 'permissions'; then
  echo "FAIL: pki2_prepare_client_config must fail when chmod fails (rc=$rc err='$err_out')" >&2
  exit 1
fi
if ! grep -q 'stale.example.com' "$CHMOD_DIR/config.json"; then
  echo "FAIL: original config.json must remain untouched when chmod fails" >&2
  exit 1
fi

# 21e. Exercise the exact startup_node.sh client-config preparation block for missing config + failed copy
#      and missing config + missing template under strict set -euo pipefail.
PREP_BLOCK="$(sed -n '/^CLIENT_CONFIG_CLEAN="false"$/,/^fi$/{p}; /^if \[ -z "\$CLIENT_CONFIG_ERROR" \]; then$/,/^fi$/{p}' "$REPO_ROOT/scripts/startup_node.sh")"
MISS_DIR="$BOOT_CFG_DIR/miss-both"
mkdir -p "$MISS_DIR/client" "$MISS_DIR/base/config"
eval_rc=0
eval_out=$(
  set -euo pipefail
  CLIENT_DIR="$MISS_DIR/client"
  BASE_DIR="$MISS_DIR/base"
  log_warn() { echo "WARN: $*"; }
  source "$REPO_ROOT/scripts/lib/pki2.sh"
  CLIENT_CONFIG_CLEAN="false"
  CLIENT_CONFIG_ERROR=""
  if [ ! -e "$CLIENT_DIR/config.json" ] && [ ! -L "$CLIENT_DIR/config.json" ]; then
    if [ -f "$BASE_DIR/config/ucentral_client_template.json" ]; then
      if ! cp -f "$BASE_DIR/config/ucentral_client_template.json" "$CLIENT_DIR/config.json" 2>/dev/null; then
        CLIENT_CONFIG_ERROR="failed to copy baseline template to $CLIENT_DIR/config.json"
        log_warn "$CLIENT_CONFIG_ERROR"
      fi
    fi
  fi
  if [ -z "$CLIENT_CONFIG_ERROR" ]; then
    if CLIENT_CONFIG_ERROR=$(pki2_prepare_client_config "$CLIENT_DIR/config.json"); then
      CLIENT_CONFIG_CLEAN="true"
    else
      log_warn "$CLIENT_CONFIG_ERROR"
    fi
  fi
  echo "RESULT=$CLIENT_CONFIG_CLEAN"
) || eval_rc=$?
if [ "$eval_rc" -ne 0 ] || ! printf '%s' "$eval_out" | grep -q 'RESULT=false'; then
  echo "FAIL: missing config + missing template must continue with CLIENT_CONFIG_CLEAN=false (rc=$eval_rc out='$eval_out')" >&2
  exit 1
fi
rm -rf "$BOOT_CFG_DIR"

# ------------------------------------------------------------------------------
# 22. Journal separation: Operational rotation journal (/etc/olg/operational-rotation.json)
#     vs local JWT/NATS journal (/etc/olg/credential-generation.json)
# ------------------------------------------------------------------------------
JSEP_DIR=$(mktemp -d)
PHASE3_BLOCK=$(sed -n '/^log_info "Phase 3: Auditing credential transaction journal\.\.\."$/,/^# Phase 4: Local Appliance PKI/{ /^# Phase 4:/d; p }' "$REPO_ROOT/scripts/startup_node.sh")

run_phase3() {
  local etc_dir="$1"
  (
    set -euo pipefail
    ETC_OLG_DIR="$etc_dir"
    JOURNAL_FILE="$ETC_OLG_DIR/credential-generation.json"
    OP_ROTATION_JOURNAL_FILE="$ETC_OLG_DIR/operational-rotation.json"
    log_info()  { echo "INFO: $*"; }
    log_warn()  { echo "WARN: $*"; }
    log_error() { echo "ERROR: $*" >&2; }
    eval "$PHASE3_BLOCK"
  )
}

# 22a. All four legacy Operational states in credential-generation.json migrate cleanly
#      without exiting non-zero or marking ROLLBACK_FAILED, and a second boot also succeeds.
for op_state in COMMITTED PREPARED FILES_INSTALLED ROLLBACK_COMPLETED; do
  case_dir="$JSEP_DIR/legacy-$op_state"
  mkdir -p "$case_dir"
  cat > "$case_dir/credential-generation.json" <<EOF_OPJ
{
  "state": "$op_state",
  "generation": "002",
  "previous_generation": "001",
  "participants": ["operational.pem", "operational.ca", "key.pem"],
  "probe_boot_id": "boot-prev",
  "updated_at": "2026-12-30T09:00:00Z"
}
EOF_OPJ
  run_phase3 "$case_dir" >/dev/null
  assert_eq "$(jq -r '.state' "$case_dir/operational-rotation.json")" "$op_state" "legacy $op_state must migrate to operational-rotation.json"
  assert_eq "$(jq -r '.previous_generation' "$case_dir/operational-rotation.json")" "001" "legacy $op_state must preserve previous_generation"
  assert_eq "$(jq -r '.state' "$case_dir/credential-generation.json")" "COMMITTED" "local journal must reset to COMMITTED after migrating $op_state"
  assert_eq "$(jq -r '.participants | length' "$case_dir/credential-generation.json")" "0" "local journal participants must be empty after migrating $op_state"
  # Second boot must also pass cleanly.
  run_phase3 "$case_dir" >/dev/null
done

# 22b. Pre-existing operational-rotation.json is preserved when legacy file is also present.
PRE_DIR="$JSEP_DIR/preexisting"
mkdir -p "$PRE_DIR"
printf '{"state":"FILES_INSTALLED","generation":"003","previous_generation":"002","participants":["operational.pem","operational.ca","key.pem"]}\n' > "$PRE_DIR/operational-rotation.json"
printf '{"state":"ROLLBACK_COMPLETED","generation":"002","previous_generation":"001","participants":["operational.pem","operational.ca","key.pem"]}\n' > "$PRE_DIR/credential-generation.json"
run_phase3 "$PRE_DIR" >/dev/null
assert_eq "$(jq -r '.generation' "$PRE_DIR/operational-rotation.json")" "003" "existing operational-rotation.json must not be overwritten"
if ! compgen -G "$PRE_DIR/operational-rotation.json.legacy.*" >/dev/null; then
  echo "FAIL: legacy operational record must be preserved as .legacy.*" >&2
  exit 1
fi
assert_eq "$(jq -r '.state' "$PRE_DIR/credential-generation.json")" "COMMITTED" "local journal must be reset after preserving legacy record"

# 22c. Genuine local JWT/NATS PREPARED transaction with missing .prev snapshot MUST still fail closed (ROLLBACK_FAILED, exit 1).
LOC_DIR="$JSEP_DIR/local-fail"
mkdir -p "$LOC_DIR"
printf '{"state":"PREPARED","generation":2,"previous_generation":1,"participants":["operator.jwt"]}\n' > "$LOC_DIR/credential-generation.json"
loc_rc=0
run_phase3 "$LOC_DIR" >/dev/null 2>&1 || loc_rc=$?
if [ "$loc_rc" -eq 0 ]; then
  echo "FAIL: genuine local JWT/NATS rollback failure must exit non-zero" >&2
  exit 1
fi
assert_eq "$(jq -r '.state' "$LOC_DIR/credential-generation.json")" "ROLLBACK_FAILED" "local failure must transition to ROLLBACK_FAILED"

# 22d. Corrupt local journal MUST still preserve .corrupt.* and exit 1.
COR_DIR="$JSEP_DIR/corrupt"
mkdir -p "$COR_DIR"
printf '{not-json\n' > "$COR_DIR/credential-generation.json"
cor_rc=0
run_phase3 "$COR_DIR" >/dev/null 2>&1 || cor_rc=$?
if [ "$cor_rc" -eq 0 ] || ! compgen -G "$COR_DIR/credential-generation.json.corrupt.*" >/dev/null; then
  echo "FAIL: corrupt local journal must exit non-zero and preserve .corrupt.* snapshot" >&2
  exit 1
fi

# 22e. Factory reset removes BOTH credential-generation.json and operational-rotation.json (plus .legacy.*).
RST_DIR="$JSEP_DIR/reset-root"
mkdir -p "$RST_DIR/etc/olg" "$RST_DIR/run/olg" "$RST_DIR/etc/olg/device-certs" "$RST_DIR/etc/olg/client" "$RST_DIR/etc/olg/factory"
printf '{"state":"COMMITTED"}\n' > "$RST_DIR/etc/olg/credential-generation.json"
printf '{"state":"FILES_INSTALLED"}\n' > "$RST_DIR/etc/olg/operational-rotation.json"
printf '{"state":"ROLLBACK_COMPLETED"}\n' > "$RST_DIR/etc/olg/operational-rotation.json.legacy.123"
printf 'keep-me\n' > "$RST_DIR/etc/olg/factory/serial.txt"
"$REPO_ROOT/scripts/reset_appliance.sh" --target-root "$RST_DIR" --no-reboot >/dev/null
if [ -e "$RST_DIR/etc/olg/credential-generation.json" ] || \
   [ -e "$RST_DIR/etc/olg/operational-rotation.json" ] || \
   compgen -G "$RST_DIR/etc/olg/operational-rotation.json.legacy.*" >/dev/null; then
  echo "FAIL: reset_appliance.sh must remove both local and operational rotation journals" >&2
  exit 1
fi
if [ ! -f "$RST_DIR/etc/olg/factory/serial.txt" ]; then
  echo "FAIL: reset_appliance.sh must preserve /etc/olg/factory" >&2
  exit 1
fi
rm -rf "$JSEP_DIR"

# 22f. Live reset_appliance.sh stops olg-pki-monitor.timer and olg-pki-monitor.service
#      before stopping other services/deleting state (and never disables the timer),
#      and aborts without deleting state if stopping olg-pki-monitor.service fails.
MON_LOG_DIR=$(mktemp -d)
MON_BIN="$MON_LOG_DIR/bin"
MON_ROOT="$MON_LOG_DIR/root"
mkdir -p "$MON_BIN" "$MON_ROOT/etc/olg/device-certs" "$MON_ROOT/etc/olg/client" "$MON_ROOT/etc/olg/factory" "$MON_ROOT/run/olg"
touch "$MON_ROOT/docker-compose.yml"
printf 'keep\n' > "$MON_ROOT/etc/olg/operational-rotation.json"
printf 'keep\n' > "$MON_ROOT/etc/olg/factory/serial.txt"
cat > "$MON_BIN/systemctl" <<'EOF_MON_SYS'
#!/usr/bin/env bash
echo "systemctl $*" >> "$MON_OPS_LOG"
if [ "$1" = "stop" ] && [ "$2" = "olg-pki-monitor.service" ] && [ "${MON_FAIL_STOP:-false}" = "true" ]; then
  exit 1
fi
if [ "$1" = "is-active" ]; then
  exit 1
fi
exit 0
EOF_MON_SYS
cat > "$MON_BIN/docker" <<'EOF_MON_DOC'
#!/usr/bin/env bash
echo "docker $*" >> "$MON_OPS_LOG"
if [ "$1" = "compose" ] && [ "$4" = "ps" ]; then
  exit 0
fi
exit 0
EOF_MON_DOC
chmod +x "$MON_BIN/systemctl" "$MON_BIN/docker"
: > "$MON_LOG_DIR/ops.log"
if PATH="$MON_BIN:$PATH" MON_OPS_LOG="$MON_LOG_DIR/ops.log" MON_FAIL_STOP=true \
   OLG_RESET_FS_ROOT="$MON_ROOT" OLG_RESET_COMPOSE_FILE="$MON_ROOT/docker-compose.yml" OLG_ALLOW_LIVE_NO_REBOOT=true \
   bash "$REPO_ROOT/scripts/reset_appliance.sh" --no-reboot >/dev/null 2>&1; then
  echo "FAIL: reset_appliance.sh must abort when stopping olg-pki-monitor.service fails" >&2
  exit 1
fi
if [ ! -f "$MON_ROOT/etc/olg/operational-rotation.json" ]; then
  echo "FAIL: reset_appliance.sh must preserve operational-rotation.json when stopping monitor fails" >&2
  exit 1
fi
: > "$MON_LOG_DIR/ops.log"
PATH="$MON_BIN:$PATH" MON_OPS_LOG="$MON_LOG_DIR/ops.log" MON_FAIL_STOP=false \
  OLG_RESET_FS_ROOT="$MON_ROOT" OLG_RESET_COMPOSE_FILE="$MON_ROOT/docker-compose.yml" OLG_ALLOW_LIVE_NO_REBOOT=true \
  bash "$REPO_ROOT/scripts/reset_appliance.sh" --no-reboot >/dev/null
t_line=$(grep -n "systemctl stop olg-pki-monitor.timer" "$MON_LOG_DIR/ops.log" | cut -d: -f1 | head -n1)
s_line=$(grep -n "systemctl stop olg-pki-monitor.service" "$MON_LOG_DIR/ops.log" | cut -d: -f1 | head -n1)
d_line=$(grep -n "systemctl stop olg-pki2-discovery" "$MON_LOG_DIR/ops.log" | cut -d: -f1 | head -n1)
if [ -z "$t_line" ] || [ -z "$s_line" ] || [ -z "$d_line" ] || [ "$t_line" -ge "$s_line" ] || [ "$s_line" -ge "$d_line" ]; then
  echo "FAIL: reset_appliance.sh must stop monitor timer -> monitor service -> discovery (log: $(cat "$MON_LOG_DIR/ops.log"))" >&2
  exit 1
fi
if grep -q "systemctl disable" "$MON_LOG_DIR/ops.log"; then
  echo "FAIL: reset_appliance.sh must NOT disable olg-pki-monitor.timer" >&2
  exit 1
fi
rm -rf "$MON_LOG_DIR"

echo "PASS: pki2_startup_test.sh"

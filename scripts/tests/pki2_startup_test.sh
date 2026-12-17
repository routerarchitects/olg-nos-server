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

# 1. Legacy mode (missing pki2.json, no env override)
set +e
pki2_is_enabled "$PKI2_BIN" "$TMP_DIR/nonexistent.json" ""
rc=$?
set -e
assert_eq "$rc" "1" "missing config should disable PKI2 (legacy)"

if ! pki2_should_write_interface_map "disabled" "false"; then
  echo "FAIL: legacy mode should allow writing interface_map.json" >&2
  exit 1
fi

# 2. Valid disabled pki2.json
printf '{"enabled":false}\n' > "$TMP_DIR/disabled.json"
set +e
pki2_is_enabled "$PKI2_BIN" "$TMP_DIR/disabled.json" ""
rc=$?
set -e
assert_eq "$rc" "1" "enabled=false should disable PKI2"

# 3. Valid enabled pki2.json
printf '{"enabled":true,"environment":"production"}\n' > "$TMP_DIR/pki2.json"
set +e
pki2_is_enabled "$PKI2_BIN" "$TMP_DIR/pki2.json" ""
rc=$?
set -e
assert_eq "$rc" "0" "enabled=true should enable PKI2"

# 4. Corrupt / invalid-type pki2.json fails closed (exit code 2)
for bad_body in '{bad json' '{"enabled":null,"environment":"production"}' '{"enabled":"true","environment":"production"}' '{"enabled":true}'; do
  printf '%s' "$bad_body" > "$TMP_DIR/corrupt.json"
  set +e
  pki2_is_enabled "$PKI2_BIN" "$TMP_DIR/corrupt.json" ""
  rc=$?
  set -e
  assert_eq "$rc" "2" "invalid pki2.json ($bad_body) must return 2 (fail closed)"
done

if pki2_should_write_interface_map "corrupt" "false"; then
  echo "FAIL: corrupt PKI2 config must preserve interface_map.json" >&2
  exit 1
fi
if pki2_should_write_interface_map "corrupt" "true"; then
  echo "FAIL: corrupt PKI2 mode must fail closed even if factory_verified=true" >&2
  exit 1
fi

# 5. Missing pki2_client binary when pki2.json exists must fail closed (exit code 2)
set +e
pki2_is_enabled "" "$TMP_DIR/pki2.json" ""
rc=$?
set -e
assert_eq "$rc" "2" "present pki2.json without pki2_client binary must fail closed"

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

cat <<'EOF' > "$TMP_DIR/pki2_ok"
#!/usr/bin/env bash
echo '{"serial":"089798eeb450","hardware_verified":true}'
EOF
chmod +x "$TMP_DIR/pki2_ok"

serial=$(pki2_verify_factory "$TMP_DIR/pki2_ok" "$TMP_DIR/pki2.json" "0000:02:00.0" "$TMP_DIR/iface.json")
assert_eq "$serial" "089798eeb450" "pki2_verify_factory should return serial"

if ! pki2_should_write_interface_map "enabled" "true"; then
  echo "FAIL: verified PKI2 should allow writing interface_map.json" >&2
  exit 1
fi

pki2_apply_ucentral_lifecycle "$COMPOSE_FILE" "enabled" "true"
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

if pki2_should_write_interface_map "enabled" "false"; then
  echo "FAIL: failed PKI2 verification must not overwrite interface_map.json" >&2
  exit 1
fi

pki2_apply_ucentral_lifecycle "$COMPOSE_FILE" "enabled" "false"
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
if pki2_apply_ucentral_lifecycle "$TMP_DIR/missing-compose.yml" "enabled" "false" 2>/dev/null; then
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
if pki2_apply_ucentral_lifecycle "$COMPOSE_FILE" "enabled" "false" 2>/dev/null; then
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
pki2_sync_interface_maps "enabled" "false" "$UCENTRAL_MAP" "$GUEST_MAP" "" "false" "$SAMPLE_MAPPING"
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
pki2_sync_interface_maps "enabled" "false" "$UCENTRAL_MAP" "$GUEST_MAP" "" "false" "$SAMPLE_MAPPING"
assert_eq "$(jq -r '.serial' "$UCENTRAL_MAP")" "deadbeefcafe" "tampered ucentral map must be preserved"
if ! jq -e '.mappings[0].vyos_port == "wan"' "$GUEST_MAP" >/dev/null; then
  echo "FAIL: guest map must still be updated for local routing" >&2
  exit 1
fi

# 7c. Successful verification -> both ucentral map and guest map carry verified serial
pki2_sync_interface_maps "enabled" "true" "$UCENTRAL_MAP" "$GUEST_MAP" "089798eeb450" "false" "$SAMPLE_MAPPING"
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
  echo "FAIL: valid read-only ext4 OLG_CERTS mount must pass by default" >&2
  exit 1
fi
if MOCK_BLKID_EXIT=2 pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: missing OLG_CERTS partition must fail closed by default" >&2
  exit 1
fi
if MOCK_BLKID_EXIT=1 pki2_verify_factory_mount "$FACTORY_MNT" 2>/dev/null; then
  echo "FAIL: blkid error must fail closed" >&2
  exit 1
fi
if pki2_verify_factory_mount "$FACTORY_MNT" "auto" 2>/dev/null; then
  echo "FAIL: auto mount mode must be rejected (fail closed)" >&2
  exit 1
fi
if MOCK_FINDMNT_LINE="/dev/nvme0n1p3 ext4 rw,relatime" pki2_verify_factory_mount "$FACTORY_MNT" "true" 2>/dev/null; then
  echo "FAIL: rw factory mount must be rejected" >&2
  exit 1
fi
if MOCK_FINDMNT_LINE="/dev/nvme0n1p3 xfs ro" pki2_verify_factory_mount "$FACTORY_MNT" "true" 2>/dev/null; then
  echo "FAIL: non-ext4 factory mount must be rejected" >&2
  exit 1
fi
if MOCK_FINDMNT_LINE="/dev/nvme0n1p2 ext4 ro" pki2_verify_factory_mount "$FACTORY_MNT" "true" 2>/dev/null; then
  echo "FAIL: wrong source / rootfs factory mount must be rejected" >&2
  exit 1
fi
if MOCK_BLKID_LABEL="WRONG_LABEL" pki2_verify_factory_mount "$FACTORY_MNT" "true" 2>/dev/null; then
  echo "FAIL: wrong label factory mount must be rejected" >&2
  exit 1
fi

# 9. reset_appliance.sh preserves /etc/olg/factory and manufacturing_root.pub while clearing operational state
RESET_ROOT="$TMP_DIR/reset_root"
mkdir -p "$RESET_ROOT/etc/olg/factory" "$RESET_ROOT/etc/olg/ca-bundle" "$RESET_ROOT/etc/olg/device-certs" "$RESET_ROOT/etc/olg/client" "$RESET_ROOT/etc/ucentral" "$RESET_ROOT/run/olg"
printf 'birth-cert' > "$RESET_ROOT/etc/olg/factory/birth.crt"
printf 'mfg-pub' > "$RESET_ROOT/etc/olg/ca-bundle/manufacturing_root.pub"
printf 'op-cert' > "$RESET_ROOT/etc/olg/device-certs/operational.pem"
printf 'client-cfg' > "$RESET_ROOT/etc/olg/client/config.json"
printf '{}' > "$RESET_ROOT/etc/ucentral/interface_map.json"
printf '{}' > "$RESET_ROOT/run/olg/factory-verification.json"

bash "$REPO_ROOT/scripts/reset_appliance.sh" --target-root "$RESET_ROOT" >/dev/null
assert_eq "$(cat "$RESET_ROOT/etc/olg/factory/birth.crt")" "birth-cert" "reset must preserve birth.crt"
assert_eq "$(cat "$RESET_ROOT/etc/olg/ca-bundle/manufacturing_root.pub")" "mfg-pub" "reset must preserve manufacturing_root.pub"
if [ -e "$RESET_ROOT/etc/olg/device-certs/operational.pem" ] || [ -e "$RESET_ROOT/etc/olg/client/config.json" ] || [ -e "$RESET_ROOT/etc/ucentral/interface_map.json" ]; then
  echo "FAIL: reset_appliance.sh did not clear operational state" >&2
  exit 1
fi

echo "PASS: pki2_startup_test.sh"

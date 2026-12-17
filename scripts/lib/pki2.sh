#!/usr/bin/env bash
# PKI 2.0 startup helper functions sourced by scripts/startup_node.sh.
# Explicit arguments and exit codes are used instead of mutating caller globals.

# pki2_is_enabled <bin_path> <config_file> <env_override>
# Delegates host config parsing strictly to `pki2_client --mode validate-config`.
# Returns:
#   0 -> PKI 2.0 enabled
#   1 -> PKI 2.0 disabled (legacy mode)
#   2 -> config_file exists and is malformed/invalid or pki2_client missing (caller must fail closed)
pki2_is_enabled() {
  local bin_path="${1:-}"
  local cfg_file="${2:-}"
  local env_override="${3:-}"

  if [ -z "$bin_path" ] || [ ! -x "$bin_path" ]; then
    if { [ -n "$cfg_file" ] && [ -e "$cfg_file" ]; } || [ "$env_override" = "true" ]; then
      log_error "PKI 2.0 config/override is present, but pki2_client binary was not found; failing closed."
      return 2
    fi
    return 1
  fi

  local err_file cfg_json err_msg cfg_enabled
  err_file=$(mktemp)
  if ! cfg_json=$("$bin_path" --mode validate-config --host-config "$cfg_file" --output json 2>"$err_file"); then
    err_msg=$(cat "$err_file" 2>/dev/null || true)
    rm -f "$err_file"
    log_error "PKI 2.0 config validation failed: ${err_msg:-unknown error}; failing closed and blocking cloud onboarding."
    return 2
  fi
  rm -f "$err_file"

  cfg_enabled=$(jq -r '.enabled' <<< "$cfg_json" 2>/dev/null || echo "invalid")
  case "$cfg_enabled" in
    true)
      return 0
      ;;
    false)
      if [ "$env_override" = "true" ]; then
        return 0
      fi
      return 1
      ;;
    *)
      log_error "PKI 2.0 validate-config returned unexpected enabled state '$cfg_enabled'; failing closed."
      return 2
      ;;
  esac
}

# pki2_stop_ucentral_client <compose_file>
pki2_stop_ucentral_client() {
  local compose_file="${1:-}"
  if [ -z "$compose_file" ] || [ ! -f "$compose_file" ]; then
    log_error "Cannot stop ucentral-client: compose file '${compose_file:-<empty>}' is missing; failing closed."
    return 1
  fi
  if ! docker compose -f "$compose_file" stop ucentral-client; then
    log_error "Failed to stop ucentral-client via '$compose_file'; failing closed."
    return 1
  fi
}

# pki2_find_client_bin <candidate_path...>
# Prints the first executable pki2_client path to stdout. Returns 1 if not found.
pki2_find_client_bin() {
  local candidate
  for candidate in "$@"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

# pki2_verify_factory <bin_path> <config_file> <wan_pci> <interface_map_file>
# Prints the verified factory serial to stdout on success. Returns 1 on failure.
pki2_verify_factory() {
  local bin_path="${1:-}"
  local cfg_file="${2:-}"
  local wan_pci="${3:-}"
  local iface_map="${4:-}"

  if [ -z "$bin_path" ] || [ ! -x "$bin_path" ]; then
    log_error "PKI 2.0 enabled, but pki2_client binary was not found; blocking cloud onboarding."
    return 1
  fi

  log_info "Running PKI 2.0 factory identity verification via $bin_path..." >&2
  local err_file out_json err_msg serial
  err_file=$(mktemp)
  if out_json=$("$bin_path" --mode verify-factory --host-config "$cfg_file" --wan-pci "$wan_pci" --interface-map "$iface_map" --output json 2>"$err_file"); then
    rm -f "$err_file"
    serial=$(jq -r '.serial // empty' <<< "$out_json" 2>/dev/null || true)
    if [ -n "$serial" ]; then
      log_info "PKI 2.0 factory identity verified (serial: $serial) [OK]." >&2
      printf '%s\n' "$serial"
      return 0
    fi
    log_error "PKI 2.0 factory verification returned empty serial; blocking cloud onboarding."
    return 1
  fi

  err_msg=$(cat "$err_file" 2>/dev/null || true)
  rm -f "$err_file"
  log_error "PKI 2.0 factory identity verification failed: ${err_msg:-unknown error}"
  log_error "Blocking cloud onboarding while preserving local routing functionality."
  return 1
}

# pki2_should_write_interface_map <pki2_mode> <factory_verified>
# Returns 0 only for disabled (legacy) or enabled+verified; 1 otherwise.
pki2_should_write_interface_map() {
  local pki2_mode="${1:-disabled}"
  local factory_verified="${2:-false}"

  case "$pki2_mode" in
    disabled)
      return 0
      ;;
    enabled)
      [ "$factory_verified" = "true" ]
      return $?
      ;;
    *)
      return 1
      ;;
  esac
}

# pki2_apply_ucentral_lifecycle <compose_file> <pki2_mode> <factory_verified>
pki2_apply_ucentral_lifecycle() {
  local compose_file="${1:-}"
  local pki2_mode="${2:-disabled}"
  local factory_verified="${3:-false}"

  if pki2_should_write_interface_map "$pki2_mode" "$factory_verified"; then
    docker compose -f "$compose_file" up -d ucentral-client
    return $?
  fi

  log_error "PKI 2.0 factory verification failed ($pki2_mode): ucentral-client will NOT be started (cloud onboarding blocked)."
  pki2_stop_ucentral_client "$compose_file"
}

# pki2_sync_interface_maps <pki2_mode> <factory_verified> <iface_map_file> <guest_map_file> <sys_serial> <allow_fallback> <mappings_json>
# Writes /etc/ucentral/interface_map.json only when allowed (legacy or verified PKI 2.0).
# Always writes a local-only hardware map to guest_map_file so VyOS local routing works
# even when factory identity verification fails (without writing an unverified serial).
pki2_sync_interface_maps() {
  local pki2_mode="${1:-disabled}"
  local factory_verified="${2:-false}"
  local iface_map_file="${3:?iface_map_file required}"
  local guest_map_file="${4:?guest_map_file required}"
  local sys_serial="${5:-}"
  local allow_fallback="${6:-false}"
  local mappings_json="${7:-}"

  if pki2_should_write_interface_map "$pki2_mode" "$factory_verified"; then
    local tmp_file="${iface_map_file}.tmp"
    cat <<EOF > "$tmp_file"
{
  "serial": "${sys_serial}",
  "allow_inferred_fallback": ${allow_fallback},
  "mappings": [
    ${mappings_json}
  ]
}
EOF
    chmod 0644 "$tmp_file" 2>/dev/null || true
    mv -f "$tmp_file" "$iface_map_file"
    log_info "Reconciled interface map at $iface_map_file (serial: $sys_serial) [OK]."

    cp -f "$iface_map_file" "$guest_map_file"
    chmod 0644 "$guest_map_file" 2>/dev/null || true
    log_info "Synchronized interface map to guest secrets at $guest_map_file [OK]."
    return 0
  fi

  log_error "PKI 2.0 factory verification failed: preserving existing $iface_map_file untouched (tamper/diagnostic evidence retained)."
  local guest_tmp="${guest_map_file}.tmp"
  cat <<EOF > "$guest_tmp"
{
  "serial": "",
  "allow_inferred_fallback": ${allow_fallback},
  "mappings": [
    ${mappings_json}
  ]
}
EOF
  chmod 0644 "$guest_tmp" 2>/dev/null || true
  mv -f "$guest_tmp" "$guest_map_file"
  log_info "Synchronized local-only hardware interface map to $guest_map_file (cloud identity omitted) [OK]."
}

# pki2_is_valid_mac <mac>
pki2_is_valid_mac() {
  local mac
  mac=$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')
  [[ "$mac" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || return 1
  [ "$mac" != "00:00:00:00:00:00" ] && [ "$mac" != "ff:ff:ff:ff:ff:ff" ]
}

# pki2_recover_mapping_mac <pci_address> <role> <map_file...>
# Recovers a validated mac_address from existing interface_map.json files when sysfs MAC
# discovery is unavailable (e.g., NIC already bound to vfio-pci).
pki2_recover_mapping_mac() {
  local pci_address="${1:-}"
  local role="${2:-}"
  shift 2
  local map_file mac=""
  for map_file in "$@"; do
    [ -n "$map_file" ] && [ -f "$map_file" ] || continue
    mac=$(jq -r --arg pci "$pci_address" --arg role "$role" '
      .mappings[]? |
      select(
        if $pci != "" then
          (.pci_address == $pci) and (($role == "") or (.role == $role or .vyos_port == $role))
        elif $role != "" then
          (.role == $role or .vyos_port == $role)
        else
          false
        end
      ) |
      .mac_address // empty
    ' "$map_file" 2>/dev/null | head -n1 || true)
    mac=$(printf '%s' "$mac" | tr '[:upper:]' '[:lower:]')
    if pki2_is_valid_mac "$mac"; then
      printf '%s\n' "$mac"
      return 0
    fi
  done
  return 1
}

# pki2_verify_factory_mount <factory_dir> [require_mode]
# require_mode: "true" (default, always require) or "false" (explicit test/dev opt-out).
# Verifies that factory_dir is mounted read-only (ro) as ext4 from the unique OLG_CERTS device
# (and not on the root filesystem). Fails closed on missing OLG_CERTS, blkid errors, or unknown modes.
pki2_verify_factory_mount() {
  local factory_dir="${1:-/etc/olg/factory}"
  local require_mode="${2:-true}"

  case "$require_mode" in
    false)
      return 0
      ;;
    true)
      ;;
    *)
      log_error "Invalid PKI2 factory mount mode '$require_mode' (expected true or false); failing closed."
      return 1
      ;;
  esac

  local certs_devs certs_dev blkid_rc=0
  certs_devs=$(blkid -o device -t LABEL=OLG_CERTS 2>/dev/null) || blkid_rc=$?
  if [ "$blkid_rc" -eq 2 ] || { [ "$blkid_rc" -eq 0 ] && [ -z "$certs_devs" ]; }; then
    log_error "OLG_CERTS partition not found; cannot verify factory mount '$factory_dir'."
    return 1
  elif [ "$blkid_rc" -ne 0 ]; then
    log_error "blkid inspection for OLG_CERTS failed (exit $blkid_rc); failing closed."
    return 1
  fi
  if [ "$(printf '%s\n' "$certs_devs" | wc -l)" -ne 1 ]; then
    log_error "Multiple OLG_CERTS partitions found ($certs_devs); refusing ambiguous factory mount."
    return 1
  fi
  certs_dev="$certs_devs"

  if [ ! -d "$factory_dir" ]; then
    log_error "Factory mount directory '$factory_dir' does not exist."
    return 1
  fi

  local mnt_info mnt_source mnt_fstype mnt_opts root_source actual_label
  mnt_info=$(findmnt -n -o SOURCE,FSTYPE,OPTIONS --mountpoint "$factory_dir" 2>/dev/null || true)
  if [ -z "$mnt_info" ]; then
    log_error "OLG_CERTS is not mounted at '$factory_dir'; refusing to trust unmounted factory directory."
    return 1
  fi

  read -r mnt_source mnt_fstype mnt_opts <<< "$mnt_info"
  root_source=$(findmnt -n -o SOURCE --mountpoint / 2>/dev/null || true)
  if [ -n "$root_source" ] && [ "$mnt_source" = "$root_source" ]; then
    log_error "Factory directory '$factory_dir' is backed by root filesystem '$root_source'."
    return 1
  fi
  if [ "$mnt_source" != "$certs_dev" ]; then
    log_error "Factory mount source '$mnt_source' does not match OLG_CERTS device '$certs_dev'."
    return 1
  fi
  if [ "$mnt_fstype" != "ext4" ]; then
    log_error "Factory mount '$factory_dir' filesystem is '$mnt_fstype' (expected ext4)."
    return 1
  fi
  actual_label=$(blkid -s LABEL -o value "$mnt_source" 2>/dev/null || true)
  if [ "$actual_label" != "OLG_CERTS" ]; then
    log_error "Factory mount source '$mnt_source' label is '$actual_label' (expected OLG_CERTS)."
    return 1
  fi
  if [[ ",$mnt_opts," != *",ro,"* ]]; then
    log_error "Factory mount '$factory_dir' is not mounted read-only (options: $mnt_opts)."
    return 1
  fi
  return 0
}

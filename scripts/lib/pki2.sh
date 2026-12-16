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
  if [ -n "$compose_file" ] && [ -f "$compose_file" ]; then
    docker compose -f "$compose_file" stop ucentral-client 2>/dev/null || true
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

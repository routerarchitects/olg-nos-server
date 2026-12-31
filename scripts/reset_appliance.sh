#!/usr/bin/env bash
# OLG Software Factory Reset (REQ-OLG-STR-03)
# Clears operational credentials, enrollment/discovery state, and mutable client config
# while strictly preserving /etc/olg/factory (OLG_CERTS) and /usr/share/olg/pki2/{config.json,manufacturing_root.pub}.
set -euo pipefail

TARGET_ROOT="${OLG_RESET_ROOT:-}"
FS_ROOT="${OLG_RESET_FS_ROOT:-$TARGET_ROOT}"
NO_REBOOT="false"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target-root)
      TARGET_ROOT="${2:-}"
      FS_ROOT="$TARGET_ROOT"
      shift 2
      ;;
    --no-reboot)
      NO_REBOOT="true"
      shift
      ;;
    *)
      echo "Usage: reset_appliance.sh [--target-root <dir>] [--no-reboot]" >&2
      exit 2
      ;;
  esac
done

if [ -z "$TARGET_ROOT" ] && [ "$NO_REBOOT" = "true" ] && [ "${OLG_ALLOW_LIVE_NO_REBOOT:-false}" != "true" ]; then
  echo "ERROR: --no-reboot on a live host requires OLG_ALLOW_LIVE_NO_REBOOT=true (maintenance/test use only)." >&2
  exit 2
fi

# 1. Establish reset-in-progress / reboot-required marker BEFORE modifying any files.
mkdir -p "${FS_ROOT}/run/olg"
chmod 0700 "${FS_ROOT}/run/olg" 2>/dev/null || true
printf 'factory-reset\n' > "${FS_ROOT}/run/olg/reboot-required"

# 2. Serialize against startup_node.sh orchestrator execution.
exec 9>"${FS_ROOT}/run/olg/orchestrator.lock"
if command -v flock >/dev/null 2>&1; then
  flock -x 9
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if ! declare -F log_info >/dev/null 2>&1; then
  log_info()  { echo "[INFO] $*"; }
  log_error() { echo "[ERROR] $*" >&2; }
fi
if [ -f "$SCRIPT_DIR/lib/pki2.sh" ]; then
  # shellcheck source=scripts/lib/pki2.sh
  source "$SCRIPT_DIR/lib/pki2.sh"
fi

# 3. Quiesce credential-consuming services before deleting operational state.
if [ -z "$TARGET_ROOT" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    # Stop the renewal monitor timer first (without disabling it so normal scheduling resumes
    # after reboot), then stop any active monitor run so it cannot recreate journals, pending
    # keys/CSRs, or credentials during cleanup or emit a late lifecycle request.
    if ! systemctl stop olg-pki-monitor.timer >/dev/null 2>&1 || systemctl is-active --quiet olg-pki-monitor.timer 2>/dev/null; then
      log_error "Failed to stop olg-pki-monitor.timer; aborting reset without deleting operational state."
      exit 1
    fi
    if ! systemctl stop olg-pki-monitor.service >/dev/null 2>&1 || systemctl is-active --quiet olg-pki-monitor.service 2>/dev/null; then
      log_error "Failed to stop olg-pki-monitor.service; aborting reset without deleting operational state."
      exit 1
    fi
    if ! systemctl stop olg-pki2-discovery >/dev/null 2>&1 || systemctl is-active --quiet olg-pki2-discovery 2>/dev/null; then
      log_error "Failed to stop olg-pki2-discovery; aborting reset without deleting operational state."
      exit 1
    fi
    if ! systemctl stop olg-pki2 >/dev/null 2>&1 || systemctl is-active --quiet olg-pki2 2>/dev/null; then
      log_error "Failed to stop olg-pki2; aborting reset without deleting operational state."
      exit 1
    fi
    if ! systemctl stop olg-orchestrator >/dev/null 2>&1 || systemctl is-active --quiet olg-orchestrator 2>/dev/null; then
      log_error "Failed to stop olg-orchestrator; aborting reset without deleting operational state."
      exit 1
    fi
  fi
  COMPOSE_FILE="${OLG_RESET_COMPOSE_FILE:-/opt/olg/docker-compose.yml}"
  if [ ! -f "$COMPOSE_FILE" ]; then
    log_error "Compose file $COMPOSE_FILE missing; cannot confirm ucentral-client/nats-server are stopped. Aborting reset."
    exit 1
  fi
  if ! command -v docker >/dev/null 2>&1; then
    log_error "docker CLI missing; cannot confirm ucentral-client/nats-server are stopped. Aborting reset."
    exit 1
  fi
  if ! pki2_stop_ucentral_client "$COMPOSE_FILE"; then
    log_error "Failed to stop ucentral-client; aborting reset without deleting operational state."
    exit 1
  fi

  # Stop nats-server before removing KV_discovery_state from disk so a live broker cannot hold
  # open files or accept new leases from vyos-nats-agent during cleanup.
  # All Docker shutdown and verification operations MUST be bounded.
  if ! command -v timeout >/dev/null 2>&1; then
    log_error "timeout utility missing; cannot perform bounded nats-server shutdown/verification. Aborting reset."
    exit 1
  fi
  NATS_STOP_TIMEOUT="${OLG_NATS_STOP_TIMEOUT_SECS:-15}"
  NATS_INSPECT_TIMEOUT="${OLG_NATS_INSPECT_TIMEOUT_SECS:-10}"
  if ! timeout "$NATS_STOP_TIMEOUT" docker compose -f "$COMPOSE_FILE" stop nats-server >/dev/null 2>&1; then
    log_error "Failed or timed out stopping nats-server; aborting reset without deleting operational state."
    exit 1
  fi
  if ! nats_cids_raw=$(timeout "$NATS_INSPECT_TIMEOUT" docker compose -f "$COMPOSE_FILE" ps -q -a nats-server 2>/dev/null); then
    log_error "Failed or timed out inspecting nats-server via docker compose ps; aborting reset without deleting operational state."
    exit 1
  fi
  mapfile -t nats_cids < <(printf '%s\n' "$nats_cids_raw" | sed '/^[[:space:]]*$/d')
  if [ "${#nats_cids[@]}" -gt 1 ]; then
    log_error "Ambiguous nats-server container list (${#nats_cids[@]} containers returned); aborting reset without deleting operational state."
    exit 1
  fi
  if [ "${#nats_cids[@]}" -eq 1 ]; then
    nats_cid="${nats_cids[0]}"
    if ! nats_status=$(timeout "$NATS_INSPECT_TIMEOUT" docker inspect --format '{{.State.Status}}' "$nats_cid" 2>/dev/null); then
      log_error "Failed or timed out inspecting nats-server container status ($nats_cid); aborting reset without deleting operational state."
      exit 1
    fi
    case "$nats_status" in
      exited|created|dead|stopped)
        ;;
      *)
        log_error "nats-server container ($nats_cid) is not stopped (status=${nats_status}); aborting reset without deleting operational state."
        exit 1
        ;;
    esac
  fi
fi

# 4. Clear mutable operational state while preserving /etc/olg/factory and /usr/share/olg/pki2.
if [ -d "${FS_ROOT}/etc/olg/device-certs" ]; then
  # Include hidden temp files (e.g. .est-tmp-* left by interrupted atomic writes).
  if ! find "${FS_ROOT}/etc/olg/device-certs" -mindepth 1 -maxdepth 1 -exec rm -rf {} +; then
    log_error "Failed to clear operational credentials directory ${FS_ROOT}/etc/olg/device-certs."
    exit 1
  fi
fi
rm -rf "${FS_ROOT}/etc/olg/client"/*
rm -f  "${FS_ROOT}/etc/olg/discovery.state.json"
rm -f  "${FS_ROOT}/run/olg/discovery.state.json"
rm -f  "${FS_ROOT}/run/olg/discovery-pending.json"
rm -f  "${FS_ROOT}/run/olg/client-config-clean.json"
rm -f  "${FS_ROOT}/etc/olg/credential-generation.json"
rm -f  "${FS_ROOT}/etc/olg/operational-rotation.json" "${FS_ROOT}/etc/olg/operational-rotation.json.legacy."*
rm -f  "${FS_ROOT}/etc/ucentral/interface_map.json"
rm -f  "${FS_ROOT}/run/olg/factory-verification.json"
rm -f  "${FS_ROOT}/run/olg/boot-pki2-context.json"
rm -f  "${FS_ROOT}/run/olg/ucentral-auth.json"
rm -f  "${FS_ROOT}/run/olg/cloud-state.json"
rm -f  "${FS_ROOT}/run/olg/local-state.json"
# Remove only the persisted discovery_state JetStream KV stream so pre-reset DHCP leases
# cannot survive factory reset while preserving OLG_CERTS and unrelated streams (e.g. cfg_desired).
if [ -d "${FS_ROOT}/opt/olg/data/nats" ]; then
  if ! find "${FS_ROOT}/opt/olg/data/nats" -type d -name "KV_discovery_state" -exec rm -rf {} +; then
    log_error "Failed to remove persisted KV_discovery_state stream directory."
    exit 1
  fi
  if [ -n "$(find "${FS_ROOT}/opt/olg/data/nats" -type d -name "KV_discovery_state" 2>/dev/null)" ]; then
    log_error "Persisted KV_discovery_state stream directory still exists after cleanup."
    exit 1
  fi
fi

echo "OLG operational state cleared; /etc/olg/factory preserved. Full system reboot is required."
if [ -z "$TARGET_ROOT" ] && [ -z "${OLG_RESET_FS_ROOT:-}" ] && [ "$NO_REBOOT" != "true" ]; then
  if command -v systemctl >/dev/null 2>&1 && systemctl reboot; then
    exit 0
  fi
  if command -v reboot >/dev/null 2>&1 && reboot; then
    exit 0
  fi
  echo "ERROR: Reboot failed after factory reset; /run/olg/reboot-required remains set to block startup." >&2
  exit 1
fi

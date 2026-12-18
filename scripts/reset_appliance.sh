#!/usr/bin/env bash
# OLG Software Factory Reset (REQ-OLG-STR-03)
# Clears operational credentials, enrollment/discovery state, and mutable client config
# while strictly preserving /etc/olg/factory (OLG_CERTS) and /usr/share/olg/pki2/{config.json,manufacturing_root.pub}.
set -euo pipefail

TARGET_ROOT="${OLG_RESET_ROOT:-}"
NO_REBOOT="false"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target-root)
      TARGET_ROOT="${2:-}"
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

rm -rf "${TARGET_ROOT}/etc/olg/device-certs"/*
rm -rf "${TARGET_ROOT}/etc/olg/client"/*
rm -f  "${TARGET_ROOT}/etc/olg/discovery.state.json"
rm -f  "${TARGET_ROOT}/etc/olg/credential-generation.json"
rm -f  "${TARGET_ROOT}/etc/ucentral/interface_map.json"
rm -f  "${TARGET_ROOT}/run/olg/factory-verification.json"

mkdir -p "${TARGET_ROOT}/run/olg"
printf 'factory-reset\n' > "${TARGET_ROOT}/run/olg/reboot-required"

echo "OLG operational state cleared; /etc/olg/factory preserved. Full system reboot is required."
if [ -z "$TARGET_ROOT" ] && [ "$NO_REBOOT" != "true" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    exec systemctl reboot
  fi
  exec reboot
fi

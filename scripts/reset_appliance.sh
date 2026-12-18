#!/usr/bin/env bash
# OLG Software Factory Reset (REQ-OLG-STR-03)
# Clears operational credentials, enrollment/discovery state, and mutable client config
# while strictly preserving /etc/olg/factory (OLG_CERTS) and /usr/share/olg/pki2/{config.json,manufacturing_root.pub}.
set -euo pipefail

TARGET_ROOT="${OLG_RESET_ROOT:-}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target-root)
      TARGET_ROOT="${2:-}"
      shift 2
      ;;
    *)
      echo "Usage: reset_appliance.sh [--target-root <dir>]" >&2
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

echo "OLG operational state cleared; /etc/olg/factory preserved (ready for initial enrollment once EST is enabled)."

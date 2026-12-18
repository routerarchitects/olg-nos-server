# OLG PKI 2.0 — Manual Factory Commissioning Procedure (`REQ-OLG-MFG-02`)

This guide documents how deployment engineers manually commission an OLG appliance with its permanent factory identity in `/etc/olg/factory/` (mounted read-only from `LABEL=OLG_CERTS` in Phase 3, or a designated host directory in Phase 2).

---

## 1. Manufacturing Authority Setup (One-Time, Off-Device)

Generate the ECDSA P-256 manufacturing signing keypair on an offline/secure workstation:

```bash
openssl genpkey \
  -algorithm EC \
  -pkeyopt ec_paramgen_curve:P-256 \
  -out manufacturing_root.key
chmod 0400 manufacturing_root.key

openssl pkey \
  -in manufacturing_root.key \
  -pubout \
  -out manufacturing_root.pub
```

> **Security invariant:** Keep `manufacturing_root.key` off the appliance. Only `manufacturing_root.pub` is installed on the OLG host RootFS by the ISO build at `/usr/share/olg/pki2/manufacturing_root.pub` (`0444 root:root`), alongside `/usr/share/olg/pki2/config.json` (`0444 root:root`).

---

## 2. Per-Appliance Commissioning Steps

### Step 1 — Identify the physical WAN NIC & permanent MAC
Run before binding the WAN NIC to `vfio-pci`:

```bash
sudo ethtool -P <wan-interface>
# Example: Permanent address: 08:97:98:ee:b4:50
```

### Step 2 — Derive the canonical appliance serial
All OLG appliance serials are derived exclusively from the permanent WAN MAC in canonical 12-character lowercase hexadecimal format (without `:` or `-` separators; all-zero, broadcast, and non-MAC serials are rejected):

```bash
# Example: 08:97:98:EE:B4:50 -> 089798eeb450
echo "089798eeb450" > serial.txt
```

### Step 3 — Obtain Birth Certificate credentials
Provision `birth.crt`, `birth.key`, and `birth.ca` from the authorized PKI provider:
- `birth.ca`: **authorized root trust anchors only** (every certificate in `birth.ca` is loaded as a trust anchor; any intermediate CA certificates must be appended inside `birth.crt`, not placed in `birth.ca`)
- `birth.crt`: Birth leaf certificate (plus any intermediate CA certificates needed to chain to `birth.ca`)
- `Subject CN`: `<serial>` (e.g. `089798eeb450`)
- `Subject O`: `OpenLAN` or `Telecom Infra Project`
- Validity: `10` to `20` years
- Algorithms: RSA `2048`/`4096` (`digitalSignature, keyEncipherment`) or ECDSA `P-256` (`digitalSignature`), SHA-256/SHA-384
- `ExtendedKeyUsage`: `clientAuth`

### Step 4 — Collect chassis UUID
```bash
sudo cat /sys/class/dmi/id/product_uuid
```
Reject generic placeholder values (`Default string`, `To be filled by O.E.M.`, `None`, all-zeros).

### Step 5 — Calculate Birth public key fingerprint
Calculate the SHA-256 fingerprint of the Birth Certificate's DER `SubjectPublicKeyInfo`:
```bash
openssl x509 -in birth.crt -pubkey -noout |
  openssl pkey -pubin -outform DER |
  openssl dgst -sha256 -r |
  awk '{print $1}'
```

### Step 6 — Create and sign `manifest.json`
Create `manifest.json` (`environment`: `production`, `qa`, or `development`):

```json
{
  "version": 1,
  "serial": "089798eeb450",
  "environment": "production",
  "hardware": {
    "wan_mac": "08:97:98:ee:b4:50",
    "chassis_uuid": "<chassis-uuid>",
    "mac_addresses": [
      "08:97:98:ee:b4:50"
    ]
  },
  "birth_public_key_fingerprint": "<64-char-sha256-hex>"
}
```

Sign the **exact raw bytes** of `manifest.json` and verify:

```bash
openssl dgst -sha256 \
  -sign manufacturing_root.key \
  -out manifest.sig \
  manifest.json

openssl dgst -sha256 \
  -verify manufacturing_root.pub \
  -signature manifest.sig \
  manifest.json
```

### Step 7 — Install factory files on the appliance
`OLG_CERTS` is mounted read-only at `/etc/olg/factory` during normal operation. Temporarily remount it read-write during controlled factory provisioning, install the six factory artifacts, then immediately lock it back to read-only:

```bash
sudo mount -o remount,rw /etc/olg/factory
sudo install -o root -g root -m 0400 birth.key /etc/olg/factory/birth.key
sudo install -o root -g root -m 0444 birth.crt birth.ca serial.txt manifest.json manifest.sig /etc/olg/factory/
sudo mount -o remount,ro /etc/olg/factory
```

*(The ISO build installs `/usr/share/olg/pki2/manufacturing_root.pub` and `/usr/share/olg/pki2/config.json` at `0444 root:root` automatically.)*

### Step 8 — Verify factory identity and reboot
```bash
sudo /opt/olg/tools/pki2_client --mode verify-factory --wan-pci <wan-pci-bdf>
sudo reboot
```
> **Note:** A full reboot is mandatory after factory provisioning or `reset_appliance.sh` so the appliance boots with `OLG_CERTS` mounted read-only and re-verifies hardware identity before `vfio-pci` binding.

---

## 3. Troubleshooting Error Codes

| Error Code | Cause |
| --- | --- |
| `FACTORY_PROVISIONING_REQUIRED` | Missing one or more required files in `/etc/olg/factory/` or `manufacturing_root.pub` |
| `FACTORY_FILE_INVALID` | Symlink, non-regular file, wrong permissions (e.g. `birth.key` not `0400`), or non-root ownership |
| `FACTORY_SIGNATURE_INVALID` | `manifest.sig` failed ECDSA P-256 SHA-256 verification against `manufacturing_root.pub` |
| `FACTORY_MANIFEST_INVALID` | Invalid schema, unknown/duplicate JSON keys, invalid MAC/fingerprint, or placeholder UUID |
| `FACTORY_ENVIRONMENT_MISMATCH` | Host environment conflicts with signed `manifest.json` `environment` |
| `FACTORY_TRUST_MISMATCH` | `birth.ca` is invalid or fails CA bundle parsing/environment checks |
| `FACTORY_CERT_INVALID` | `birth.crt` failed chain, expiry, KeyUsage, EKU, Organization, or CN verification |
| `FACTORY_KEY_MISMATCH` | `birth.key` does not match `birth.crt` public key |
| `FACTORY_FINGERPRINT_MISMATCH` | `birth.crt` SPKI SHA-256 does not match `birth_public_key_fingerprint` |
| `FACTORY_HARDWARE_MISMATCH` | Physical WAN MAC or chassis UUID differs from signed `manifest.json` |
| `FACTORY_BOOT_RECORD_INVALID` | WAN NIC bound to `vfio-pci` without valid same-boot `/run/olg/factory-verification.json` |
| `IDENTITY_TAMPER_DETECTED` | `serial.txt` or `/etc/ucentral/interface_map.json` conflicts with signed manifest serial |

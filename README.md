# OpenLAN Gateway (OLG) Ubuntu Orchestrator

[![Architecture Guide](https://img.shields.io/badge/Docs-REQUIREMENTS.md-blue.svg)](./REQUIREMENTS.md)
[![Technical Spec](https://img.shields.io/badge/Docs-SPEC.md-green.svg)](./SPEC.md)
[![Build Manifest Spec](https://img.shields.io/badge/Docs-BUILD__MANIFEST__SPEC.md-orange.svg)](./BUILD_MANIFEST_SPEC.md)
[![Status](https://img.shields.io/badge/Status-Operational-brightgreen.svg)](#)

> [!NOTE]
> **Implementation Status**: Implemented & Operational.
> The orchestration script (`scripts/startup_node.sh`), configuration templates (`config/`), compiled helper tools (`tools/`), and systemd unit (`systemd/olg-orchestrator.service`) are fully implemented and verified.

**`olg-ubuntu-orchestrator`** provides an automated zero-touch deployment and boot reconciliation system for the OpenLAN Gateway (OLG) appliance on Ubuntu host systems. It orchestrates hardware virtualization (KVM/QEMU/Libvirt), isolated management network bridges (Netplan/systemd-networkd), VFIO PCI passthrough for WAN interfaces, appliance PKI self-bootstrapping, and dynamic declarative state sync via NATS JetStream Key-Value stores for VyOS virtual routers.

---

## System Architecture Overview

```text
┌────────────────────────────────────── HOST ──────────────────────────────────────┐
│                                                                                  │
│   [ISP Modem] ──► Physical WAN NIC ──(VFIO PCI)──────────────────┐               │
│                                                                  │               │
│   ┌─── Management Network (br-mgmt / 192.168.254.0/24) ──────┐   │               │
│   │                                                          │   │               │
│   │   Host OS:      br-mgmt       (192.168.254.2, GW: .1)    │   │               │
│   │                 Published:    192.168.254.2:4222 /       │   │               │
│   │                               127.0.0.1:4222             │   │               │
│   │                                 ▲                        │   │               │
│   │   ┌─── Docker Bridge (veth) ────┼────────────────────┐   │   │               │
│   │   │     nats-server   (veth ──► :4222)               │   │   │               │
│   │   │     ucentral      (veth ──► talks to nats)       │   │   │               │
│   │   └──────────────────────────────────────────────────┘   │   │               │
│   │                                                          │   │               │
│   │   TAP Device:   vnet2 (VirtIO) ──────────────────────┐   │   │               │
│   └──────────────────────────────────────────────────────┼───┘   │               │
│                                                          │       │               │
│   [LAN Clients] ◄─ Physical LAN NIC / USB Dongle ────┐   │       │               │
│                                                      │   │       │               │
│ ┌─────────────────────────────── VYOS VM ────────────┼───┼───────┼─────────────┐ │
│ │                                                    │   │       │             │ │
│ │                                                    │   │       ▼             │ │
│ │                                                    │   │     eth0 (Member)   │ │
│ │                                                    │   │       │             │ │
│ │                                                    │   │       ▼             │ │
│ │                                                    │   │     br0 (WAN Bridge)│ │
│ │                                                    │   │     [DHCP Client]   │ │
│ │                                                    │   │           ▲         │ │
│ │                                                    │   │           │         │ │
│ │                                                    │   │    [SNAT Rule 100]  │ │
│ │                                                    │   │      (Masquerade)   │ │
│ │                                                    │   │           ▲         │ │
│ │                                                    │   ▼           │         │ │
│ │                                                    │  mgmt0 (MGMT)─┤         │ │
│ │                                                    │  (192.168.    │         │ │
│ │                                                    │   254.1/24)   │         │ │
│ │                                                    │               │         │ │
│ │                                                    ▼               │         │ │
│ │                                                   eth2 (Member)    │         │ │
│ │                                                    │               │         │ │
│ │                                                    ▼               │         │ │
│ │                                                   br1 (LAN Switch) ┘         │ │
│ │                                                   (192.168.100.1/24)         │ │
│ │                                                   [DHCP Server: br1]         │ │
│ └──────────────────────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────────────────┘
```

For complete architectural details, crash resilience semantics, and subnet mappings, see [REQUIREMENTS.md](./REQUIREMENTS.md).

---

## Repository Layout

```text
olg-ubuntu-orchestrator/
├── README.md                     # Master Architecture & Overview (this file)
├── REQUIREMENTS.md               # Master Architecture & Hardware Requirements
├── SPEC.md                       # Technical Specifications for Scripts & Tools
├── BUILD_MANIFEST_SPEC.md        # Comprehensive Specification for Declarative Manifests
├── build.yaml                    # Master declarative build manifest (tracked, dev-mode by default)
├── build.yaml.example            # Production manifest reference template
├── build.local.yaml              # Local developer overrides (git-ignored, optional)
├── build.sh                      # Unified Master Appliance & ISO Builder engine
├── build/                        # Image Building Pipeline
│   ├── cache/                    # Downloaded base artifacts (Ubuntu ISO, VyOS QCOW2, debs)
│   ├── output/                   # Build artifacts (vyos-golden.qcow2, appliance ISO, sha256)
│   └── iso/                      # Enterprise ISO scaffolding
│       ├── autoinstall/          # Cloud-init unattended installation configuration
│       ├── grub/                 # Headless serial console GRUB configuration
│       └── scripts/              # Post-install late-command scripts (finish_install.sh)
├── systemd/                      # Systemd Service Definitions
│   └── olg-orchestrator.service  # One-shot boot reconciliation unit (/etc/systemd/system/)
├── config/                       # Configuration Templates
│   ├── netplan_bridges.yaml      # Netplan template for host management bridge (br-mgmt)
│   ├── nats.conf                 # NATS server JetStream & Operator/Account JWT resolver template
│   ├── resolver.conf             # NATS Memory Account Resolver template
│   ├── docker-compose.yml        # Declarative Docker Compose microservices specification
│   ├── hardware-profile.json     # Authoritative hardware topology map template
│   ├── ucentral_client_template.json # Baseline uCentral cloud gateway configuration
│   └── vyos_initial_state.json   # Declarative initial configuration envelope for VyOS
├── scripts/                      # Orchestration Scripts
│   └── startup_node.sh           # Master one-shot node setup & dynamic VM orchestrator
└── tools/                        # Auxiliary Utilities
    ├── go.mod                    # Go module definition for tools
    └── cmd/
        ├── pki_init/main.go      # Go source code for NATS PKI bootstrapping utility
        └── kv_config_init/main.go# Go source code for NATS KV pusher & TLS readiness probe
```

---

## Enterprise Appliance Image Building (Single Command SDK)

The repository provides a fully automated, manifest-driven build pipeline that compiles all microservices, injects the VyOS agent into the router master disk, and packages a 100% air-gapped, unattended installer ISO.

### 1. Build on Fresh Clone (Development Mode)
The repository is tracked with a pre-configured **[`build.yaml`](./build.yaml)** set to **development mode** (`build_mode: "dev"`). Fresh checkouts build immediately out-of-the-box with default development credentials and zero manual configuration:

```bash
# Build golden VyOS QCOW2 and installer ISO out-of-the-box
./build.sh
```

### 2. Local Developer Overrides (`build.local.yaml`)
Do **not** overwrite `build.yaml` with `build.yaml.example`. To customize parameters or override settings without modifying tracked git files, create an optional **`build.local.yaml`** (which is `.gitignore`d). 

The builder automatically deep-merges `build.local.yaml` on top of `build.yaml`:
* **Scalars & Primitives**: Replaced directly.
* **Dictionaries**: Recursively merged key-by-key.
* **Lists**: **Replaced in full**.

```yaml
# build.local.yaml (optional, git-ignored)
# Example of scalar and nested dictionary overrides:
appliance:
  version: "1.0.0-dev-local"

vyos:
  base_image:
    admin_password: "CustomDevPassword123!"
```

> [!IMPORTANT]
> **List Replacement Semantics & Custom Manifests**:
> Overriding a list key (such as `vyos.binaries`, `host.binaries`, `host.containers`, or `host.files`) replaces the entire list from `build.yaml` with the list provided in `build.local.yaml`. Partial list entries that omit required fields (e.g. `type`, `dest`, `build_cmd`) will fail manifest validation before artifact downloads or compilation start.
>
> * For modifying, adding, or removing component list entries, the recommended workflow is to copy `build.yaml` to a custom manifest (e.g., `cp build.yaml my-build.yaml`), customize the components, and invoke:
>   ```bash
>   ./build.sh --config my-build.yaml
>   ```
>   *(Note: Custom manifests supplied via `--config` are intentionally isolated and are not implicitly overridden by `build.local.yaml`).*
> * Alternatively, if specifying a list in `build.local.yaml`, provide the complete replacement list with all required fields for each component.

### 3. Production Release Builds (`build.yaml.example`)
For release builds, secure-by-default production mode prohibits default passwords. Refer to **[`build.yaml.example`](./build.yaml.example)** as the production template.

To build in production mode, supply protected secret files or configure `build_mode: "production"` in your manifest:

```bash
# Option A: Using protected secret files (recommended for production & CI pipelines)
# Secrets are mounted into the build container as read-only files at /run/secrets/
# and are never exposed via process command line arguments (argv) or container environment variables.
./build.sh --production \
  --admin-password-file /path/to/vyos_password.txt \
  --host-admin-password-file /path/to/host_password.txt

# Option B: Using password file environment variables
export VYOS_ADMIN_PASSWORD_FILE="/path/to/vyos_password.txt"
export HOST_ADMIN_PASSWORD_FILE="/path/to/host_password.txt"
./build.sh --production
```

> [!WARNING]
> **Residual Exposure of Legacy CLI / Environment Interfaces**:
> Passing credentials via inline CLI arguments (`--admin-password <pass>` / `--host-admin-password <pass>`) or direct environment variables (`VYOS_ADMIN_PASSWORD` / `HOST_ADMIN_PASSWORD`) is retained for backwards compatibility and local testing only. Although `build.sh` isolates and mounts them via temporary secure files (`0600`) into `/run/secrets/` before launching Docker, inline CLI arguments remain visible in host process listings (`ps aux`, `/proc/*/cmdline`) while host environment variables are visible in `/proc/*/environ`. For all production environments, use `--admin-password-file` or `VYOS_ADMIN_PASSWORD_FILE`.

### 4. Build Engine Options
```bash
./build.sh [OPTIONS]
```
* `./build.sh` : Complete build of both VyOS golden disk and bootable installer ISO.
* `./build.sh --vyos-only` : Builds only `vyos-golden.qcow2`.
* `./build.sh --iso-only` : Packages only the bootable Ubuntu ISO (requires `vyos-golden.qcow2`).
* `./build.sh --dev` : Force development build mode (allows default credentials).
* `./build.sh --production` : Force production build mode (enforces secure credential policies).
* `./build.sh --config <PATH>` : Path to custom manifest (Default: `./build.yaml`).

The script will:
* Check and auto-install any missing host tools (`xorriso`, `7z`, `curl`, `sha256sum`, `docker`, `go`, `qemu-utils`).
* Download base artifacts if not already in `build/cache/`.
* Resolve all binaries, fetch external patch repos, apply patches, and compile inside container sandboxes.
* Inject binaries, patches, shared libs, VirtIO-FS channels, and systemd units into `vyos-golden.qcow2`.
* Build and package Docker images into `/opt/olg/docker-cache/`.
* Assemble the hybrid bootable ISO with pre-cached offline deb packages, unattended cloud-init, and headless serial GRUB at:
  ```text
  build/output/olg-appliance-1.0.0-dev-amd64.iso     # Default development build
  build/output/olg-appliance-1.0.0-amd64.iso         # Production release build
  ```

### 5. Flash to USB Drive
Identify your USB drive with `lsblk` (e.g. `/dev/sda`), then unmount and write:
```bash
sudo umount /dev/sda* 2>/dev/null || true

# For default development build:
sudo dd if=build/output/olg-appliance-1.0.0-dev-amd64.iso of=/dev/sda bs=4M status=progress conv=fsync

# For production release build:
# sudo dd if=build/output/olg-appliance-1.0.0-amd64.iso of=/dev/sda bs=4M status=progress conv=fsync
sync
```

Boot the target appliance from the USB drive. The installer runs unattended, formats the internal drive, sets up IOMMU, installs packages, and shuts down/reboots when complete.

---

## First-Boot Appliance Provisioning (Cloud Connectivity)

Once the appliance boots from the internal SSD, complete the following steps to establish connection with your OpenWiFi Cloud Gateway (`openwifi.wlan.local:15002`):

> [!NOTE]
> **DNS & Controller Resolution**:
> By default, the uCentral client connects to `wss://openwifi.wlan.local:15002` with TLS SNI `openwifi.wlan.local` (configured in `/etc/olg/client/config.json`).
> Ensure `openwifi.wlan.local` is resolvable via your local DNS / DHCP server, or update `/etc/olg/client/config.json` (`cloud.url` and `cloud.tls.server_name`) with your production controller's FQDN.

### 1. Verify USB LAN Hardware Path (`/etc/olg/hardware-profile.json`)
Check the sysfs path of your connected USB network adapter:
```bash
ls -d /sys/bus/usb/devices/*/net/* /sys/bus/usb/devices/*/*/net/* 2>/dev/null
```
Ensure `/etc/olg/hardware-profile.json` has the matching `usb_path` (e.g. `"2-1"` or `"1-4"`).

### 2. Set Device Serial & Capabilities
* Ensure `/etc/ucentral/interface_map.json` contains the serial number registered in your OpenWiFi controller:
  ```json
  { "serial": "<REGISTERED_DEVICE_SERIAL>" }
  ```
* Place your appliance capabilities JSON into:
  ```bash
  sudo cp capabilities.json /etc/ucentral/capabilities.json
  sudo chmod 0644 /etc/ucentral/capabilities.json
  ```

### 3. Install mTLS Cloud Certificates
Place your 3 cloud certificates in `/etc/olg/device-certs/` (accessible to both uCentral and VyOS RTTY):
```bash
# Copy certificates into place
sudo mkdir -p /etc/olg/device-certs
sudo cp ca.pem cert.pem key.pem /etc/olg/device-certs/

# Enforce secure permissions
sudo chmod 0755 /etc/olg/device-certs
sudo chmod 0644 /etc/olg/device-certs/*.pem
```

### 4. Restart Client & Verify Live Connection
```bash
sudo docker restart ucentral-client
sudo docker logs -f ucentral-client
```
Expected output:
```text
[NATS STATE] Changed to: connected
ws: dialing wss://openwifi.wlan.local:15002
ws: connected, performing handshake...
ws: connect handshake frame sent
[WS STATE] Changed to: connected
ws: session sess-1 active, connected and verified
```

---

## Immutable Hardware Profile & Interface Resolution

Each OpenLAN Gateway appliance model ships with an immutable model hardware profile baked into `/etc/olg/hardware-profile.json`. `startup_node.sh` validates and allocates interfaces according to the declared profile:

1. **Hardware Profile (`/etc/olg/hardware-profile.json`)**:
   * Declares `host_management` (preserved on Ubuntu host OS under native kernel driver).
   * Declares `wan` (allocated to `vfio-pci` for VyOS WAN passthrough).
   * Declares `lan` (USB dongle topology path e.g. `2-1` or PCI/SFP controller list).
2. **Pluggable SFP/SFP+ Optical Modules**:
   * Optical transceivers do not participate in port identity. Interfaces are identified by stable platform PCIe topology paths and BDFs. Transceiver insertion, removal, or replacement does not affect appliance boot.
3. **Mandatory Profile Enforcement**:
   * If `/etc/olg/hardware-profile.json` is missing or declared devices fail `sysfs` topology validation, `startup_node.sh` halts immediately (`exit 1`) to prevent unsafe driver unbinding or misallocation.

---

## Automated Node Deployment & Execution

`startup_node.sh` automates the end-to-end cold boot sequence:
1. **Preflight Audit**: Verifies host tools (`virsh`, `docker`, `jq`, `openssl`), pre-cached container images, and cryptographic SHA-256 integrity of `/opt/olg/images/vyos-golden.qcow2`.
2. **Hardware Profile Resolution**: Reads `/etc/olg/hardware-profile.json`, validates physical paths in sysfs, verifies 1:1 dedicated IOMMU isolation, and binds WAN/LAN NICs to `vfio-pci` using sysfs `driver_override`.
3. **Appliance PKI Self-Bootstrapping**: Generates local Root CA, NATS server TLS certificates (with SANs), NATS Operator/Account JWTs, and role-scoped decorated `.creds` files (`orchestrator.creds`, `ucentral.creds`, `vyos_agent.creds`).
4. **Host Management Bridge**: Brings up `br-mgmt` on `192.168.254.2/24`.
5. **Docker Stack & Readiness Gate**: Boots `nats-server` and `ucentral-client` on `olg-bridge` and executes a bounded TLS probe before proceeding.
6. **JetStream State Seeding**: Seeds `config/vyos_initial_state.json` into NATS KV bucket `cfg_desired` (key `desired.vyos`).
7. **VyOS VM Launch**: Dynamically generates Libvirt domain XML with native `<transient/>` disk handling, VirtIO-FS secrets mount (`guest_secrets`), and starts `vyos-router`.

### Usage

```bash
# Run node orchestrator & boot reconciliation
sudo ./scripts/startup_node.sh

# Force recreation of the VM with a fresh transient overlay
sudo ./scripts/startup_node.sh --recreate-vm

# Force reset desired configuration in NATS JetStream KV store
sudo ./scripts/startup_node.sh --force-reseed
```

#### CLI Flags
* `--image <PATH>`: Path to VyOS Golden Master QCOW2 image (Default: `/opt/olg/images/vyos-golden.qcow2`).
* `--force-reseed`: Overwrites desired router configuration in NATS KV store with baseline initial state.
* `--recreate-vm`: Stops any running instance and restarts `vyos-router` with a fresh transient overlay.
* `--skip-netplan`: Skips applying Netplan bridge configuration.

---

## Related Documentation

* [Architecture & Requirements Guide](./REQUIREMENTS.md)
* [Technical Specifications & Script Contracts](./SPEC.md)

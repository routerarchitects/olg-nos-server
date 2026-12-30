# OpenLAN PKI 2.0 Generic Requirement Specification

---

## 1. Overview & Architectural Scope

This specification establishes the universal, platform-independent functional and security requirements for the **PKI 2.0 Infrastructure and Lifecycle Management Subsystem** across OpenLAN / Telecom Infra Project (TIP) compliant network appliances.

PKI 2.0 establishes a multi-tiered cryptographic trust model that decouples factory hardware identity from dynamic cloud controller management. It defines formal requirements for hardware identity binding, Enrollment over Secure Transport (RFC 7030 EST), Cloud Discovery Service (CDS) interaction, storage abstraction, and automated certificate lifecycle management.

```text
                       +--------------------------------------------------+
                       |           OPENLAN ROOT CA (20-Year Trust)        |
                       +--------------------------------------------------+
                                                  |
                       +-------------------------+------------------------+
                       |                                                  |
                       v                                                  v
      +-----------------------------------+             +-----------------------------------+
      |      OpenLAN Birth Issuing CA     |             |    OpenLAN Device / Server CA     |
      +-----------------------------------+             +-----------------------------------+
                       |                                                  |
           [Factory Injection]                                 [Dynamic RFC 7030 EST]
                       |                                                  |
                       v                                                  v
      +-----------------------------------+             +-----------------------------------+
      |        BIRTH CERTIFICATE          |             |      OPERATIONAL CERTIFICATE      |
      | - Storage: Protected Partition    |             | - Storage: Dynamic Runtime Store  |
      | - CN = Device Hardware Identifier |             | - CN = Device Hardware Identifier |
      | - Validity: >= 10 Years           |             | - Validity: No range cap          |
      | - Purpose: Client mTLS to EST     |             | - Purpose: mTLS to Cloud Gateway, |
      |   server simpleenroll only        |             |   rtty, & CDS Redirector          |
      +-----------------------------------+             +-----------------------------------+
                       |                                                  ^
                       |              1. EST simpleenroll                 |
                       +--------------------------------------------------+
```

---

## Phase 1: PKI & Certificate Authority (CA) Hierarchy Requirements

### REQ-PKI-01: Root and Subordinate CA Architecture
* **REQ-PKI-01.1 (Root CA):** A dedicated, offline root certificate authority (*OpenLAN Root CA*) must be established with a minimum 20-year operational validity.
* **REQ-PKI-01.2 (Birth Issuing CA):** A dedicated subordinate CA (*OpenLAN Birth Issuing CA*) must be dedicated exclusively to signing device Birth Certificates during factory commissioning.
* **REQ-PKI-01.3 (Device/Operational Issuing CA):** A dedicated subordinate CA (*OpenLAN Device Issuing CA*) must be coupled to RFC 7030 EST servers to issue dynamic Operational Certificates.
* **REQ-PKI-01.4 (Server Issuing CA):** A subordinate CA (*OpenLAN Server Issuing CA*) must issue server certificates for cloud controllers, gateways, and Cloud Discovery Services (CDS).
* **REQ-PKI-01.5 (Demo/QA Environment Isolation):** A parallel, cryptographically isolated staging/demo hierarchy (*OpenLAN Demo Root CA*, *OpenLAN Demo Birth CA*) must exist with distinct Subject DNs to isolate QA and lab deployments from production. A self-signed certificate must not be accepted by an official Demo EST server unless explicitly signed by the Demo CA hierarchy.

### REQ-PKI-02: Certificate Profiles & Cryptographic Attributes
* **REQ-PKI-02.1 (Key Algorithms):** Support RSA 2048/4096-bit or ECC NIST P-256 (secp256r1) keypairs with SHA-256 or SHA-384 hashing.
* **REQ-PKI-02.2 (Subject DN Standard & Factory Identity):** 
  * The `CommonName` (CN) of both Birth and Operational certificates must match the authoritative, factory-authorized appliance hardware identifier (e.g., permanent signed manifest serial, non-placeholder chassis serial, or permanent burned-in MAC address e.g., `CN = 9602497672` or `CN = 001122334455`).
  * **Factory Manifest & Trust Anchor Policy:** A factory manifest is authoritative **only if cryptographically authenticated** (e.g., verified via a detached digital signature from the offline manufacturing root CA) or protected by a hardware-enforced root of trust (e.g., TPM 2.0 EK). DMI BIOS serial numbers and physical MAC addresses alone are **not strong trust anchors**: DMI tables frequently contain generic placeholder strings (such as "Default string", "To be filled by O.E.M.", or "System Serial Number") and MAC addresses can be spoofed or altered. Uninitialized BIOS/DMI placeholder strings must be rejected as invalid identities, and unauthenticated DMI/MAC values must serve strictly as secondary correlation checks against the cryptographically authenticated manifest.
  * The Organizational Unit (`OU`), Organization (`O`), and Country (`C`) must reflect official TIP/OpenLAN standards.
* **REQ-PKI-02.3 (Key Usage & Extended Key Usage):**
  * **Birth Certificate:** `KeyUsage = digitalSignature, keyEncipherment`; `ExtendedKeyUsage = clientAuth`.
  * **Operational Certificate:** `KeyUsage = digitalSignature, keyEncipherment`; `ExtendedKeyUsage = clientAuth`.
  * **Controller/Gateway Certificate:** `KeyUsage = digitalSignature, keyEncipherment`; `ExtendedKeyUsage = serverAuth`.
* **REQ-PKI-02.4 (Validity Periods):**
  * Birth Certificates: Minimum 10 years (`3,650 days`, no upper bound).
  * Operational Certificates: No issued lifetime-range restriction (`NotBefore <= now < NotAfter` enforced during chain verification).

---

## Phase 2: Factory Manufacturing & Birth Provisioning Requirements

### REQ-MFG-01: Hardware Key Generation & Injection
* **REQ-MFG-01.1 (Secure Key Generation):** The factory private key must be generated inside the appliance cryptographically or within a secure Hardware Security Module (HSM) on the factory line. The private key must **never** be exported unencrypted or stored in generic installation media.
* **REQ-MFG-01.2 (Birth Certificate Injection):** The factory line issues a Certificate Signing Request (CSR) to the *Birth Issuing CA*, and the signed Birth Certificate is written into persistent, protected storage.
* **REQ-MFG-01.3 (Identity Binding Audit):** Prior to release from manufacturing, the appliance must verify that:
  1. The private key and birth certificate form a cryptographically matched keypair (`modulus(cert) == modulus(key)`).
  2. The certificate Subject CN matches the immutable hardware identity.
  3. The certificate signature verifies successfully against the trusted OpenLAN Birth CA root bundle.
* **REQ-MFG-01.4 (Access Restrictions):** Injected factory credentials must be stored with restricted read permissions (equivalent to POSIX `0400` or `0440`) owned strictly by privileged system daemons.

---

## Phase 3: Hardware Storage & Persistence Abstraction

### REQ-STR-01: Universal Storage Medium Abstraction
Appliances must abstract physical storage to ensure that Birth credentials survive OS upgrades, dual-bank A/B firmware switches, and software factory resets across heterogeneous platforms:
* **REQ-STR-01.1 (Embedded Flash / MTD / UBI Architectures):**
  * For raw NAND appliances, use dedicated UBI volumes (e.g. `ubi0:certificates`).
  * For raw NOR/SPI appliances with wear-leveling constraints, use dual A/B partitions (e.g. `insta1` and `insta2`) toggled atomically via bootloader environment pointers (`cert_part`). Reading must never flip active pointers.
  * For read-only SquashFS MTD partitions, unpack birth credentials to a volatile overlay and persist operational updates to writable non-volatile MTD blocks (`devinfo`).
* **REQ-STR-01.2 (Server / Block Device Architectures):**
  * For x86 or ARM appliances running standard Linux block devices (NVMe, SATA SSD, eMMC), a dedicated, persistent GPT partition (labeled `OLG_CERTS` or `CERTIFICATES`) must be isolated from root OS filesystems.
  * System installers must identify target drives via stable hardware paths (`/dev/disk/by-id/` or `/dev/disk/by-path/`) and preserve the identity partition during full-disk operating system reinstallation.
* **REQ-STR-01.3 (Dual-Boot & Upgrade Migration):**
  * When firmware or OS upgrades toggle the active bank (e.g., `bank_A` $\leftrightarrow$ `bank_B` or `rootfs1` $\leftrightarrow$ `rootfs2`), early initialization must detect if the current bank lacks operational credentials, discover the inactive bank's storage, and migrate the certificate store automatically.
* **REQ-STR-01.4 (Factory Reset Retention):**
  * System reset utilities (e.g., `firstboot`, user configuration wipe, or appliance reset scripts) must strictly purge operational certificates and dynamic configurations while leaving the hardware factory birth partition intact.
  * On subsequent boot, early initialization must detect missing operational credentials and automatically trigger a fresh EST enrollment.

---

## Phase 4: RFC 7030 EST Server & Client Protocol Specifications

### REQ-EST-01: RFC 7030 & RFC 8951 Protocol Compliance
The EST client and server must implement RFC 7030 as updated by RFC 8951 over TLS (port 443 or custom 8001):
* **REQ-EST-01.1 (`/.well-known/est/simpleenroll`):**
  * **Transport:** TLS 1.2 or TLS 1.3 with strict server certificate verification against the OpenLAN CA bundle.
  * **Client Authentication:** Mutual TLS (mTLS) mandatory. The client **must** authenticate using its factory **Birth Certificate**.
  * **Request Body & Wire Encoding (RFC 8951):** HTTP `POST` containing a PKCS#10 CSR with `Content-Type: application/pkcs10` (DER-encoded CSR represented in RFC 4648 Base64 without PEM armor headers). In accordance with RFC 8951, the `Content-Transfer-Encoding: base64` header **must not** be required by servers or clients; receivers must accept payloads whether the header is present or absent (ignoring it if present) and tolerate valid Base64 whitespace.
  * **Server Validation:** The EST server verifies that the CSR Subject CN exactly matches the client Birth Certificate CN.
  * **Success Response (HTTP 200):** Response payload must be `application/pkcs7-mime; smime-type=certs-only` (or `application/pkcs7-mime`) containing the Base64-encoded CMS/PKCS#7 `SignedData` certs-only structure.
  * **Pending Response (HTTP 202):** The client must support HTTP 202 (Accepted) and parse the `Retry-After` header (RFC 7231 / RFC 7030 Section 4.2.3), scheduling a re-check without treating the transaction as a fatal error.
* **REQ-EST-01.2 (`/.well-known/est/simplereenroll`):**
  * **Client Authentication:** mTLS mandatory. The client **must** authenticate using its **current, active Operational Certificate** (not the factory birth certificate).
  * **Wire Encoding & Response:** Adheres to the same RFC 8951 Base64 wire encoding and `application/pkcs7-mime` certs-only response format as `simpleenroll`.
* **REQ-EST-01.3 (`/.well-known/est/cacerts`):**
  * HTTP `GET` returning the CA certificate bundle in Base64-encoded certs-only PKCS#7 format (`application/pkcs7-mime; smime-type=certs-only`).
  * **Trust-Anchor Invariant:** CA certificates downloaded from `/cacerts` are candidate intermediate certificates and must **never** be automatically promoted to trusted root anchors. The client must validate certificate paths back to pre-provisioned, pinned root trust anchors. The client appends the OpenLAN legacy trust anchor (`openlan.pem`) to maintain backward compatibility.

### REQ-EST-02: Dynamic EST Server Discovery & Precedence
The appliance must resolve the target EST server using this strict priority order:
1. **Explicit Administrative Override:** Environment variable (`EST_SERVER`), CLI argument, or local configuration override. If declared, it must take absolute precedence over all automated discovery methods.
2. **DNS CAA Record Query:** Query the DNS CAA record of the discovered controller's FQDN:
   ```sh
   dig @localhost <controller_fqdn> CAA +short | cut -d'"' -f2
   ```
   If returned, the discovered hostname must be used as the EST server endpoint.
3. **Birth CA Issuer Fallback:** Inspect the Issuer DN of the Birth Certificate:
   * Issuer matches `/OpenLAN Demo Birth CA/` $\rightarrow$ `qaest.certificates.open-lan.org:8001`
   * Issuer matches `/OpenLAN Birth Issuing CA/` $\rightarrow$ `est.certificates.open-lan.org:443`
   * Default fallback $\rightarrow$ `est.certificates.open-lan.org:443`

---

## Phase 5: Cloud Discovery & State Machine Specifications

### REQ-DISC-01: Discovery Finite State Machine (FSM)
The discovery daemon must implement a 5-state finite state machine:
1. **`DISCOVER` (0):** Sequentially polls discovery methods. Initiates EST enrollment upon discovering a controller or before attempting CDS lookup.
2. **`VALIDATING` (1):** Controller candidate identified and written to configuration. Starts client daemon. Waits up to 120 seconds (`timeouts.validate`) for successful connection.
3. **`ONLINE` (2):** Client connects successfully over mTLS. Persists state to `discovery.state.json`. Clears candidate failure blocklists.
4. **`OFFLINE` (3):** Connection lost. Enters offline timer (`timeouts.offline = 4 hours` + random skew) to prevent flapping.
5. **`ORPHAN` (4):** Device remained offline beyond threshold. Transitions back to `DISCOVER` to re-scan for new controllers.

```text
       +-------------------------------------------------------------+
       |                                                             |
       v                                                             | (Validation Timeout > 120s)
  +----------+      Discovered Gateway            +--------------+   |
  | DISCOVER | ---------------------------------> |  VALIDATING  | --+
  +----------+                                    +--------------+
       ^                                                 |
       |                                                 | (Client mTLS Connected)
       | (Periodic Re-enroll / Inactive Fallback)        v
       |                                            +----------+
       +------------------------------------------- |  ONLINE  |
                                                    +----------+
                                                         |
                                                         | (Connection Lost)
                                                         v
  +----------+         Offline > 4 Hours            +----------+
  |  ORPHAN  | <----------------------------------- | OFFLINE  |
  +----------+                                      +----------+
```

### REQ-DISC-02: Discovery Priority & Protocol Order
1. **DHCP Options:**
   * **Option 138 (CAPWAP AC IPv4):** Evaluates IPv4 address string (e.g. `192.168.1.10:15002`).
   * **Option 224 (Private String):** Evaluates FQDN string (e.g. `controller.corp.com:15002`).
   * **Security & Compatibility Policy:** Disabling TLS hostname verification over unauthenticated DHCP is prohibited by default. Connections must validate against DNS names or IP Subject Alternative Names (SANs). To maintain compatibility with existing field deployments whose certificates lack IP SANs, an explicit, auditable administrative bypass configuration may be supported, but must never be engaged automatically or silently.
2. **Static Flash Gateway:** Fallback to pre-configured local gateway descriptor (`gateway.flash`).
3. **Standard Local FQDN:** Fallback to resolving `openwifi.wlan.local:15002`.
4. **Cloud Discovery Service (CDS) Redirector:**
   * **Endpoint:** `https://discovery.open-lan.org/v1/devices/${serial}` (or `discovery-qa.open-lan.org`).
   * **Authentication:** Mandatory mTLS using the **Operational Certificate** (`operational.pem` + private key + `operational.ca`).
   * **Architectural Ordering Invariant:** Because CDS requires an operational certificate for authentication, the appliance **must** complete EST `simpleenroll` before contacting the CDS redirector.
   * **EST Failure Handling on Initial Bootstrapping (Finding 5):** If the EST server is unreachable or enrollment fails during initial bootstrapping (when no operational certificate exists on the appliance), **the system must not fall through or attempt CDS queries**. Querying CDS without an operational certificate is structurally impossible and will fail with client authentication errors. In this state, the system must block CDS queries, enter an exponential backoff retry loop (10s–300s) for EST server resolution, and continue polling local discovery candidates (DHCP Option 138/224, Flash gateway, local FQDN). CDS discovery is unblocked only after EST `simpleenroll` successfully issues an operational certificate.

---

## Phase 6: Automated Lifecycle & Renewal Specifications

### REQ-REN-01: Expiry Monitoring & Background Renewal
* **REQ-REN-01.1 (Periodic Expiry Audit):** The system must execute a recurring expiry check at least once every hour.
* **REQ-REN-01.2 (Renewal Threshold):** 
  * Production threshold: absolute 1 year (`365 days` / `31536000` seconds) remaining.
  * Demo/QA threshold: 3 days.
* **REQ-REN-01.3 (Renewal Execution):**
  * When the operational certificate enters the expiration window, the daemon invokes EST `simplereenroll`.
  * **Credential Invariant:** Re-enrollment authenticates using the **current, valid Operational Certificate**, not the factory birth certificate.
  * Upon successful renewal, the operational certificate store is atomically updated, and dependent daemons are notified to reload TLS contexts.

### REQ-REN-02: Transactional Integrity & Zero-Downtime Rotation
* **REQ-REN-02.1 (Atomic Staging & Pre-Installation Cryptographic Validation - Finding 8):**
  * Candidate certificates must be staged in temporary files (`.tmp`) and must undergo strict pre-installation cryptographic validation (algorithm-neutral keypair public-key match supporting RSA and ECDSA, certificate signature against CA chain, validity window, and required `clientAuth` Extended Key Usage) **before** replacing active credentials or advancing transaction state.
  * **Staging Rejection Invariant:** If any pre-installation validation check fails (e.g. invalid signature, missing `clientAuth` EKU, serial mismatch, or key mismatch), the candidate files must be purged immediately (`rm -f *.tmp`). The defective certificate is **rejected during staging, before installation**. Active operational credentials must not be modified, consumer services must not be restarted, and the failure must be logged to telemetry.
* **REQ-REN-02.2 (Structured Verification & Operational Rollback Protection):**
  * Following credential installation and consumer notification/restart, the system must verify operational health via **structured service status or explicit generation acknowledgment** (e.g. structured state telemetry indicating `cert_generation: N+1` or systemd service property queries), rather than fragile free-form string matching in service logs.
  * Because cryptographic defects are rejected during staging, rollback protection safeguards against **operational handshake failures** on persistent services (e.g. controller-side revocation/CRL check or account de-authorization) and verified guest credential readiness for on-demand services (e.g. RTTY). If live service validation fails, the system must roll back to the previous operational certificate generation (`.prev`). Transient cloud network unreachability must not trigger an unnecessary credential rollback.

---

## Phase 7: Application Consumption & Security Governance

### REQ-APP-01: Multi-Consumer Synchronization
* **REQ-APP-01.1 (Consumer Distribution):** All system services requiring cloud mTLS (e.g., uCentral WebSocket client, RTTY remote console, 802.1X/RADIUS authenticators) must consume the active Operational Certificate (`operational.pem`), private key, and CA chain (`operational.ca`).
* **REQ-APP-01.2 (Least Privilege & Key Delivery Security):** 
  * Daemons consuming operational credentials must not have write or delete permissions over the factory birth credentials.
  * **Residual Extraction Risk of Key Reuse:** When private key reuse is practiced (Model A - upstream compatible behavior), the permanent factory private key is exposed as a runtime key for application consumers. While read-only mounting prevents modification or deletion, it leaves an inherent residual risk of key extraction if an application consumer process is compromised.
  * **Decoupled Key Architecture:** When separate operational key generation is practiced (Model B - target security architecture), a distinct disposable operational key is generated for operational certificates; the permanent factory birth key remains strictly isolated within privileged storage and is never exposed to application consumers.
* **REQ-APP-01.3 (Downgrade Prevention):** Firmware upgrade utilities must check target firmware metadata for PKI 2.0 / EST support (`"est_supported": 1`). Upgrades to legacy images lacking EST support must be strictly blocked to prevent appliance management isolation.

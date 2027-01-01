<div align="center">

<img src="router/api/static/images/gadnet-logo.png" alt="GADNET" width="96" height="96">

# GADNET — Zero Trust Network Router

**Zero Trust network router for Raspberry Pi 5 powered by Alpine Linux 3.24, pure `nftables`, local-first privacy, and a bilingual Home Hub & Expert PWA.**

**English** | [Polski](README.pl.md)

![Version](https://img.shields.io/badge/version-0.1.86%20(Beta)-0ea5e9)
![Platform](https://img.shields.io/badge/platform-Raspberry%20Pi%205%20%7C%20Alpine%203.24-1e293b)
![Firewall](https://img.shields.io/badge/firewall-pure%20nftables-16a34a)
![UI](https://img.shields.io/badge/UI-EN%20%2F%20PL%20PWA-6366f1)
![License](https://img.shields.io/badge/license-AGPL--3.0--only%20(core)-f59e0b)

[What Is GADNET?](#what-is-gadnet) ·
[How It Works](#how-it-works) ·
[Key Advantages](#key-advantages) ·
[Development Status & Roadmap](#development-status--roadmap) ·
[Getting Started](#getting-started) ·
[Admin Interface](#admin-interface) ·
[Documentation](#documentation) ·
[License](#license)

<br><br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screenshots/home-hub-green-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/screenshots/home-hub-green-light.png">
  <img src="docs/images/screenshots/home-hub-green-dark.png" alt="GADNET Home Hub with live status chameleon" width="92%">
</picture>

<br>
<sub><em>GADNET Home Hub adapts to your GitHub light or dark theme automatically. All screenshots use synthetic demo data.</em></sub>

</div>

---

## What Is GADNET?

**GADNET** is a **Zero Trust network router** engineered for **Raspberry Pi 5 (4 GB / 8 GB)** on **Alpine Linux 3.24** using a diskless/overlay (`lbu`) architecture.

It strictly separates the **data plane** from the **control plane**:

- **Data plane:** Linux kernel **`nftables`** (`inet gadnet`, `bridge gadnet_br`, `arp gadnet_arp`) handles packet forwarding, zone isolation, anti-spoofing, and NAT at kernel speed.
- **Control plane:** A single-worker **Python 3.14 / FastAPI 0.137.1** application backed by **Redis 8** and a responsive **Vanilla JS PWA** served at **`https://admin.gadnet.lan`**.

GADNET is built for **households, families, seniors, and micro-businesses / SOHO** that want strict device isolation, practical protection policies, and modern cryptography without a mandatory cloud account or vendor lock-in.

> **Local-first transparency:** Network configuration, device profiles, policies, and audit logs stay on your router with no mandatory cloud account. However, the router is **not** air-gapped — it makes external connections for encrypted upstream DNS (DoT), signed update and installer checks (`updates.gadnet.pl`, sending the device certificate serial and IP address), blocklist and threat-intelligence feed updates, and optional admin-enabled services (off-device SSH/S3 backups, outbound `browser-relay`, or router federation relays).

---

## How It Works

```mermaid
flowchart LR
    WAN["Internet (WAN)"] <--> NFT["Linux Kernel nftables (inet gadnet / bridge / arp)"]

    subgraph ZONES["Security Zones (Default Deny)"]
        ADMIN["admin (Management)"]
        ISOL["isolation (Quarantine)"]
        TRUST["trusted (Approved Devices)"]
        GUEST["guest (Internet Only)"]
        IOT["iot (Smart Home)"]
    end

    NFT <--> ZONES

    subgraph DNS["DNS Policy Layer"]
        DM["dnsmasq"] --> UB["Unbound (RPZ + bypass blocking)"]
        UB --> DOT["Encrypted Upstream DoT"]
    end

    ZONES --> DNS

    subgraph CTRL["Control Plane (Single-Worker)"]
        API["FastAPI 0.137.1 + Redis 8 + PWA"]
        HUB["Home Hub and Expert Panel"]
        PKI["Internal PKI / EST / SCEP"]
        DET["Detection, C2 and ML Anomaly"]
        GW["Browser Gateway (:8446) / TURN (:3478)"]
    end

    API --- NFT
    API --- DNS
    API --- HUB
    API --- PKI
    API --- DET
    API --- GW

    GW -. "optional outbound" .-> EXT["browser-relay / Router Federation / wp-agent"]
```

### 1. Default-Deny Zone Isolation (`nftables`)

Every unknown device lands in **`isolation`** with no internet or LAN access until approved by an administrator. Five built-in zones enforce a stateful inter-zone firewall matrix using pure `nftables`:

| Zone | Flat Mode (`192.168.1.0/24` on `br-lan`) | 802.1Q VLAN Mode | VLAN ID | Purpose |
|---|---|---|---|---|
| `admin` | `192.168.1.2–192.168.1.10` | `192.168.5.0/24` | `5` | Router administration (port `8443`) |
| `isolation` | `192.168.1.200–192.168.1.250` | `192.168.10.0/24` | `99` | Quarantine for newly connected or unapproved devices |
| `trusted` | `192.168.1.11–192.168.1.50` | `192.168.20.0/24` | `10` | Approved personal and household devices |
| `guest` | `192.168.1.51–192.168.1.100` | `192.168.25.0/24` | `20` | Internet-only access, isolated from other zones |
| `iot` | `192.168.1.101–192.168.1.150` | `192.168.30.0/24` | `30` | Smart-home devices kept separate from personal hardware |

In **flat mode**, all zones share the `192.168.1.0/24` subnet on `br-lan` with distinct IP address ranges, Wi-Fi AP client isolation, and `(MAC, leased IP)` enforcement. In **802.1Q VLAN mode**, each zone receives its own `/24` subnet and dedicated bridge for use with a managed switch.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/network-map.png" alt="Interactive Network Map showing zones and connected devices">
      <br><sub><strong>Network Map</strong> — interactive topology grouped by Zero Trust zone</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/zones.png" alt="Zone Manager displaying VLAN subnets and access matrix">
      <br><sub><strong>Zone Manager</strong> — VLAN subnets, QoS, and inter-zone access matrix</sub>
    </td>
  </tr>
</table>

### 2. Device Identification, Anti-Spoofing & DNS Policy Layer

- **Multi-signal device identity:** GADNET does **not** rely solely on MAC addresses. Traffic is bound to `(MAC, leased IP)` pairs (`MAC_IP_PINNING`), and isolated devices are blocked immediately by MAC (`GADNET_ISOLATION`). Passive **DHCP fingerprinting** (RFC 2132 Options 55/60, `ISOLATION_FINGERPRINT_ENABLED` and `NETMAP_BLOCK_FOLLOW_FINGERPRINT`) detects devices that randomize or change their MAC address to evade quarantine or block rules and re-applies those restrictions automatically — while never granting access on a fingerprint alone (because fingerprints can be forged; instead, the router can propose merging the new MAC for administrator approval). Managed and authenticated devices can additionally be bound with **client certificates (mTLS)** and **behavioral/TLS (JA3/JA4) fingerprints**.
- **Anti-spoofing enforcement:** Packets from an IP address that was not leased by the router (for example, an address entered manually on a device) are immediately dropped by the firewall, logged as an `ip_spoof` audit event, and sent as an alert to the administrator.
- **Forced DNS policy layer:** Traffic on port 53 to external resolvers is redirected to the router's DNS layer (`dnsmasq` → `Unbound`). Public DoH/DoT/DoQ bypass resolvers are rejected by IP and hostname (including Firefox's automatic DoH canary domain `use-application-dns.net` and iCloud Private Relay by default).
- **Encrypted DNS:** Upstream resolution uses DNS-over-TLS (DoT); local DoH and DoQ listeners are also supported.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/dns-filter.png" alt="Domain Filtering dashboard with query statistics and block rate">
      <br><sub><strong>Domain Filtering</strong> — DNS query analytics, blocklists, and DoH/DoT/DoQ rules</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/connection-rules.png" alt="Connection Rules controlling device-to-device LAN access">
      <br><sub><strong>Connection Rules</strong> — explicit per-device LAN allowances, blocks, and logging</sub>
    </td>
  </tr>
</table>

### 3. Two-Stage First Boot & Passwordless Admin

- **Stage 1 (no admin yet):** Expands the root partition to fill the SD card, offers a local HDMI GUI or console configuration chooser (language, time zone, network settings), generates the internal Root and Intermediate CA, and brings up a temporary Setup AP / LAN onboarding portal.
- **Stage 2 (admin active):** Secures access to the admin panel at **`https://admin.gadnet.lan`** with **WebAuthn/FIDO2 passkeys** (supported on desktops and compatible phones) or an admin **client certificate + PIN**, disables the temporary setup certificate probe, and activates full zone policies.

### 4. Household, Browser & Smart-Home Protection

- **Role- and device-level policies:** Per-zone, per-device, per-user, and per-role DNS category filtering, SafeSearch, internet schedules, and `AIAccessPolicy`.
- **Paired `GADNET Browser` (Windows / Android):** Connects to the router's local TLS CONNECT gateway (`:8446`) and TURN relay (`:3478`) using a passkey, DPoP grant, and household client certificate. This enables keyword filtering, YouTube channel/creator rules, and search-AI controls, and can be enforced across a device using the **`GADNET Browser only` (`browser_only`)** firewall mode.
- **Anti-scam banking shield:** When configured with bank domains and target communicator or remote-access apps, the router blocks those apps on that device upon detecting a connection to a bank site (which can interrupt an active communicator call) and sends alerts if notifications are enabled. Paired Android `GADNET Browser` (with opt-in consent) also reports cellular call state (never the phone number). *Scope limit:* it does not cover mobile data outside the relay, unconfigured apps, or voice authenticity verification.
- **Smart-home, printing & cameras:** Controlled cross-zone **mDNS reflection** and an **IPP print proxy** allow discovery and printing across isolated zones without flattening the network, alongside dedicated camera management.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/home-hub-zones.png" alt="Home Hub Kanban board organizing household devices by security zone">
      <br><sub><strong>Home &amp; Zones</strong> — drag-free zone board with household owners and approval status</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/browser-install.png" alt="GADNET Browser QR installation sheet with CA fingerprint">
      <br><sub><strong>GADNET Browser</strong> — QR pairing with Root CA fingerprint verification</sub>
    </td>
  </tr>
</table>

### 5. Monitoring, Post-Quantum Readiness & Federation

- **Layered detection & auditing:** Combines deterministic rules, C2 DNS beacon detection, unsupervised ML `IsolationForest` behavioral anomaly detection (learns normal patterns), TLS JA3/JA4 & SNI observation, conntrack Traffic Destinations, and a tamper-evident hash-chained audit trail.
- **Internal PKI & enrollment:** Root/Intermediate CA, CRL/OCSP checks, **RFC 7030 EST** enrollment server (`:8447`), and initial **SCEP** enrollment.
- **Post-quantum cryptography posture:** Hybrid TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`) protects supported connections to router listeners, and **`SLH-DSA-128s`** verifies OTA update manifests. *Scope limit:* connections to external banks and websites still negotiate TLS directly between the browser and the remote server.
- **Router Federation & remote services:** Trusted GADNET routers verify one another with hybrid **Ed25519 + ML-DSA-65** keys (member/guest fleet passports + live CRL) and share selected HTTP/HTTPS/WebSocket/TCP/UDP/TURN services through a relay — including a Split-TLS web host proxy — without opening WAN ports. Optional **`browser-relay`** lets paired `GADNET Browser` reach selected LAN services remotely (end-to-end TLS 1.3 pinned to the router Root CA; the relay still processes device certificate identity, IP address, channel state, and frame sizes). Optional **`wp-agent`** monitors remote WordPress hosts over mTLS/relay.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/anomaly-detection.png" alt="Anomaly Detection view with ML IsolationForest status and active alerts">
      <br><sub><strong>Anomaly Detection</strong> — rule-based and unsupervised ML <code>IsolationForest</code> alerts</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/pqc-status.png" alt="Post-Quantum Cryptography status showing hybrid TLS 1.3 ML-KEM handshakes">
      <br><sub><strong>PQC Status</strong> — live hybrid TLS 1.3 (<code>X25519MLKEM768</code>) telemetry</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/federation.png" alt="Router Federation connection map between trusted routers">
      <br><sub><strong>Router Federation</strong> — fleet passports and private shared services</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/traffic-destinations.png" alt="Traffic Destinations view showing per-device bandwidth totals">
      <br><sub><strong>Traffic Destinations</strong> — conntrack upload/download totals per device</sub>
    </td>
  </tr>
</table>

### 6. Private Services Without a Public Address

GADNET can share a NAS, an internal panel, a camera, or a self-hosted application with people and partner sites **without publishing it on the internet**:

| Way | Who connects | How |
|---|---|---|
| **Remote LAN access** | Household members with a paired `GADNET Browser` | One named device and one TCP port per grant (phone apps chosen by the administrator can get up to 7 more ports of the same device), unlocked with a passkey; no subnet access |
| **Router Federation** | Devices behind trusted GADNET routers, in the zones each partner's administrator allows on their own router | HTTP/HTTPS, WebSocket, TCP, UDP, or TURN services; the same local address can be offered to multiple trusted routers independently, each with its own signed offer, per-partner relay secret, and access terms |

#### Example: a company opens its CRM or intranet to clients

The CRM runs on a server in the company office and has no public address. The company and its clients A and B each have a GADNET router.

1. The administrators verify each other's routers by reading out the key fingerprints, for example over the phone.
2. The company administrator assigns the service to the IP address of the CRM server, adds it to the terms of client A and client B, and sends each of them a separate signed offer.
3. Each client's administrator loads the offer, approves the name, and chooses which of their own zones may use the CRM, for example `trusted`.
4. An employee of client A opens an address such as `https://0123456789ab.crm.company.lan` and signs in to the CRM as usual. The prefix comes from the company router's key. Other devices in the company stay out of reach.
5. When the work with client A ends, the company suspends that router. Client A loses access at once, and client B keeps working.

Each router guards its own side:

- **The company router** decides which partner may use which service. It does not know the client's network: it sees the partner's router, not its zones or devices.
- **The client's router** decides who on the client's side may use the service, and lets through only the zones its administrator chose. A device stays in the zone the administrator assigned and cannot switch by itself; traffic from a manually typed address is dropped.

An intranet, a documentation portal, or an ordering system works the same way.

#### Example: a home NAS while you are away

The administrator chooses the NAS, its HTTPS port, and the person who may open it. At home, that person pairs `GADNET Browser` and prepares remote access once. Later, in a hotel, they confirm with a passkey and open the NAS. The cameras, the printer, and the router panel stay out of reach.

**Why it matters:** automated attack frameworks such as [ARTEX](https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign), mass scanners, and botnets start by finding something reachable: a subdomain, an open port, a login page with a known vulnerability. A service shared only this way gives them no such starting point:

- **No open WAN port and no public DNS record for the service.** The router connects *out* to a relay. The partner's router publishes the name only in its own local DNS.
- **Identity before the application.** Federated routers prove their identity to each other with Ed25519 + ML-DSA-65 signatures, and household members use a passkey together with the key of their paired app. The service receives no traffic before that succeeds.
- **One service, not the network.** Trusting a router opens nothing by itself. Each service is offered per partner on its own terms, and the `admin` and `isolation` zones can never be shared.
- **Per-partner withdrawal without disrupting others.** Removing a service from one partner's terms closes that partner's connections to it. Suspending or untrusting the partner, or loading a CRL that revokes the fleet passport it was trusted with, closes all its connections and also removes its secret from the relay. Other trusted routers offered the same service keep working.

> **What it does not cover:** this reduces the attack surface, it does not make a service immune. The relay itself has a public address and sees connection metadata, though not the content. A compromised device in an allowed zone can still attack the shared service, so keep the application updated and its own sign-in enabled. A service that is also exposed through port forwarding or a public host stays scannable there. In version `0.1.86`, federation needs 802.1Q VLAN mode on both routers; flat mode is supported from the next release. Federation is beta and awaits a field trial between two physical routers. See Router federation and Remote LAN access.

---

## Key Advantages

- **True Default-Deny Zero Trust:** Kernel-speed `nftables` enforcement, automatic quarantine for unknown devices, `(MAC, leased IP)` pinning with passive DHCP fingerprinting, and Wi-Fi AP isolation prevent lateral movement by default.
- **Local-First Privacy:** Policies, device profiles, and audit logs live on your hardware with no mandatory cloud account and transparent disclosure of external network connections.
- **Home Hub + Expert Mode (EN & PL):** A guided daily dashboard for families and non-technical owners paired with a full 6-section expert interface in English and Polish, light & dark themes, and a mobile-first PWA.
- **Modern & Post-Quantum-Ready Cryptography:** WebAuthn/FIDO2 passkeys, internal PKI with EST, hybrid PQ TLS 1.3 on router listeners, `SLH-DSA-128s` signed OTA manifests, hybrid Ed25519 + ML-DSA-65 router federation, AES-256-GCM at-rest encryption, Argon2id, and HKDF-SHA-256.
- **Practical Family & SOHO Controls:** Unified DNS, SafeSearch, AI-access, and creator rules alongside configurable anti-scam banking rules, smart-home mDNS reflection, and print proxying across isolated zones.
- **Resilient Appliance & Supply-Chain Discipline:** Diskless Alpine `lbu` overlay with atomic commits, signed OTA updates carrying code plus Python/Alpine packages with automatic rollback, off-device SSH/S3 backup verification alerts, CycloneDX 1.6 SBOMs with Grype CVE gating, and CRA-aligned coordinated vulnerability disclosure ([SECURITY.md](SECURITY.md)).

> **Honest scope & trade-offs:** GADNET targets the **home / SOHO (~1 GbE)** segment on Raspberry Pi 5 rather than multi-gigabit ASIC enterprise NGFWs. The control plane intentionally runs in **single-worker mode (`workers: 1`)** to guarantee atomic secret/PKI/state initialization and consistent rate-limit accounting; packet forwarding runs in the Linux kernel, not Python.

---

## Development Status & Roadmap

- **Current release line:** **`0.1.86`** (**Active Beta**, pre-1.0 — `Development Status :: 4 - Beta` in [config/pyproject.toml](config/pyproject.toml))
- **Core stack:** Alpine Linux `3.24` (`aarch64`), Python `3.14` (image) / `3.11+` (dev), FastAPI `0.137.1`, Pydantic `2.13.4`, Redis 8, pure `nftables`
- **Source release milestone:** Core router source ships inside every image and OTA bundle under AGPL-3.0-only (`/static/licenses/gadnet/core-source.tar.gz`, see [SOURCE.md](SOURCE.md)). The same source is published at <https://github.com/gadnet/gadnet>, one commit per release.

| Implemented in `0.1.x` | Beta / Field Validation Ongoing | Planned on Roadmap |
|---|---|---|
| Pure `nftables` 5-zone firewall, flat & 802.1Q VLAN modes, `MAC_IP_PINNING` with DHCP fingerprinting, anti-bypass DNS policy layer (DoT upstream, local DoH/DoQ) | IPv6 `routed-pd` (DHCPv6 IA_NA/IA_PD + ULA/SLAAC/RDNSS) ISP/CPE and physical client interoperability | Public `1.0` source release and automated remote CI/CD enforcing pre-commit, coverage, SBOM, and signed release gates ([CONTRIBUTING.md](CONTRIBUTING.md)) |
| Stage 1 / Stage 2 first-boot provisioning (HDMI GUI & console chooser), WebAuthn/FIDO2 passkey & certificate onboarding | `DNS_FRONT_DNSSEC_VALIDATION` signed-answer interoperability testing on target hardware | Multi-router WireGuard mesh coordination |
| Home Hub + Expert admin PWA (EN & PL, light/dark themes, responsive layout) | Local text/voice assistant (`Whisper` + `Piper` + explicit confirmation gate) — assisted beta workflow pending hardware load & auth validation, not a standalone security guarantee | Native IPv6 CAPPORT RA option 37 support (`radvd` path) |
| Internal PKI (Root/Intermediate CA, CRL/OCSP), RFC 7030 EST server, initial SCEP enrollment | Dedicated managed-switch management VLAN provisioning and remaining LAN management edge cases | Phase B post-quantum secure-communications module (pqc-posture.md) |
| Hybrid PQ TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`) on router listeners & `SLH-DSA-128s` signed OTA updates with rollback (including Python/Alpine packages) | | `cosign` SBOM signing and broader hardware/pilot deployment readiness |
| DNS, AI, and internet access policies; paired `GADNET Browser` (gateway `:8446`, TURN `:3478`, creator/keyword/anti-scam banking shield); optional `browser-relay` | | |
| Unsupervised ML `IsolationForest` anomaly detection, C2 DNS beacon detection, TLS JA3/JA4 & SNI observation, Traffic Destinations, hash-chained audit trail & DSAR tools | | |
| Hybrid Ed25519 + ML-DSA-65 Router Federation (fleets, passports, live CRL, Split-TLS web proxy) and remote WordPress agents (`wp-agent`) | | |
| CycloneDX 1.6 SBOM generation & Grype CVE publication gating | | |

---

## Getting Started

### Hardware Requirements

- **Raspberry Pi 5** (4 GB or 8 GB RAM recommended)
- **MicroSD card:** 32 GB+ Class A2 recommended (16 GB minimum; the 12 GB image expands the root partition on first boot, and the 4 GB boot partition stores overlays, logs, and local backups)
- **Onboard Gigabit Ethernet port** (WAN)
- **USB Ethernet adapter — required** (LAN `eth1`; a single onboard port cannot serve both WAN and LAN)
- **Optional:** managed 802.1Q switch for VLAN mode; external `mac80211` Wi-Fi adapter if AP-side WPA3-SAE or DFS 5 GHz channels are required (the built-in RPi5 CYW43455 radio runs WPA2 without AP-side SAE/DFS)

### Build Host Requirements

- **Linux host** (Ubuntu 22.04+, Debian 12+, or Alpine Linux; WSL on Windows is also supported for image building and `usbipd` flashing — see [scripts/deployment/README.md](scripts/deployment/README.md))
- Docker that can run `linux/arm64` containers. On an x86 host enable it once: `docker run --privileged --rm tonistiigi/binfmt --install arm64`
- Root access (`sudo`), 40 GB+ free disk space, and the host toolchain listed in [scripts/deployment/README.md](scripts/deployment/README.md)

### Option 1: Download the Image

Every [release](https://github.com/gadnet/gadnet/releases) carries the image `gadnet-<version>-rpi5.img.xz` for the **Raspberry Pi 5** only. GitHub limits a file to 2 GiB, so a larger image comes in parts named `.part1`, `.part2` and so on.

1. **Join the parts** (skip this for a single file), in the download folder:
   ```bash
   cat gadnet-0.1.86-rpi5.img.xz.part* > gadnet-0.1.86-rpi5.img.xz      # Linux, macOS
   ```
   ```bat
   copy /b gadnet-0.1.86-rpi5.img.xz.part1+gadnet-0.1.86-rpi5.img.xz.part2 gadnet-0.1.86-rpi5.img.xz
   ```
   The second line is for the Windows Command Prompt. Add `.part3` if there is one.

2. **Check the download.** `SHA256SUMS` lists every file, and `SHA256SUMS.slhdsa.sig` proves that the list comes from GADNET (needs OpenSSL 3.5 or newer). The public key is in this repository:
   ```bash
   sha256sum -c --ignore-missing SHA256SUMS
   openssl pkeyutl -verify -pubin -inkey release-public-key-slhdsa.pem \
       -rawin -in SHA256SUMS -sigfile SHA256SUMS.slhdsa.sig
   ```
   Compare the key with [config/release-public-key-slhdsa.pem](config/release-public-key-slhdsa.pem) and the fingerprint on <https://updates.gadnet.pl/keys>. Do not use a file that fails either check.

3. **Write the image to the card** with Raspberry Pi Imager (*Use custom*, no OS customisation) or balenaEtcher. This erases the card.

4. Continue with step 3 of Option 2: start the router and complete onboarding.

> **Before you rely on it:** this is beta software. A person with a keyboard and screen on the router can sign in as `root` without a password until you set one with `passwd`. SSH is off by default and never accepts `root`.

#### Updates and the access code

`updates.gadnet.pl` serves signed updates and block lists to registered routers. In the panel open **Settings → System updates**, type the **access code** from GADNET (write to **michal@gadnet.pl**) and select **Connect to the update server**. Without a code the router works, but gets no updates until its registration is approved by hand. You can also write the image of a newer release to the card.

### Option 2: Build & Flash the SD Card Image

1. **Clone the repository and build the image:**
   ```bash
   git clone https://github.com/gadnet/gadnet.git
   cd gadnet
   sudo bash image/build-alpine-image.sh
   ```
   No GADNET key is needed. On the first run the build downloads the voice models (about 1.5 GB, checked against SHA-256 pins) and compiles the local AI runtimes, so allow 20 to 60 minutes. Without the signing key the image is built but not signed or published.

   The interactive flash step supports both a clean installation and an in-place, configuration-preserving update on an existing GADNET SD card.

2. **Flash manually (if not using the interactive flasher):**
   ```bash
   gzip -dc scripts/deployment/build/gadnet-alpine-rpi5.img.gz | sudo dd bs=4M of=/dev/sdX status=progress conv=fsync
   ```

3. **Boot the Raspberry Pi 5** and wait roughly 10–15 minutes for automatic Stage 1 provisioning (or use the local HDMI GUI / console chooser).

4. **Complete onboarding and open the panel:**
   - Connect to the Setup AP or LAN, install the Root CA, and create the administrator account.
   - Home / Portal: `http://gadnet.lan`
   - Admin Panel: **`https://admin.gadnet.lan`**

### Option 3: Preview the Admin Dashboard Locally (No Hardware Required)

```bash
pip install -r requirements-dev.txt
python dev/dashboard-preview/preview_server.py --lang en   # or --lang pl
```

Open `http://127.0.0.1:8767/admin`. The preview renders the real dashboard template using sample fixture data; live router changes require hardware.

### Option 4: Local Development Server & Tree Validation

```bash
pip install -r requirements-dev.txt
bash dev/scripts/start_gadnet.sh
bash dev/scripts/validate-source-tree.sh
```

> **Single-worker requirement:** Always run GADNET with exactly **1 worker process** (`workers: 1` in [config/app.yaml](config/app.yaml) or `--workers 1`). Multiple workers cause race conditions during secret generation, certificate creation, file writes, and rate-limit accounting.

---

## Admin Interface

The panel at **`https://admin.gadnet.lan`** offers a guided **Home Hub** (default dashboard) and an **Expert** mode across six collapsible navigation sections, with English and Polish translations, **dark** (default) and **light** themes, and configurable density (`comfortable`, `compact`, `dense`). On desktop the sidebar collapses to an icon rail; below `768 px` it opens as a mobile drawer. The PWA includes an offline fallback, which does not provide live router administration without connectivity.

See administrator passkeys and certificate installation.

### Live Status Mascot: The Chameleon

In **Home Hub**, the chameleon mirrors real-time router state at a glance — changing color alongside the status dot and explaining exactly why in plain language:

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/home-hub-green-dark.png" alt="Green chameleon showing All is well state and color explanation">
      <br><sub><strong>Green — All is well</strong> · Everything healthy, no pending decisions</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/home-hub-turquoise.png" alt="Turquoise chameleon showing New notification state">
      <br><sub><strong>Turquoise — New notification</strong> · Informational event worth knowing about</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/home-hub-amber.png" alt="Amber chameleon showing Needs attention state">
      <br><sub><strong>Amber — Needs attention</strong> · Devices or requests awaiting approval</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/home-hub-red.png" alt="Red chameleon showing Threat or failure state">
      <br><sub><strong>Red — Threat or failure</strong> · Firewall or connectivity issue with guided fix</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>More Screenshots: Central Settings, Network Ports, Devices &amp; PKI</strong></summary>

<br>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/settings-general.png" alt="Settings General tab with System Power and Maintenance health checks">
      <br><sub><strong>Settings — General</strong> · Safe power control, watchdog, backups &amp; health</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/settings-security.png" alt="Settings Security tab with key-only SSH access">
      <br><sub><strong>Settings — Security</strong> · Key-only SSH access, host fingerprint &amp; limits</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/settings-geoblock.png" alt="Settings Geo-blocking tab with country rules and drop counters">
      <br><sub><strong>Settings — Geo-blocking</strong> · Directional country blocking &amp; firewall counters</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/network-ports.png" alt="Network Ports view with physical port chassis diagram">
      <br><sub><strong>Network Ports</strong> · Physical Ethernet roles, WAN config &amp; managed switches</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/devices.png" alt="Devices inventory table with zone badges and status filters">
      <br><sub><strong>Devices</strong> · Inventory, owners, MAC/IP pinning &amp; quick quarantine</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/certificates.png" alt="Certificate Management view showing Root and Intermediate CA status">
      <br><sub><strong>Certificates (PKI)</strong> · Internal Root/Intermediate CA &amp; expiration monitoring</sub>
    </td>
  </tr>
</table>

</details>

### Navigation (6 Sections)

| Section | Pages |
|---|---|
| **Overview** | Dashboard, Network Map, Settings, Plugins |
| **Network** | Remote access and DDNS, Devices, Zones, Network ports, WiFi configuration, Smart-home / mDNS, Cameras, Printing |
| **Protection** | Connection Rules, Domain Filtering, AI Access, Internet Access |
| **Monitoring** | Traffic Destinations, Anomaly Detection, SNI Observation, Activity & Audit |
| **People & Access** | Users, Roles, Sessions, Session Policies, Credentials (WebAuthn), Messages & Alerts, Household onboarding *(opens in a new tab)* |
| **System Security** | API Network Access, Data Subject Rights, Certificates, EST Server, Router identity and fleets, PQC Status, Recovery & Escrow |

### Key Interface Sources

| Element | Source |
|---|---|
| Page shell and assets | [base.html](router/api/templates/base.html) |
| Sidebar and shared dialogs | [admin_header.html](router/api/templates/partials/admin_header.html) |
| Dashboard | [admin_dashboard.html](router/api/templates/admin_dashboard.html), [dashboard_home.html](router/api/templates/partials/dashboard_home.html) |
| Design tokens and sidebar layout | [design-system.css](router/api/static/css/design-system.css), [admin-header.css](router/api/static/css/admin-header.css) |
| Home dashboard appearance | [dashboard-home.css](router/api/static/css/dashboard-home.css) |
| Themes, density, navigation | [theme-manager.js](router/api/static/js/theme-manager.js), [density-manager.js](router/api/static/js/density-manager.js), [admin-router.js](router/api/static/js/admin-router.js) |

---

<details>
<summary><strong>Technical Scope & Known Caveats</strong></summary>

- **IEEE 802.1Q VID 0 & VLAN 1:** VID 0 is priority tagging, not a configurable VLAN network. Bridge-port ingress removes its tag before L2/L3 policy evaluation and preserves PCP 0–7 as packet priority; nested tags are rejected before normalization. VLAN 1 is valid for a configured tagged WAN, and GADNET reserves VLAN 1 for native LAN/switch management by product policy (this reservation does not isolate switch management from clients on default VLAN 1 ports; a dedicated management VLAN and switch-side restrictions remain necessary).
- **Device classification & zone application:** DHCP, hostname, OUI, and scan results are advisory and never grant a zone by themselves. Approving certificate-less devices (e.g., printers or sensors) by MAC and attachment is not cryptographic proof of identity. An ambiguous Linux fingerprint remains unknown rather than becoming a server. Zone changes record their application outcome on the device record; "Configuration applied" confirms configuration steps completed, not client connectivity or switch-side isolation. Interrupted MAC-based changes are retried by the periodic IP reconciler from a durable queue (up to five attempts with increasing delays) only while the assignment remains current. Certificate revocation also queues failed network teardown for retry, distinguishing a revoked certificate from pending cleanup. Cross-zone IP changes cannot retain permanent grants in the old zone.
- **IPv6:** Includes local ULA/SLAAC/RDNSS and a dedicated DHCPv6 IA_NA/IA_PD client for `IPV6_ENABLED=true`, `IPV6_MODE=routed-pd`. VLAN links receive separate `/64` prefixes; flat links share a `/64` and keep zone permissions via MAC identities. Valid prefixes (including deprecated ones) remain in firewall and DNS policies during renumbering, RA withdraws expired prefixes, and DNS uses a stable link-local resolver. Production deployment, ISP/CPE interoperability, and physical clients still require field validation.
- **DNSSEC:** Validation runs in the upstream resolver. The policy layer does not assert `AD` by default (so it is not an end-to-end DNSSEC signal to LAN clients). `DNS_FRONT_DNSSEC_VALIDATION` enables an additional permissive validator and requires `AD`/`CD`/`DO` and signed-answer interoperability testing on target hardware.
- **CAPPORT & SCEP:** CAPPORT discovery is disabled unless `CAPTIVE_PORTAL_API_TRUSTED=true` asserts that intended clients trust the API certificate (setup also requires `SETUP_DHCP_CAPTIVE_API=true`). SCEP supports initial CMS enrollment of device-held CSR keys via an administrator-bound, single-use challenge (RSA transport, RSA/EC CSRs). Renewal, hardware backing guarantees, and hardware attestation are not advertised.
- **NAT reflection:** Covers configured IPv4 forwards and unambiguous live TCP/UDP SNAT mappings on the active WAN, using external-source address/port identity. Dynamic mappings are reconciled from conntrack snapshots (one-second polling by default); ambiguous mappings and read failures withdraw reflection.
- **Single-worker constraint:** `config/app.yaml` enforces `workers: 1`. For multi-site scaling, deploy separate GADNET instances rather than multi-worker processes.

</details>

---

## Repository Layout

See [STRUCTURE.md](STRUCTURE.md) for the full directory guide and installed device paths.

| Component | Source Path | Purpose |
|---|---|---|
| Router application | [router/api/](router/api/), `router/locale/`, `config/` | FastAPI backend, templates, static PWA assets, translations, and [system.conf](config/system.conf) |
| Router system | [router/system/](router/system/), `scripts/lib/` | OpenRC services, `nftables` skeleton, first-boot provisioning, DNS templates, and runtime libraries |
| SD card image builder | [image/build-alpine-image.sh](image/build-alpine-image.sh), `image/build-lib/` | Builds and flashes the Alpine Linux `aarch64` Raspberry Pi 5 image |
| Releases & OTA | [release/ota/build_update_bundle.py](release/ota/build_update_bundle.py), `release/notes/` | Signed OTA bundle generator, publishing tools, and release notes |
| External services | *not in this repository* | `browser-relay`, `code-portal`, `distribution-registry`, `family-dns`, and `wp-agent` are developed and deployed separately |
| Development & tests | [dev/](dev/), [tests/](tests/), [pytest.ini](pytest.ini) | Local launchers, dashboard preview, unit/policy/integration/E2E suites |

## Documentation

| Document | Purpose |
|---|---|
| [STRUCTURE.md](STRUCTURE.md) | Repository map and installed device paths |
| [scripts/deployment/README.md](scripts/deployment/README.md) | Image build, flashing, SBOM, and CVE gating |
| [dev/README.md](dev/README.md) | Local development environment and dashboard preview |
| [docs/runbooks/diagnose-slow-admin-tabs.md](docs/runbooks/diagnose-slow-admin-tabs.md) | Diagnosing slow admin panel tabs |
| [CHANGELOG.md](CHANGELOG.md) | Historical change log |
| [requirements.txt](requirements.txt) · [requirements.lock](requirements.lock) · [requirements-dev.txt](requirements-dev.txt) | Pinned production, locked, and development Python dependencies |

---

## Security & Contributing

- **Security:** Please report suspected vulnerabilities privately to **security@gadnet.pl** — do **not** open public GitHub issues for security bugs. See [SECURITY.md](SECURITY.md) for the CRA Annex II(5) coordinated disclosure policy and SLAs.
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for pre-commit hooks, coding standards, and accepted-risk disclosures. Typical flow: fork → feature branch → run `bash dev/scripts/validate-source-tree.sh` and relevant tests ([pytest.ini](pytest.ini)) → submit a pull request.

## License

The router core, AURA, and router-side clients use **[AGPL-3.0-only](LICENSE)**. The router image and OTA bundle carry the source of their core revision; download it from a running router at `/static/licenses/gadnet/core-source.tar.gz`. See [SOURCE.md](SOURCE.md) for source access and build inputs. The same source is published at <https://github.com/gadnet/gadnet>, one commit per release. Commercial use is permitted under the AGPL; for alternative OEM or white-label terms, contact **michal@gadnet.pl**.

The separately deployed server implementations (`browser-relay`, `code-portal`, `distribution-registry`, and the update server) are not part of this repository and use **FSL-1.1-ALv2**. Each version becomes available under Apache-2.0 two years after the licensor makes that version available. The code portal displays router code under the license accompanying its snapshot.

See the [copyright notice](NOTICE) and [GADNET trademark policy](TRADEMARK.md). Third-party components carry their own licenses; CycloneDX SBOMs inventory dependencies and license metadata where available. See [web UI notices](router/api/static/licenses/README.md) and [dataset attributions](router/api/data/LICENSES.md).

---

*Documentation checked against repository sources (`0.1.86`) on 2026-12-31. This does not verify the version deployed on a specific router.*

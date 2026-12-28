# Cisco Layer 2 VLAN Segmentation Lab

[![Platform](https://img.shields.io/badge/Platform-Cisco%20Packet%20Tracer%209.0.1-1ba0d7?logo=cisco&logoColor=white)](labs/vlan_segmentation_lab.pkt)
[![Switch](https://img.shields.io/badge/Switch-Catalyst%202960--24TT-0f172a)](configurations/switch-config.txt)
[![IOS](https://img.shields.io/badge/Cisco%20IOS-15.0(2)SE4-0284c7)](configurations/switch-config.txt)
[![License](https://img.shields.io/badge/License-MIT-10b981)](LICENSE)

A structured Cisco switching lab demonstrating **Layer 2 VLAN segmentation and broadcast domain isolation** on a Cisco Catalyst `2960-24TT` switch. Six end hosts are segmented into three isolated VLANs (`VLAN 10`, `VLAN 20`, and `VLAN 30`) with dedicated `/24` IPv4 subnets—proving that intra-VLAN traffic is switched normally at Layer 2 while inter-VLAN traffic is strictly blocked without a Layer 3 routing boundary.

---

## Architecture & Topology

![Cisco VLAN Segmentation Topology](topology/vlan-topology.png)

### Lab Scope & Objectives
- Create and verify standard-range VLANs (`10`, `20`, `30`) in the Catalyst 2960 VLAN database (`flash:vlan.dat`).
- Configure static Layer 2 access ports (`switchport mode access`, `switchport access vlan <id>`) on `Fa0/1` through `Fa0/6`.
- Assign static IPv4 addressing per VLAN subnet with no default gateway to demonstrate pure Layer 2 isolation.
- Validate **intra-VLAN reachability** (`0%` packet loss) and **inter-VLAN isolation** (`100%` packet loss) via ICMP echo tests.
- Document senior-engineer audit findings and production-hardening recommendations.

---

## VLAN & IP Addressing Plan

| VLAN ID | VLAN Name | Subnet / CIDR | Subnet Mask | Broadcast Address | Assigned Switch Ports | Connected Hosts |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | `default` *(unused)* | *Unassigned* | — | — | `Fa0/7–24`, `Gi0/1–2` | *None (unused)* |
| **10** | **ADMIN** | `192.168.10.0/24` | `255.255.255.0` | `192.168.10.255` | `Fa0/1`, `Fa0/2` | `PC0`, `Laptop0` |
| **20** | **STUDENTS** | `192.168.20.0/24` | `255.255.255.0` | `192.168.20.255` | `Fa0/3`, `Fa0/4` | `PC1`, `PC2` |
| **30** | **IT** | `192.168.30.0/24` | `255.255.255.0` | `192.168.30.255` | `Fa0/5`, `Fa0/6` | `PC3`, `PC4` |

---

## Device & Port Allocation Matrix

| Device | Model | Interface | Switch Port | Cable Type | VLAN ID | IPv4 Address | Subnet Mask | Default Gateway | MAC Address |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **Switch0** | `2960-24TT` | `Vlan1` (shut) | — | — | `1` | *None* | — | *None* | — |
| **PC0** | `PC-PT` | `FastEthernet0` | `Fa0/1` | Straight-Through | `10` | `192.168.10.1` | `255.255.255.0` | *None* | `0060.47CA.7672` |
| **Laptop0** | `Laptop-PT` | `FastEthernet0` | `Fa0/2` | Straight-Through | `10` | `192.168.10.2` | `255.255.255.0` | *None* | `0001.6371.718E` |
| **PC1** | `PC-PT` | `FastEthernet0` | `Fa0/3` | Straight-Through | `20` | `192.168.20.1` | `255.255.255.0` | *None* | `000A.416E.61EC` |
| **PC2** | `PC-PT` | `FastEthernet0` | `Fa0/4` | Straight-Through | `20` | `192.168.20.2` | `255.255.255.0` | *None* | `0060.5C72.B800` |
| **PC3** | `PC-PT` | `FastEthernet0` | `Fa0/5` | Straight-Through | `30` | `192.168.30.2` | `255.255.255.0` | *None* | `00E0.A32E.404C` |
| **PC4** | `PC-PT` | `FastEthernet0` | `Fa0/6` | Straight-Through | `30` | `192.168.30.1` | `255.255.255.0` | *None* | `0090.219D.5B6E` |

---

## Switch Configuration Highlights

[configurations/switch-config.txt](configurations/switch-config.txt) contains both:
1. **Section 1 — Verbatim Baseline Lab Configuration:** Exact `vlan.dat` definitions and `show running-config` extracted from `Switch0`.
2. **Section 2 — Production-Hardened Configuration:** Ready-to-apply enterprise access-layer hardening (Rapid-PVST+, PortFast + BPDU Guard, `switchport nonegotiate`, unused ports shut down and parked in `VLAN 999`, dedicated Management SVI `Vlan99`, and SSHv2-only VTY access).

Key baseline access-port assignments:

```ios
interface range FastEthernet0/1 - 2
 switchport mode access
 switchport access vlan 10
!
interface range FastEthernet0/3 - 4
 switchport mode access
 switchport access vlan 20
!
interface range FastEthernet0/5 - 6
 switchport mode access
 switchport access vlan 30
```

---

## Verification & Screenshots

### 1. Packet Tracer Logical Workspace
![Network Topology Screenshot](screenshots/network-topology.png)

### 2. Switch VLAN & Interface Verification (`show vlan brief` / `show interfaces status`)
![VLAN Configuration Screenshot](screenshots/vlan-configuration.png)

### 3. End-to-End Connectivity & Isolation Tests
![Connectivity Tests Screenshot](screenshots/connectivity-tests.png)

| Test Case | Source Host (VLAN) | Destination Host (VLAN) | Test Type | Expected Result | Observed Result |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **T1** | `PC0` (`192.168.10.1`, VLAN 10) | `Laptop0` (`192.168.10.2`, VLAN 10) | Intra-VLAN | Reachable (`0%` loss) | **PASS** (4/4 replies) |
| **T2** | `PC1` (`192.168.20.1`, VLAN 20) | `PC2` (`192.168.20.2`, VLAN 20) | Intra-VLAN | Reachable (`0%` loss) | **PASS** (4/4 replies) |
| **T3** | `PC4` (`192.168.30.1`, VLAN 30) | `PC3` (`192.168.30.2`, VLAN 30) | Intra-VLAN | Reachable (`0%` loss) | **PASS** (4/4 replies) |
| **T4** | `PC0` (`192.168.10.1`, VLAN 10) | `PC1` (`192.168.20.1`, VLAN 20) | Inter-VLAN | Blocked (`100%` loss) | **ISOLATED** (Timed out) |
| **T5** | `PC1` (`192.168.20.1`, VLAN 20) | `PC4` (`192.168.30.1`, VLAN 30) | Inter-VLAN | Blocked (`100%` loss) | **ISOLATED** (Timed out) |
| **T6** | `PC4` (`192.168.30.1`, VLAN 30) | `PC0` (`192.168.10.1`, VLAN 10) | Inter-VLAN | Blocked (`100%` loss) | **ISOLATED** (Timed out) |

---

## Repository Structure

```text
cisco-vlan-segmentation-lab/
├── README.md
├── LICENSE
├── .gitignore
├── .github/
│   ├── workflows/
│   │   └── ci.yml                           # GitHub Actions CI validation workflow
│   └── scripts/
│       └── validate_lab.py                  # .pkt drift, IOS hardening & link validator
├── topology/
│   └── vlan-topology.png                    # High-resolution architecture diagram
├── configurations/
│   └── switch-config.txt                    # Switch0 baseline config + production hardening
├── screenshots/
│   ├── network-topology.png                 # Packet Tracer logical workspace view
│   ├── vlan-configuration.png               # Switch CLI verification output
│   └── connectivity-tests.png               # Intra-VLAN & inter-VLAN ping results
└── labs/
    ├── lab-notes.md                         # Engineering notes, audit & troubleshooting
    └── vlan_segmentation_lab.pkt            # Cisco Packet Tracer 9.0.1 lab file
```

---

## How to Run This Lab

1. Install **Cisco Packet Tracer 9.0.1** (or newer).
2. Open [labs/vlan_segmentation_lab.pkt](labs/vlan_segmentation_lab.pkt).
3. Click **Switch0 → CLI** and verify VLANs and access ports:
   ```ios
   enable
   show vlan brief
   show interfaces status
   show mac address-table
   ```
4. Open **Desktop → Command Prompt** on `PC0`, `PC1`, and `PC4` to reproduce the intra-VLAN and inter-VLAN ping tests documented in [labs/lab-notes.md](labs/lab-notes.md).

---

## Next Lab Progression

To evolve this baseline into an enterprise campus lab:
1. **Inter-VLAN Routing (Router-on-a-Stick):** Connect a Cisco 2911/4331 router to `Gi0/1` configured as an IEEE 802.1Q trunk (`switchport mode trunk`), create subinterfaces (`Gi0/0.10`, `.20`, `.30`), and re-home host IPs from `.1` to `.10/.11` so `.1` serves as each VLAN's default gateway.
2. **Layer 3 Switching (SVIs):** Migrate to a Catalyst `3560`/`3650` multilayer switch with `ip routing` and `interface Vlan10/20/30`.
3. **Access Layer Security:** Apply Section 2 of [configurations/switch-config.txt](configurations/switch-config.txt) (unused port parking, Rapid-PVST+, PortFast + BPDU Guard, `switchport nonegotiate`, SSHv2 management) alongside DHCP Snooping, Dynamic ARP Inspection (DAI), and Port Security.

---

## Automated CI Validation (GitHub Actions)

Every push and pull request runs [.github/workflows/ci.yml](.github/workflows/ci.yml) via [.github/scripts/validate_lab.py](.github/scripts/validate_lab.py) (zero external dependencies) to enforce network-as-code quality:

- **Repository & Asset Integrity:** Verifies required lab deliverables, `configurations/` policy, and PNG binary headers/resolution.
- **Packet Tracer (`.pkt`) Decryption & Drift Detection:** Decrypts [labs/vlan_segmentation_lab.pkt](labs/vlan_segmentation_lab.pkt) (Twofish-EAX + zlib) in CI, validates its XML integrity, confirms canvas labels match `Switch0`'s `vlan.dat` (`10 ADMIN`, `20 STUDENTS`, `30 IT`), checks `Fa0/1`–`Fa0/6` access-port bindings, and verifies all 6 endpoints have unique MACs/IPs within their assigned VLAN `/24` subnets.
- **Cisco IOS Hardening Audit:** Validates Section 1 baseline fidelity and audits Section 2 in [configurations/switch-config.txt](configurations/switch-config.txt) for `service password-encryption`, `rapid-pvst`, `portfast`, `bpduguard`, `switchport nonegotiate`, unused port parking (`VLAN 999`), `Vlan1` shutdown, `Vlan99` management SVI, and SSHv2-only VTY access.
- **Documentation Link Check:** Verifies every relative Markdown link and embedded image across the repository.

Run the same validation suite locally anytime:
```bash
python3 .github/scripts/validate_lab.py
```

---

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.

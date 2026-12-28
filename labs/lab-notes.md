# Lab Notes — Cisco Layer 2 VLAN Segmentation & Isolation

**Lab File:** [`vlan_segmentation_lab.pkt`](vlan_segmentation_lab.pkt)  
**Simulator:** Cisco Packet Tracer `9.0.1.0858`  
**Switch Platform:** Cisco Catalyst `2960-24TT` (`2960-lanbasek9-mz.150-2.SE4.bin`, IOS `15.0`)  
**Role / Perspective:** Senior Network Engineering Lab Documentation & Peer Audit

---

## 1. Engineering Objectives

1. **Logical Broadcast Domain Segmentation:** Partition a single physical 24-port Layer 2 switch into three independent broadcast domains (`VLAN 10`, `VLAN 20`, `VLAN 30`) so ARP broadcasts and unknown unicast flooding remain strictly confined to each department.
2. **Explicit Access Port Enforcement:** Move active access ports (`Fa0/1`–`Fa0/6`) out of default `VLAN 1` and statically force access mode (`switchport mode access`) to prevent unintended Dynamic Trunking Protocol (DTP) negotiation.
3. **Layer 2 Isolation Proof:** Demonstrate that hosts connected to the same physical switch cannot communicate across VLAN boundaries without a Layer 3 routing device (router subinterfaces or multilayer switch SVIs).
4. **Operational Verification & Audit:** Validate switching state via Cisco IOS `show` commands and perform a production-readiness review of the baseline lab configuration.

---

## 2. Conceptual Summary

By default, all 26 ports (`Fa0/1`–`Fa0/24` and `Gi0/1`–`Gi0/2`) on an unconfigured Cisco Catalyst 2960 belong to `VLAN 1`. Every host plugged into the switch shares a single broadcast domain.

When VLANs are configured:
- Each VLAN gets its own **MAC address table partition** (Per-VLAN CAM table) and **Per-VLAN Spanning Tree (`PVST+`)** instance (`VLAN0010`, `VLAN0020`, `VLAN0030`).
- An ingress frame arriving on `Fa0/1` (`VLAN 10`) can **only** be forwarded or flooded to other ports assigned to `VLAN 10` (here, `Fa0/2`).
- Even if a host on `VLAN 10` attempts to ping a host on `VLAN 20` (`192.168.20.1`), its IP stack determines the destination is off-subnet (`192.168.10.0/24` ≠ `192.168.20.0/24`). Because no default gateway is configured—and no Layer 3 interface bridges the VLANs—the packet cannot cross the VLAN boundary and ICMP requests time out (`100%` loss).

---

## 3. Step-by-Step Build & Configuration Walkthrough

### Step 1: Create Standard-Range VLANs
Standard-range VLANs (`1–1005`) are stored in `flash:vlan.dat`, **not** in `running-config`.

```ios
Switch> enable
Switch# configure terminal
Switch(config)# vlan 10
Switch(config-vlan)# name ADMIN
Switch(config-vlan)# vlan 20
Switch(config-vlan)# name STUDENTS
Switch(config-vlan)# vlan 30
Switch(config-vlan)# name IT
Switch(config-vlan)# exit
```

### Step 2: Assign Static Access Ports
```ios
Switch(config)# interface range FastEthernet0/1 - 2
Switch(config-if-range)# switchport mode access
Switch(config-if-range)# switchport access vlan 10
Switch(config-if-range)# exit

Switch(config)# interface range FastEthernet0/3 - 4
Switch(config-if-range)# switchport mode access
Switch(config-if-range)# switchport access vlan 20
Switch(config-if-range)# exit

Switch(config)# interface range FastEthernet0/5 - 6
Switch(config-if-range)# switchport mode access
Switch(config-if-range)# switchport access vlan 30
Switch(config-if-range)# end

Switch# copy running-config startup-config
```

### Step 3: Configure Static IPv4 Addressing on End Hosts

| Host | Switch Port | VLAN | IPv4 Address | Subnet Mask | Default Gateway | MAC Address |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| `PC0` | `Fa0/1` | `10` | `192.168.10.1` | `255.255.255.0` | *(blank)* | `0060.47CA.7672` |
| `Laptop0` | `Fa0/2` | `10` | `192.168.10.2` | `255.255.255.0` | *(blank)* | `0001.6371.718E` |
| `PC1` | `Fa0/3` | `20` | `192.168.20.1` | `255.255.255.0` | *(blank)* | `000A.416E.61EC` |
| `PC2` | `Fa0/4` | `20` | `192.168.20.2` | `255.255.255.0` | *(blank)* | `0060.5C72.B800` |
| `PC3` | `Fa0/5` | `30` | `192.168.30.2` | `255.255.255.0` | *(blank)* | `00E0.A32E.404C` |
| `PC4` | `Fa0/6` | `30` | `192.168.30.1` | `255.255.255.0` | *(blank)* | `0090.219D.5B6E` |

---

## 4. CLI Verification Commands & Expected Output

### 4.1 Verify VLAN Database & Port Membership
```ios
Switch# show vlan brief

VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Fa0/7, Fa0/8, Fa0/9, Fa0/10
                                                Fa0/11, Fa0/12, Fa0/13, Fa0/14
                                                Fa0/15, Fa0/16, Fa0/17, Fa0/18
                                                Fa0/19, Fa0/20, Fa0/21, Fa0/22
                                                Fa0/23, Fa0/24, Gig0/1, Gig0/2
10   ADMIN                            active    Fa0/1, Fa0/2
20   STUDENTS                         active    Fa0/3, Fa0/4
30   IT                               active    Fa0/5, Fa0/6
1002 fddi-default                     active
1003 token-ring-default               active
1004 fddinet-default                  active
1005 trnet-default                    active
```

### 4.2 Verify Interface Operational State
```ios
Switch# show interfaces status
```
Confirm `Fa0/1`–`Fa0/6` show `connected` in VLANs `10`, `20`, and `30` at `a-full` / `a-100`.

### 4.3 Verify Dynamic MAC Learning Per VLAN
After running intra-VLAN pings, run:
```ios
Switch# show mac address-table dynamic
```
Expected entries:
- VLAN `10`: `0060.47ca.7672` (`Fa0/1`), `0001.6371.718e` (`Fa0/2`)
- VLAN `20`: `000a.416e.61ec` (`Fa0/3`), `0060.5c72.b800` (`Fa0/4`)
- VLAN `30`: `00e0.a32e.404c` (`Fa0/5`), `0090.219d.5b6e` (`Fa0/6`)

### 4.4 Verify Spanning Tree Per-VLAN Instances
```ios
Switch# show spanning-tree summary
```
Confirm `pvst` mode is active and `Switch0` is root bridge for `VLAN0001`, `VLAN0010`, `VLAN0020`, and `VLAN0030`.

---

## 5. Connectivity Verification Matrix

| Source | Destination | Same VLAN? | Command | Expected Outcome | Result |
| :--- | :--- | :---: | :--- | :--- | :---: |
| `PC0` (`192.168.10.1`) | `Laptop0` (`192.168.10.2`) | Yes (VLAN 10) | `ping 192.168.10.2` | 4/4 Replies (`0%` loss) | PASS |
| `PC1` (`192.168.20.1`) | `PC2` (`192.168.20.2`) | Yes (VLAN 20) | `ping 192.168.20.2` | 4/4 Replies (`0%` loss) | PASS |
| `PC4` (`192.168.30.1`) | `PC3` (`192.168.30.2`) | Yes (VLAN 30) | `ping 192.168.30.2` | 4/4 Replies (`0%` loss) | PASS |
| `PC0` (`192.168.10.1`) | `PC1` (`192.168.20.1`) | No (10 → 20) | `ping 192.168.20.1` | 4/4 Timeouts (`100%` loss) | ISOLATED |
| `PC0` (`192.168.10.1`) | `PC4` (`192.168.30.1`) | No (10 → 30) | `ping 192.168.30.1` | 4/4 Timeouts (`100%` loss) | ISOLATED |
| `PC1` (`192.168.20.1`) | `PC3` (`192.168.30.2`) | No (20 → 30) | `ping 192.168.30.2` | 4/4 Timeouts (`100%` loss) | ISOLATED |
| `PC4` (`192.168.30.1`) | `PC0` (`192.168.10.1`) | No (30 → 10) | `ping 192.168.10.1` | 4/4 Timeouts (`100%` loss) | ISOLATED |

---

## 6. Lab Audit & Senior Engineer Review

A technical inspection of `labs/vlan_segmentation_lab.pkt` (`running-config`, `startup-config`, `vlan.dat`, and endpoint NICs) confirms that all VLAN IDs, names (`10 ADMIN`, `20 STUDENTS`, `30 IT`), port assignments, and host subnets are cleanly aligned. Below are **four production-readiness recommendations** if deploying a similar design on a live enterprise access switch:

### Recommendation 1 — Unused Switch Ports Active in Default VLAN 1 (High in Production)
- **Observed:** `Fa0/7`–`Fa0/24` and `Gi0/1`–`Gi0/2` remain administratively `no shutdown` in `VLAN 1`.
- **Risk:** An unauthorized device plugged into an open wall jack gains immediate access to `VLAN 1` and can attempt DTP negotiation.
- **Remediation:** Shut down unused ports, force `switchport mode access`, disable DTP (`switchport nonegotiate`), and park them in a blackhole VLAN (e.g., `VLAN 999`).

### Recommendation 2 — Host IP `.1` Convention vs. Future Default Gateway (Low / Design)
- **Observed:** `PC0` (`192.168.10.1`), `PC1` (`192.168.20.1`), and `PC4` (`192.168.30.1`) use the first usable host address (`.1`). Also note `PC3` on `Fa0/5` is `.30.2` while `PC4` on `Fa0/6` is `.30.1`.
- **Recommendation:** In production IPAM standards, reserve `.1` (or `.254`) per `/24` exclusively for the Layer 3 gateway (router subinterface or HSRP/VRRP VIP) and allocate endpoints starting from `.10` (static) or `.100` (DHCP pool).

### Recommendation 3 — Access-Port STP Optimizations (Medium)
- **Observed:** `spanning-tree mode pvst` is active with default 30-second Listening/Learning timers on host ports.
- **Recommendation:** Upgrade to `spanning-tree mode rapid-pvst` and apply `spanning-tree portfast` + `spanning-tree bpduguard enable` on all edge access ports so workstations connect immediately without risking rogue bridge loops.

### Recommendation 4 — Management Plane Hardening (High in Production)
- **Observed:** Default hostname (`Switch`), `no service password-encryption`, unconfigured console/VTY authentication, and no dedicated Management SVI.
- **Remediation:** Set a descriptive hostname, enable `service password-encryption`, configure a dedicated management VLAN SVI (e.g., `interface Vlan99`), generate 2048-bit RSA keys, and restrict VTY lines to `transport input ssh`.

> **Ready-to-Apply Hardening Template:** All four recommendations above are integrated as **Section 2** inside [`../configurations/switch-config.txt`](../configurations/switch-config.txt).

---

## 7. Troubleshooting Runbook

| Symptom | Likely Root Cause | Diagnostic Command | Fix |
| :--- | :--- | :--- | :--- |
| Same-VLAN ping fails (`100%` loss) | Port assigned to wrong VLAN, port shutdown, or IP/mask typo on host | `show vlan brief`, `show interfaces status`, `ipconfig` on PC | Verify both ports share exact VLAN ID and same `/24` subnet |
| Link triangle stays amber for 30s | Classic `PVST+` Listening/Learning delay | `show spanning-tree interface Fa0/x` | Wait 30s or enable `spanning-tree portfast` on access ports |
| VLAN disappears after reload | VLAN database not saved or `vlan.dat` deleted | `dir flash:`, `show vlan brief` | Recreate VLANs and run `copy running-config startup-config` |
| Switchport stays in VLAN 1 | Assigned a non-existent VLAN ID without creating it first, or port in trunk mode | `show interfaces Fa0/x switchport` | Create VLAN in global config and set `switchport mode access` |

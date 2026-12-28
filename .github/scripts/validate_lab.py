#!/usr/bin/env python3
"""
Automated CI Validator for Cisco Layer 2 VLAN Segmentation Lab.

Performs four senior-network-engineering validation suites using Python stdlib only:
  1. Repository structure & PNG/PKT asset integrity
  2. Cisco Packet Tracer (.pkt) Twofish-EAX decryption, XML parsing & drift check
  3. Cisco IOS configuration syntax & enterprise hardening audit (switch-config.txt)
  4. Markdown relative link & image reference verification
"""

from __future__ import annotations

import ipaddress
import os
import re
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

EXPECTED_VLANS = {
    "10": "ADMIN",
    "20": "STUDENTS",
    "30": "IT",
}

EXPECTED_ACCESS_PORTS = {
    "FastEthernet0/1": "10",
    "FastEthernet0/2": "10",
    "FastEthernet0/3": "20",
    "FastEthernet0/4": "20",
    "FastEthernet0/5": "30",
    "FastEthernet0/6": "30",
}

VLAN_SUBNETS = {
    "10": ipaddress.ip_network("192.168.10.0/24"),
    "20": ipaddress.ip_network("192.168.20.0/24"),
    "30": ipaddress.ip_network("192.168.30.0/24"),
}


# ---------------------------------------------------------------------------
# Pure-Python Twofish-128 + EAX Decoder for Cisco Packet Tracer (.pkt) files
# ---------------------------------------------------------------------------
_Q0 = [
    [0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4],
    [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD],
    [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1],
    [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA],
]
_Q1 = [
    [0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5],
    [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8],
    [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF],
    [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA],
]
_MDS = [
    [0x01, 0xEF, 0x5B, 0x5B],
    [0x5B, 0xEF, 0xEF, 0x01],
    [0xEF, 0x5B, 0x01, 0xEF],
    [0xEF, 0x01, 0xEF, 0x5B],
]
_RS = [
    [0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E],
    [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
    [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19],
    [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03],
]


def _q_perm(x: int, t: list[list[int]]) -> int:
    a0, b0 = (x >> 4) & 0xF, x & 0xF
    a1 = a0 ^ b0
    b1 = a0 ^ ((b0 >> 1) | ((b0 << 3) & 0xF)) ^ ((8 * a0) & 0xF)
    a2, b2 = t[0][a1], t[1][b1]
    a3 = a2 ^ b2
    b3 = a2 ^ ((b2 >> 1) | ((b2 << 3) & 0xF)) ^ ((8 * a2) & 0xF)
    a4, b4 = t[2][a3], t[3][b3]
    return (b4 << 4) | a4


_QTAB = [[_q_perm(i, _Q0) for i in range(256)], [_q_perm(i, _Q1) for i in range(256)]]


def _gf_mul(a: int, b: int, mod: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= mod
        b >>= 1
    return r


def _mds_vec(y0: int, y1: int, y2: int, y3: int) -> int:
    ys = (y0, y1, y2, y3)
    z = [0, 0, 0, 0]
    for i in range(4):
        acc = 0
        for j in range(4):
            acc ^= _gf_mul(_MDS[i][j], ys[j], 0x169)
        z[i] = acc
    return z[0] | (z[1] << 8) | (z[2] << 16) | (z[3] << 24)


def _rs_word(chunk: bytes) -> int:
    s = [0, 0, 0, 0]
    for i in range(4):
        acc = 0
        for j in range(8):
            acc ^= _gf_mul(_RS[i][j], chunk[j], 0x14D)
        s[i] = acc
    return s[0] | (s[1] << 8) | (s[2] << 16) | (s[3] << 24)


def _rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _ror32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


class _Twofish128:
    def __init__(self, key: bytes):
        m = struct.unpack("<4I", key)
        me, mo = (m[0], m[2]), (m[1], m[3])
        s = (_rs_word(key[8:16]), _rs_word(key[0:8]))
        rho = 0x01010101
        self.K = [0] * 40
        for i in range(20):
            a = self._h((2 * i * rho) & 0xFFFFFFFF, me)
            b = _rol32(self._h(((2 * i + 1) * rho) & 0xFFFFFFFF, mo), 8)
            self.K[2 * i] = (a + b) & 0xFFFFFFFF
            self.K[2 * i + 1] = _rol32((a + 2 * b) & 0xFFFFFFFF, 9)
        l0, l1 = s[0], s[1]
        self.sbox = [[0] * 256 for _ in range(4)]
        for x in range(256):
            y0 = _QTAB[1][_QTAB[0][_QTAB[0][x] ^ (l1 & 0xFF)] ^ (l0 & 0xFF)]
            y1 = _QTAB[0][_QTAB[0][_QTAB[1][x] ^ ((l1 >> 8) & 0xFF)] ^ ((l0 >> 8) & 0xFF)]
            y2 = _QTAB[1][_QTAB[1][_QTAB[0][x] ^ ((l1 >> 16) & 0xFF)] ^ ((l0 >> 16) & 0xFF)]
            y3 = _QTAB[0][_QTAB[1][_QTAB[1][x] ^ ((l1 >> 24) & 0xFF)] ^ ((l0 >> 24) & 0xFF)]
            self.sbox[0][x] = _mds_vec(y0, 0, 0, 0)
            self.sbox[1][x] = _mds_vec(0, y1, 0, 0)
            self.sbox[2][x] = _mds_vec(0, 0, y2, 0)
            self.sbox[3][x] = _mds_vec(0, 0, 0, y3)

    @staticmethod
    def _h(x: int, l_words: tuple[int, int]) -> int:
        l0, l1 = l_words
        y0 = _QTAB[1][_QTAB[0][_QTAB[0][x & 0xFF] ^ (l1 & 0xFF)] ^ (l0 & 0xFF)]
        y1 = _QTAB[0][_QTAB[0][_QTAB[1][(x >> 8) & 0xFF] ^ ((l1 >> 8) & 0xFF)] ^ ((l0 >> 8) & 0xFF)]
        y2 = _QTAB[1][_QTAB[1][_QTAB[0][(x >> 16) & 0xFF] ^ ((l1 >> 16) & 0xFF)] ^ ((l0 >> 16) & 0xFF)]
        y3 = _QTAB[0][_QTAB[1][_QTAB[1][(x >> 24) & 0xFF] ^ ((l1 >> 24) & 0xFF)] ^ ((l0 >> 24) & 0xFF)]
        return _mds_vec(y0, y1, y2, y3)

    def _g(self, x: int) -> int:
        return (
            self.sbox[0][x & 0xFF]
            ^ self.sbox[1][(x >> 8) & 0xFF]
            ^ self.sbox[2][(x >> 16) & 0xFF]
            ^ self.sbox[3][(x >> 24) & 0xFF]
        )

    def encrypt_block(self, block: bytes) -> bytes:
        r0, r1, r2, r3 = struct.unpack("<4I", block)
        r0 ^= self.K[0]
        r1 ^= self.K[1]
        r2 ^= self.K[2]
        r3 ^= self.K[3]
        for r in range(16):
            t0 = self._g(r0)
            t1 = self._g(_rol32(r1, 8))
            f0 = (t0 + t1 + self.K[2 * r + 8]) & 0xFFFFFFFF
            f1 = (t0 + 2 * t1 + self.K[2 * r + 9]) & 0xFFFFFFFF
            r2 = _ror32(r2 ^ f0, 1)
            r3 = _rol32(r3, 1) ^ f1
            r0, r1, r2, r3 = r2, r3, r0, r1
        r0, r1, r2, r3 = r2, r3, r0, r1
        return struct.pack("<4I", r0 ^ self.K[4], r1 ^ self.K[5], r2 ^ self.K[6], r3 ^ self.K[7])


def _dbl_gf128(block: bytes) -> bytes:
    val = int.from_bytes(block, "big")
    msb = val >> 127
    val = ((val << 1) & ((1 << 128) - 1)) ^ (0x87 if msb else 0)
    return val.to_bytes(16, "big")


def _cmac(cipher: _Twofish128, msg: bytes) -> bytes:
    l_blk = cipher.encrypt_block(bytes(16))
    k1 = _dbl_gf128(l_blk)
    k2 = _dbl_gf128(k1)
    if not msg:
        blocks = [bytes([0x80]) + bytes(15)]
        xor_k = k2
    else:
        n = (len(msg) + 15) // 16
        blocks = [msg[i * 16 : (i + 1) * 16] for i in range(n)]
        if len(blocks[-1]) == 16:
            xor_k = k1
        else:
            pad = 16 - len(blocks[-1])
            blocks[-1] = blocks[-1] + bytes([0x80]) + bytes(pad - 1)
            xor_k = k2
    blocks[-1] = bytes(a ^ b for a, b in zip(blocks[-1], xor_k))
    x = bytes(16)
    for b in blocks:
        x = cipher.encrypt_block(bytes(a ^ c for a, c in zip(x, b)))
    return x


def decode_pkt_xml(pkt_path: Path) -> ET.Element:
    raw = pkt_path.read_bytes()
    length = len(raw)
    stage1 = bytes(raw[length - 1 - i] ^ ((length - i * length) & 0xFF) for i in range(length))
    cipher = _Twofish128(bytes([137] * 16))
    ct, tag = stage1[:-16], stage1[-16:]
    n_mac = _cmac(cipher, bytes(15) + b"\x00" + bytes([16] * 16))
    h_mac = _cmac(cipher, bytes(15) + b"\x01")
    c_mac = _cmac(cipher, bytes(15) + b"\x02" + ct)
    expected_tag = bytes(a ^ b ^ c for a, b, c in zip(n_mac, h_mac, c_mac))
    if expected_tag != tag:
        raise ValueError("Packet Tracer Twofish-EAX authentication tag mismatch (corrupted .pkt file)")
    ctr = int.from_bytes(n_mac, "big")
    dec = bytearray(len(ct))
    for off in range(0, len(ct), 16):
        ks = cipher.encrypt_block(ctr.to_bytes(16, "big"))
        ctr = (ctr + 1) & ((1 << 128) - 1)
        chunk = ct[off : off + 16]
        for j, b in enumerate(chunk):
            dec[off + j] = b ^ ks[j]
    dl = len(dec)
    stage2 = bytes(dec[i] ^ ((dl - i) & 0xFF) for i in range(dl))
    expected_size = struct.unpack(">I", stage2[:4])[0]
    xml_bytes = zlib.decompress(stage2[4:])
    if len(xml_bytes) != expected_size:
        raise ValueError(f"Decompressed XML size {len(xml_bytes)} != header {expected_size}")
    return ET.fromstring(xml_bytes)


# ---------------------------------------------------------------------------
# Validation Suites
# ---------------------------------------------------------------------------
class Validator:
    def __init__(self) -> None:
        self.results: list[tuple[str, bool, str]] = []

    def check(self, name: str, ok: bool, detail: str) -> None:
        self.results.append((name, ok, detail))
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name}: {detail}")

    def failed_count(self) -> int:
        return sum(1 for _, ok, _ in self.results if not ok)


def validate_structure_and_assets(v: Validator) -> None:
    required_files = [
        "README.md",
        "LICENSE",
        ".gitignore",
        "topology/vlan-topology.png",
        "configurations/switch-config.txt",
        "screenshots/network-topology.png",
        "screenshots/vlan-configuration.png",
        "screenshots/connectivity-tests.png",
        "labs/lab-notes.md",
        "labs/vlan_segmentation_lab.pkt",
    ]
    missing = [f for f in required_files if not (ROOT / f).is_file()]
    v.check(
        "Required Repository Files",
        not missing,
        "All 10 required deliverables present" if not missing else f"Missing: {', '.join(missing)}",
    )

    cfg_files = sorted(p.name for p in (ROOT / "configurations").iterdir() if p.is_file())
    v.check(
        "Configurations Directory Policy",
        cfg_files == ["switch-config.txt"],
        f"configurations/ contains only {cfg_files}",
    )

    png_files = [
        "topology/vlan-topology.png",
        "screenshots/network-topology.png",
        "screenshots/vlan-configuration.png",
        "screenshots/connectivity-tests.png",
    ]
    bad_pngs = []
    for rel in png_files:
        data = (ROOT / rel).read_bytes()
        if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
            bad_pngs.append(f"{rel} (invalid PNG header)")
            continue
        w, h = struct.unpack(">II", data[16:24])
        if w < 600 or h < 400:
            bad_pngs.append(f"{rel} ({w}x{h} too small)")
    v.check(
        "PNG Asset Integrity",
        not bad_pngs,
        f"All {len(png_files)} PNGs valid (>=600x400)" if not bad_pngs else "; ".join(bad_pngs),
    )


def validate_pkt_and_drift(v: Validator) -> None:
    pkt_path = ROOT / "labs/vlan_segmentation_lab.pkt"
    try:
        xml_root = decode_pkt_xml(pkt_path)
        v.check("Packet Tracer .pkt Decryption", True, f"Valid Twofish-EAX tag & XML ({pkt_path.stat().st_size} bytes)")
    except Exception as exc:
        v.check("Packet Tracer .pkt Decryption", False, str(exc))
        return

    switches = [
        d for d in xml_root.findall(".//NETWORK/DEVICES/DEVICE")
        if d.findtext("ENGINE/NAME") == "Switch0"
    ]
    if not switches:
        v.check("Switch0 Present in .pkt", False, "Switch0 device not found")
        return
    sw = switches[0]

    # 1. Verify VLAN database
    vlan_db = {}
    for el in sw.iter("VLAN"):
        num, name = el.attrib.get("number"), el.attrib.get("name")
        if num in EXPECTED_VLANS:
            vlan_db[num] = name
    v.check(
        "Switch0 VLAN Database (vlan.dat)",
        vlan_db == EXPECTED_VLANS,
        f"Found {vlan_db} (expected {EXPECTED_VLANS})",
    )

    # 2. Verify canvas labels match vlan.dat (prevents naming drift!)
    notes = " ".join((n.findtext("TEXT") or "").upper() for n in xml_root.findall(".//NOTE"))
    canvas_mismatches = []
    for vid, vname in EXPECTED_VLANS.items():
        if not re.search(rf"VLAN\s+{vid}\s*\(\s*{re.escape(vname)}\s*\)", notes):
            canvas_mismatches.append(f"VLAN {vid} ({vname}) label missing on canvas")
    v.check(
        "Canvas-to-Switch VLAN Drift Check",
        not canvas_mismatches,
        "Topology canvas labels match vlan.dat 100%" if not canvas_mismatches else "; ".join(canvas_mismatches),
    )

    # 3. Verify Switch0 running-config access ports
    rc_lines = [(l.text or "") for l in sw.findall("ENGINE/RUNNINGCONFIG/LINE")]
    pkt_ports: dict[str, dict[str, str | bool]] = {}
    cur_if = None
    for line in rc_lines:
        if line.startswith("interface "):
            cur_if = line.split("interface ", 1)[1].strip()
            pkt_ports[cur_if] = {"access": False, "vlan": ""}
        elif cur_if and line.startswith(" "):
            s = line.strip()
            if s == "switchport mode access":
                pkt_ports[cur_if]["access"] = True
            elif s.startswith("switchport access vlan "):
                pkt_ports[cur_if]["vlan"] = s.split()[-1]

    port_errors = []
    for iface, expected_vlan in EXPECTED_ACCESS_PORTS.items():
        info = pkt_ports.get(iface)
        if not info or not info["access"] or info["vlan"] != expected_vlan:
            port_errors.append(f"{iface}: got {info}, expected access VLAN {expected_vlan}")
    v.check(
        "Switch0 Access Port Mapping (.pkt)",
        not port_errors,
        "Fa0/1-Fa0/6 statically assigned to VLANs 10/20/30" if not port_errors else "; ".join(port_errors),
    )

    # 4. Verify host IP subnets, no duplicate IPs/MACs, and link VLAN alignment
    ref_map = {}
    host_ips = {}
    host_macs = {}
    for dev in xml_root.findall(".//NETWORK/DEVICES/DEVICE"):
        eng = dev.find("ENGINE")
        name = eng.findtext("NAME") or ""
        ref = eng.findtext("SAVE_REF_ID") or ""
        ref_map[ref] = name
        if name in ("Switch0", "Power Distribution Device0"):
            continue
        port = eng.find(".//PORT")
        if port is not None:
            ip = port.findtext("IP") or ""
            mask = port.findtext("SUBNET") or ""
            mac = port.findtext("MACADDRESS") or ""
            host_ips[name] = (ip, mask)
            host_macs[name] = mac

    ip_errors = []
    seen_ips: set[str] = set()
    seen_macs: set[str] = set()
    for link in xml_root.findall(".//NETWORK/LINKS/LINK"):
        cable = link.find("CABLE")
        if cable is None:
            continue
        a = ref_map.get(cable.findtext("FROM") or "", "")
        b = ref_map.get(cable.findtext("TO") or "", "")
        ports = [p.text or "" for p in cable.findall("PORT")]
        if len(ports) != 2:
            continue
        if a == "Switch0":
            sw_port, host = ports[0], b
        elif b == "Switch0":
            sw_port, host = ports[1], a
        else:
            continue
        vlan = EXPECTED_ACCESS_PORTS.get(sw_port)
        ip, mask = host_ips.get(host, ("", ""))
        mac = host_macs.get(host, "")
        if not vlan:
            ip_errors.append(f"{host} connected to unexpected port {sw_port}")
            continue
        try:
            addr = ipaddress.ip_address(ip)
            if addr not in VLAN_SUBNETS[vlan] or mask != "255.255.255.0":
                ip_errors.append(f"{host} ({ip}/{mask}) outside VLAN {vlan} subnet {VLAN_SUBNETS[vlan]}")
        except ValueError:
            ip_errors.append(f"{host} has invalid IP '{ip}'")
        if ip in seen_ips:
            ip_errors.append(f"Duplicate IP {ip}")
        seen_ips.add(ip)
        if mac in seen_macs:
            ip_errors.append(f"Duplicate MAC {mac}")
        seen_macs.add(mac)

    v.check(
        "Endpoint IPv4/MAC & VLAN Subnet Consistency",
        not ip_errors and len(seen_ips) == 6,
        f"All {len(seen_ips)} hosts have unique IPs/MACs within their VLAN /24 subnets"
        if not ip_errors and len(seen_ips) == 6
        else "; ".join(ip_errors or [f"Expected 6 hosts, found {len(seen_ips)}"]),
    )


def validate_ios_config(v: Validator) -> None:
    cfg_text = (ROOT / "configurations/switch-config.txt").read_text(encoding="utf-8")
    sections = cfg_text.split("SECTION 2: Production-Hardened Configuration")
    if len(sections) != 2:
        v.check("Switch Config Dual-Section Structure", False, "Expected Section 1 (baseline) and Section 2 (hardened)")
        return
    sec1, sec2 = sections
    v.check("Switch Config Dual-Section Structure", True, "Contains Section 1 (baseline) and Section 2 (hardened)")

    # Verify Section 1 matches expected VLANs and access ports
    s1_errors = []
    for vid, vname in EXPECTED_VLANS.items():
        if not re.search(rf"!\s*vlan\s+{vid}\s*\n!\s*name\s+{re.escape(vname)}\b", sec1):
            s1_errors.append(f"Missing vlan {vid} ({vname}) in Section 1")
    for iface, vid in EXPECTED_ACCESS_PORTS.items():
        pattern = rf"interface\s+{re.escape(iface)}\s*\n\s+switchport access vlan {vid}\s*\n\s+switchport mode access"
        if not re.search(pattern, sec1):
            s1_errors.append(f"Missing or mismatched {iface} -> VLAN {vid} in Section 1")
    v.check(
        "Cisco IOS Section 1 (Baseline Fidelity)",
        not s1_errors,
        "Section 1 matches Switch0 running-config & vlan.dat" if not s1_errors else "; ".join(s1_errors),
    )

    # Audit Section 2 against enterprise Cisco switching hardening controls
    required_controls = {
        "service password-encryption": r"^\s*service password-encryption\s*$",
        "no ip domain-lookup": r"^\s*no ip domain-lookup\s*$",
        "rapid-pvst": r"^\s*spanning-tree mode rapid-pvst\s*$",
        "VLAN 10 ADMIN": r"vlan 10\s*\n\s*name ADMIN\b",
        "VLAN 20 STUDENTS": r"vlan 20\s*\n\s*name STUDENTS\b",
        "VLAN 30 IT": r"vlan 30\s*\n\s*name IT\b",
        "VLAN 99 MANAGEMENT": r"vlan 99\s*\n\s*name MANAGEMENT\b",
        "VLAN 999 UNUSED_PARKING": r"vlan 999\s*\n\s*name UNUSED_PARKING\b",
        "Unused Fa0/7-24 parked & shut": r"interface range FastEthernet0/7 - 24[\s\S]*?switchport access vlan 999[\s\S]*?shutdown",
        "Unused Gi0/1-2 parked & shut": r"interface range GigabitEthernet0/1 - 2[\s\S]*?switchport access vlan 999[\s\S]*?shutdown",
        "Vlan1 shut down": r"interface Vlan1\s*\n\s*no ip address\s*\n\s*shutdown",
        "Management SVI Vlan99": r"interface Vlan99[\s\S]*?ip address 192\.168\.99\.2 255\.255\.255\.0",
        "SSHv2 enabled": r"^\s*ip ssh version 2\s*$",
        "VTY SSH-only (no Telnet)": r"line vty 0 15[\s\S]*?transport input ssh",
    }
    missing_controls = [
        label for label, pat in required_controls.items()
        if not re.search(pat, sec2, flags=re.MULTILINE)
    ]

    # Check every active access port in Section 2 has nonegotiate + portfast + bpduguard
    for iface, vid in EXPECTED_ACCESS_PORTS.items():
        m = re.search(rf"interface {re.escape(iface)}\n((?: .*\n)+)", sec2)
        if not m:
            missing_controls.append(f"{iface} block missing in Section 2")
            continue
        body = m.group(1)
        for req in (
            "switchport mode access",
            f"switchport access vlan {vid}",
            "switchport nonegotiate",
            "spanning-tree portfast",
            "spanning-tree bpduguard enable",
        ):
            if req not in body:
                missing_controls.append(f"{iface} missing '{req}'")

    # Ensure no insecure plaintext enable password
    if re.search(r"^\s*enable password\b", sec2, flags=re.MULTILINE):
        missing_controls.append("Insecure plaintext 'enable password' detected")

    v.check(
        "Cisco IOS Section 2 (Enterprise Hardening Audit)",
        not missing_controls,
        "All CIS/Cisco access-layer security controls verified"
        if not missing_controls
        else "; ".join(missing_controls),
    )


def validate_markdown_links(v: Validator) -> None:
    md_files = sorted(ROOT.rglob("*.md"))
    link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
    broken = []
    checked = 0
    for md in md_files:
        text = md.read_text(encoding="utf-8")
        # Strip fenced code blocks before scanning links
        text_no_code = re.sub(r"```[\s\S]*?```", "", text)
        for match in link_re.finditer(text_no_code):
            target = match.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            rel_path = target.split("#", 1)[0]
            resolved = (md.parent / rel_path).resolve()
            checked += 1
            if not resolved.exists():
                broken.append(f"{md.relative_to(ROOT)} -> {target}")
    v.check(
        "Markdown Relative Links & Images",
        not broken,
        f"All {checked} local links & image references valid across {len(md_files)} Markdown files"
        if not broken
        else "; ".join(broken),
    )


def write_step_summary(v: Validator) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    lines = [
        "## Cisco VLAN Segmentation Lab — CI Validation Summary",
        "",
        "| Check | Status | Details |",
        "| :--- | :---: | :--- |",
    ]
    for name, ok, detail in v.results:
        badge = "PASS" if ok else "FAIL"
        lines.append(f"| {name} | **{badge}** | {detail} |")
    lines.append("")
    Path(summary_path).write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    v = Validator()
    validate_structure_and_assets(v)
    validate_pkt_and_drift(v)
    validate_ios_config(v)
    validate_markdown_links(v)
    write_step_summary(v)

    failures = v.failed_count()
    print(f"\nSummary: {len(v.results) - failures}/{len(v.results)} checks passed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

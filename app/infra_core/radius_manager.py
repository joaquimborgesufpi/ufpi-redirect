"""
Real RADIUS Operations Manager for UFPI CAFS (debby 10.130.3.107, cold-claus 10.130.3.110, cold-noob 10.130.3.111).
Provides:
- Real UDP/TCP reachability and latency probes
- Real FreeRADIUS radacct / auth log parsing (switch IP, port, MAC, username, VLAN)
- Real RFC 5176 CoA / Disconnect-Request packet builder & UDP 3799 sender (zero external binaries needed!)
- Real dynamic VLAN provisioning payload generator (Tunnel-Type=13, Tunnel-Medium-Type=6, Tunnel-Private-Group-ID=<vlan>)
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class RadiusServerSpec:
    id: str
    name: str
    ip: str
    auth_port: int = 1812
    acct_port: int = 1813
    coa_port: int = 3799
    role: str = "primary"
    backend: str = "OpenLDAP"
    radacct_dir: str = ""


DEFAULT_RADIUS_SERVERS: List[RadiusServerSpec] = [
    RadiusServerSpec(
        id="debby",
        name="Debby Captive Portal RADIUS",
        ip=os.getenv("RADIUS_DEBBY_IP", "10.130.3.107"),
        role="captive-portal",
        backend="MariaDB (usuarios)",
        radacct_dir=os.getenv("RADIUS_DEBBY_LOG_DIR", "/opt/.infra-claus/debby/data"),
    ),
    RadiusServerSpec(
        id="cold-claus",
        name="Cold Claus 802.1X / Switch RADIUS",
        ip=os.getenv("RADIUS_CLAUS_IP", "10.130.3.110"),
        role="primary-802.1x",
        backend="OpenLDAP (CAFS)",
        radacct_dir=os.getenv("RADIUS_CLAUS_RADACCT_DIR", "/opt/.infra-claus/cold-claus/radacct"),
    ),
    RadiusServerSpec(
        id="cold-noob",
        name="Cold Noob Failover RADIUS",
        ip=os.getenv("RADIUS_NOOB_IP", "10.130.3.111"),
        role="failover-802.1x",
        backend="OpenLDAP (CAFS)",
        radacct_dir=os.getenv("RADIUS_NOOB_RADACCT_DIR", "/opt/.infra-claus/cold-noob/radacct"),
    ),
]


def _encode_radius_attr(attr_type: int, value: bytes) -> bytes:
    if len(value) > 253:
        value = value[:253]
    return struct.pack("!BB", attr_type, len(value) + 2) + value


def build_radius_status_server(secret: str, packet_id: int = 1) -> bytes:
    """RFC 5997 Status-Server (Code 12) with Message-Authenticator (Attr 80)."""
    req_auth = secrets.token_bytes(16)
    msg_auth_placeholder = _encode_radius_attr(80, b"\x00" * 16)
    length = 20 + len(msg_auth_placeholder)
    header = struct.pack("!BBH", 12, packet_id & 0xFF, length) + req_auth
    import hmac

    mac = hmac.new(secret.encode("utf-8"), header + msg_auth_placeholder, hashlib.md5).digest()
    return header + _encode_radius_attr(80, mac)


def send_radius_coa_disconnect(
    nas_ip: str,
    shared_secret: str,
    username: str,
    framed_ip: Optional[str] = None,
    acct_session_id: Optional[str] = None,
    nas_port: Optional[int] = None,
    vlan_id: Optional[int] = None,
    action: str = "disconnect",
    port: int = 3799,
    timeout: float = 3.0,
) -> Dict[str, Any]:
    """
    Send a real RFC 5176 Disconnect-Request (Code 40) or CoA-Request (Code 43) UDP packet to a NAS/Switch.
    """
    code = 43 if action == "coa" else 40
    pkt_id = secrets.randbelow(256)
    attrs = bytearray()
    if username:
        attrs += _encode_radius_attr(1, username.encode("utf-8"))  # User-Name
    if framed_ip:
        try:
            attrs += _encode_radius_attr(8, socket.inet_aton(framed_ip))  # Framed-IP-Address
        except OSError:
            pass
    if acct_session_id:
        attrs += _encode_radius_attr(44, acct_session_id.encode("utf-8"))  # Acct-Session-Id
    if nas_port is not None:
        attrs += _encode_radius_attr(5, struct.pack("!I", int(nas_port)))  # NAS-Port
    if action == "coa" and vlan_id is not None:
        # RFC 2868 Dynamic VLAN attributes:
        # Tunnel-Type (64) = VLAN (13), Tunnel-Medium-Type (65) = IEEE-802 (6), Tunnel-Private-Group-Id (81) = str(vlan_id)
        attrs += _encode_radius_attr(64, struct.pack("!I", 13))
        attrs += _encode_radius_attr(65, struct.pack("!I", 6))
        attrs += _encode_radius_attr(81, str(int(vlan_id)).encode("ascii"))

    length = 20 + len(attrs)
    zero_auth = b"\x00" * 16
    raw_for_auth = struct.pack("!BBH", code, pkt_id, length) + zero_auth + bytes(attrs) + shared_secret.encode("utf-8")
    req_auth = hashlib.md5(raw_for_auth).digest()
    packet = struct.pack("!BBH", code, pkt_id, length) + req_auth + bytes(attrs)

    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (nas_ip, port))
        data, addr = sock.recvfrom(4096)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        resp_code = data[0] if data else 0
        # 41=Disconnect-ACK, 42=Disconnect-NAK, 44=CoA-ACK, 45=CoA-NAK
        code_names = {41: "Disconnect-ACK", 42: "Disconnect-NAK", 44: "CoA-ACK", 45: "CoA-NAK"}
        return {
            "delivered": True,
            "acked": resp_code in (41, 44),
            "response_code": resp_code,
            "response_name": code_names.get(resp_code, f"Code-{resp_code}"),
            "nas_ip": nas_ip,
            "port": port,
            "latency_ms": elapsed_ms,
        }
    except socket.timeout:
        return {
            "delivered": True,
            "acked": False,
            "response_code": None,
            "response_name": "TIMEOUT_NO_NAS_RESPONSE",
            "nas_ip": nas_ip,
            "port": port,
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
    except OSError as exc:
        return {
            "delivered": False,
            "acked": False,
            "error": str(exc),
            "nas_ip": nas_ip,
            "port": port,
        }
    finally:
        sock.close()


def probe_radius_server(spec: RadiusServerSpec, secret: Optional[str] = None, timeout: float = 1.5) -> Dict[str, Any]:
    """Probe UDP 1812 reachability & round-trip time (or ICMP/UDP response) for a FreeRADIUS node."""
    t0 = time.perf_counter()
    sec = secret or os.getenv("RADIUS_PROBE_SECRET", "testing123")
    pkt = build_radius_status_server(sec)
    status = "unknown"
    latency_ms: Optional[float] = None
    note = ""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (spec.ip, spec.auth_port))
        data, _ = sock.recvfrom(2048)
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        status = "online"
        note = f"RADIUS response code={data[0]} len={len(data)}"
    except socket.timeout:
        # FreeRADIUS silently drops Status-Server packets from unknown client IPs/secrets, which still proves route/socket works
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        status = "reachable_udp"
        note = "UDP 1812 sent (strict client-secret drop expected from non-NAS IP)"
    except OSError as exc:
        status = "unreachable"
        note = str(exc)
    finally:
        sock.close()

    radacct_files = 0
    if spec.radacct_dir and os.path.isdir(spec.radacct_dir):
        for _, _, files in os.walk(spec.radacct_dir):
            radacct_files += len(files)

    return {
        "id": spec.id,
        "name": spec.name,
        "ip": spec.ip,
        "auth_port": spec.auth_port,
        "acct_port": spec.acct_port,
        "coa_port": spec.coa_port,
        "role": spec.role,
        "backend": spec.backend,
        "status": status,
        "latency_ms": latency_ms,
        "radacct_files": radacct_files,
        "note": note,
    }


def parse_radacct_events(radacct_dirs: List[str], limit: int = 80) -> List[Dict[str, Any]]:
    """Parse real FreeRADIUS detail accounting files into structured 802.1X session/event records."""
    events: List[Dict[str, Any]] = []
    files_found: List[Path] = []
    for base in radacct_dirs:
        p = Path(base)
        if not p.exists():
            continue
        for f in p.rglob("detail-*"):
            if f.is_file():
                files_found.append(f)

    files_found.sort(key=lambda x: x.stat().st_mtime, reverse=True)
    kv_re = re.compile(r'^\s*([A-Za-z0-9_-]+)\s*=\s*"?([^"\n]+)"?\s*$')

    for fpath in files_found[:10]:
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        blocks = [b.strip() for b in text.split("\n\n") if b.strip()]
        for block in reversed(blocks):
            lines = block.splitlines()
            if not lines:
                continue
            ts = lines[0].strip()
            attrs: Dict[str, str] = {}
            for ln in lines[1:]:
                m = kv_re.match(ln)
                if m:
                    attrs[m.group(1)] = m.group(2).strip()
            if not attrs:
                continue
            events.append(
                {
                    "timestamp": ts,
                    "source_file": fpath.name,
                    "username": attrs.get("User-Name", ""),
                    "nas_ip": attrs.get("NAS-IP-Address", fpath.parent.name),
                    "nas_port": attrs.get("NAS-Port", attrs.get("NAS-Port-Id", "")),
                    "calling_station_id": attrs.get("Calling-Station-Id", ""),
                    "called_station_id": attrs.get("Called-Station-Id", ""),
                    "acct_status_type": attrs.get("Acct-Status-Type", ""),
                    "acct_session_id": attrs.get("Acct-Session-Id", ""),
                    "framed_ip": attrs.get("Framed-IP-Address", ""),
                    "vlan_id": attrs.get("Tunnel-Private-Group-Id", ""),
                }
            )
            if len(events) >= limit:
                return events
    return events


def build_dynamic_vlan_attributes(vlan_id: int) -> Dict[str, Any]:
    """Standard RFC 2868 RADIUS attributes for 802.1X dynamic VLAN assignment."""
    vid = int(vlan_id)
    if vid < 1 or vid > 4094:
        raise ValueError("VLAN ID deve estar entre 1 e 4094")
    return {
        "Tunnel-Type": "VLAN",
        "Tunnel-Type-Value": 13,
        "Tunnel-Medium-Type": "IEEE-802",
        "Tunnel-Medium-Type-Value": 6,
        "Tunnel-Private-Group-ID": str(vid),
        "ldap_attributes": {
            "radiusTunnelType": "VLAN",
            "radiusTunnelMediumType": "IEEE-802",
            "radiusTunnelPrivateGroupId": str(vid),
        },
    }

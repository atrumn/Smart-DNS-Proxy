#!/usr/bin/env python3
"""Core synchronization, XML domain management, 24h SNI stats, and whitelist TTL reaper."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import string
import subprocess
import time
import xml.dom.minidom as minidom
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

DEFAULT_PALETTE = [
    "#1A73E8",
    "#8B5CF6",
    "#10B981",
    "#F59E0B",
    "#EF4444",
    "#0EA5E9",
    "#EC4899",
    "#14B8A6",
]

DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
DNSMASQ_QUERY_IP_RE = re.compile(r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})\b")


def generate_password_6() -> str:
    """Generate a 6-character password using A-Z, a-z, and 0-9."""
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    all_chars = upper + lower + digits
    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(all_chars),
        secrets.choice(all_chars),
        secrets.choice(all_chars),
    ]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def hash_password(password: str) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random salt."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    parts = (stored_hash or "").split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return False
    _, salt, expected_hex = parts
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return hmac.compare_digest(dk.hex(), expected_hex)


def normalize_domain(raw: str) -> str | None:
    """Normalize and validate a domain name; return None if invalid or empty."""
    val = (raw or "").strip().lower()
    if not val:
        return None
    if val.startswith("*."):
        val = val[2:]
    elif val.startswith("."):
        val = val[1:]
    val = val.rstrip(".")
    if not val or len(val) > 253 or not DOMAIN_RE.match(val):
        return None
    return val


def validate_ipv4_or_cidr(raw: str) -> str | None:
    """Validate strict IPv4 or IPv4/CIDR and return canonical string."""
    val = (raw or "").strip()
    if not val:
        return None
    try:
        if "/" in val:
            net = ipaddress.IPv4Network(val, strict=False)
            return str(net)
        addr = ipaddress.IPv4Address(val)
        return str(addr)
    except ValueError:
        return None


def validate_port(raw: Any, allow_empty: bool = False) -> int | None:
    """Validate TCP/UDP port integer in 1..65535."""
    s = str(raw if raw is not None else "").strip()
    if not s:
        if allow_empty:
            return None
        raise ValueError("Port cannot be empty")
    if not s.isdigit():
        raise ValueError(f"Invalid port: {s}")
    port = int(s)
    if port < 1 or port > 65535:
        raise ValueError(f"Port out of range (1-65535): {port}")
    return port


def slugify_group_id(name: str, index: int, used: set[str]) -> str:
    """Build a unique stable identifier for a domain group."""
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or f"group-{index + 1}"
    cand = base
    suffix = 2
    while cand in used:
        cand = f"{base}-{suffix}"
        suffix += 1
    used.add(cand)
    return cand


def parse_domains_xml_str(xml_text: str) -> list[dict[str, Any]]:
    """Parse and validate grouped domains XML into list of group dicts."""
    root = ET.fromstring(xml_text)
    if root.tag != "domains":
        raise ValueError("Root XML element must be <domains>")

    groups: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    for idx, grp_el in enumerate(root.findall("group")):
        name = (grp_el.attrib.get("name") or "").strip()
        if not name:
            raise ValueError(f"Group #{idx + 1} is missing a 'name' attribute")
        raw_color = (grp_el.attrib.get("color") or "").strip()
        color = raw_color if COLOR_RE.match(raw_color) else DEFAULT_PALETTE[idx % len(DEFAULT_PALETTE)]
        seen_doms: set[str] = set()
        doms: list[str] = []
        for dom_el in grp_el.findall("domain"):
            norm = normalize_domain(dom_el.text or "")
            if norm and norm not in seen_doms:
                seen_doms.add(norm)
                doms.append(norm)
        groups.append(
            {
                "id": slugify_group_id(name, idx, used_ids),
                "name": name,
                "color": color,
                "domains": doms,
            }
        )
    return groups


def serialize_domains_xml(groups: list[dict[str, Any]]) -> str:
    """Serialize group dicts into pretty-printed UTF-8 XML."""
    root = ET.Element("domains")
    for idx, grp in enumerate(groups):
        name = (grp.get("name") or "").strip()
        if not name:
            continue
        raw_color = (grp.get("color") or "").strip()
        color = raw_color if COLOR_RE.match(raw_color) else DEFAULT_PALETTE[idx % len(DEFAULT_PALETTE)]
        grp_el = ET.SubElement(root, "group", {"name": name, "color": color})
        seen: set[str] = set()
        for raw_dom in grp.get("domains", []):
            norm = normalize_domain(str(raw_dom))
            if norm and norm not in seen:
                seen.add(norm)
                dom_el = ET.SubElement(grp_el, "domain")
                dom_el.text = norm

    rough = ET.tostring(root, encoding="utf-8")
    parsed = minidom.parseString(rough)
    pretty = parsed.toprettyxml(indent="  ", encoding="utf-8").decode("utf-8")
    lines = [ln for ln in pretty.splitlines() if ln.strip()]
    return "\n".join(lines) + "\n"


def load_domains_xml(path: Path) -> list[dict[str, Any]]:
    """Load grouped domains from XML file."""
    if not path.exists():
        return []
    return parse_domains_xml_str(path.read_text(encoding="utf-8"))


def save_domains_xml(path: Path, groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate, serialize, and atomically write domains.xml."""
    xml_text = serialize_domains_xml(groups)
    normalized = parse_domains_xml_str(xml_text)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".xml.tmp")
    tmp.write_text(xml_text, encoding="utf-8")
    os.replace(tmp, path)
    return normalized


def collect_all_domains(groups: list[dict[str, Any]]) -> list[str]:
    """Return sorted deduplicated list of all domains across all groups."""
    all_set: set[str] = set()
    for grp in groups:
        for dom in grp.get("domains", []):
            norm = normalize_domain(str(dom))
            if norm:
                all_set.add(norm)
    return sorted(all_set)


def build_domain_to_group_map(groups: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
    """Return list of (domain, group_name, group_color) sorted longest domain first."""
    mapping: list[tuple[str, str, str]] = []
    for idx, grp in enumerate(groups):
        gname = grp.get("name", f"Group {idx + 1}")
        gcolor = grp.get("color") or DEFAULT_PALETTE[idx % len(DEFAULT_PALETTE)]
        for dom in grp.get("domains", []):
            norm = normalize_domain(str(dom))
            if norm:
                mapping.append((norm, gname, gcolor))
    mapping.sort(key=lambda x: len(x[0]), reverse=True)
    return mapping


def match_sni_to_group(sni: str, mapping: list[tuple[str, str, str]]) -> tuple[str, str]:
    """Match an SNI hostname to its group via longest suffix match."""
    host = (sni or "").strip().lower().rstrip(".")
    if host:
        for dom, gname, gcolor in mapping:
            if host == dom or host.endswith("." + dom):
                return gname, gcolor
    return "Прочие", "#9CA3AF"


def compute_stats_24h(
    sni_log_path: Path,
    groups: list[dict[str, Any]],
    now: float | None = None,
) -> dict[str, Any]:
    """Aggregate SNI proxy traffic over the trailing 24 hours by domain group."""
    now_ts = now if now is not None else time.time()
    cutoff = now_ts - 86400.0
    mapping = build_domain_to_group_map(groups)

    # Pre-seed all defined groups so the legend/donut reflects configured groups
    group_totals: dict[str, dict[str, Any]] = {}
    for idx, grp in enumerate(groups):
        gname = grp.get("name", f"Group {idx + 1}")
        gcolor = grp.get("color") or DEFAULT_PALETTE[idx % len(DEFAULT_PALETTE)]
        group_totals[gname] = {
            "name": gname,
            "color": gcolor,
            "bytes": 0,
            "rx_bytes": 0,
            "tx_bytes": 0,
            "connections": 0,
            "domain_count": len(grp.get("domains", [])),
        }

    # 24 hourly buckets ending at current hour
    current_hour_start = int(now_ts // 3600) * 3600
    hourly_buckets: list[dict[str, Any]] = []
    for offset in range(23, -1, -1):
        b_start = current_hour_start - offset * 3600
        dt = datetime.datetime.fromtimestamp(b_start, tz=datetime.timezone.utc).astimezone()
        hourly_buckets.append(
            {
                "hour_ts": b_start,
                "label": dt.strftime("%H:00"),
                "rx_bytes": 0,
                "tx_bytes": 0,
                "total_bytes": 0,
                "connections": 0,
            }
        )
    hour_index = {b["hour_ts"]: idx for idx, b in enumerate(hourly_buckets)}

    domain_totals: dict[str, dict[str, Any]] = {}
    total_rx = 0
    total_tx = 0
    total_conns = 0

    if sni_log_path.exists():
        with sni_log_path.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                parts = line.split("|")
                if len(parts) < 5:
                    continue
                if len(parts) >= 6 and parts[5].strip() not in ("", "200"):
                    continue
                try:
                    ts = float(parts[0])
                    if ts < cutoff or ts > now_ts + 300:
                        continue
                    sni = parts[2].strip().lower()
                    bytes_sent = max(0, int(parts[3]))
                    bytes_recv = max(0, int(parts[4]))
                except (ValueError, IndexError):
                    continue

                if not sni or sni == "-":
                    continue

                gname, gcolor = match_sni_to_group(sni, mapping)
                if gname not in group_totals:
                    group_totals[gname] = {
                        "name": gname,
                        "color": gcolor,
                        "bytes": 0,
                        "rx_bytes": 0,
                        "tx_bytes": 0,
                        "connections": 0,
                        "domain_count": 0,
                    }

                entry = group_totals[gname]
                entry["rx_bytes"] += bytes_sent
                entry["tx_bytes"] += bytes_recv
                entry["bytes"] += bytes_sent + bytes_recv
                entry["connections"] += 1

                total_rx += bytes_sent
                total_tx += bytes_recv
                total_conns += 1

                b_ts = int(ts // 3600) * 3600
                if b_ts in hour_index:
                    hb = hourly_buckets[hour_index[b_ts]]
                    hb["rx_bytes"] += bytes_sent
                    hb["tx_bytes"] += bytes_recv
                    hb["total_bytes"] += bytes_sent + bytes_recv
                    hb["connections"] += 1

                if sni not in domain_totals:
                    domain_totals[sni] = {
                        "domain": sni,
                        "group": gname,
                        "color": gcolor,
                        "bytes": 0,
                        "rx_bytes": 0,
                        "tx_bytes": 0,
                        "connections": 0,
                    }
                dtot = domain_totals[sni]
                dtot["rx_bytes"] += bytes_sent
                dtot["tx_bytes"] += bytes_recv
                dtot["bytes"] += bytes_sent + bytes_recv
                dtot["connections"] += 1

    total_bytes = total_rx + total_tx
    groups_list = sorted(group_totals.values(), key=lambda x: (-x["bytes"], x["name"]))
    for g in groups_list:
        g["percent"] = round((g["bytes"] / total_bytes) * 100.0, 1) if total_bytes > 0 else 0.0

    top_domains = sorted(domain_totals.values(), key=lambda x: (-x["bytes"], -x["connections"]))[:10]

    return {
        "window_hours": 24,
        "total_bytes": total_bytes,
        "rx_bytes": total_rx,
        "tx_bytes": total_tx,
        "total_connections": total_conns,
        "groups": groups_list,
        "hourly": hourly_buckets,
        "top_domains": top_domains,
    }


def _ip_matches_entry(client_ip: str, entry_ip: str) -> bool:
    if client_ip == entry_ip:
        return True
    if "/" in entry_ip:
        try:
            return ipaddress.IPv4Address(client_ip) in ipaddress.IPv4Network(entry_ip, strict=False)
        except ValueError:
            return False
    return False


def _read_new_lines(log_path: Path, offsets: dict[str, int]) -> list[str]:
    key = str(log_path)
    if not log_path.exists():
        return []
    size = log_path.stat().st_size
    pos = offsets.get(key, 0)
    if pos > size:
        pos = 0
    lines: list[str] = []
    with log_path.open("r", encoding="utf-8", errors="ignore") as fh:
        fh.seek(pos)
        lines = fh.readlines()
        offsets[key] = fh.tell()
    return lines


def process_logs_and_reap(
    whitelist_path: Path,
    dns_log_path: Path,
    sni_log_path: Path,
    state_path: Path,
    ttl_minutes: int,
    dry_run: bool = True,
    now: float | None = None,
) -> dict[str, Any]:
    """Update last_seen timestamps from DNS/SNI logs and expire inactive whitelist IPs."""
    now_ts = now if now is not None else time.time()
    offsets: dict[str, int] = {}
    if state_path.exists():
        try:
            offsets = json.loads(state_path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            offsets = {}

    if not whitelist_path.exists():
        return {"updated": 0, "expired": [], "active": 0}

    try:
        entries: list[dict[str, Any]] = json.loads(whitelist_path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return {"updated": 0, "expired": [], "active": 0}

    latest_ip_ts: dict[str, float] = {}
    for line in _read_new_lines(dns_log_path, offsets):
        m = DNSMASQ_QUERY_IP_RE.search(line)
        if m:
            latest_ip_ts[m.group(1)] = max(latest_ip_ts.get(m.group(1), 0.0), now_ts)

    for line in _read_new_lines(sni_log_path, offsets):
        parts = line.strip().split("|")
        if len(parts) >= 2:
            ip_cand = parts[1].strip()
            if validate_ipv4_or_cidr(ip_cand) and "/" not in ip_cand:
                try:
                    ts = float(parts[0])
                except ValueError:
                    ts = now_ts
                if ts <= now_ts + 300:
                    latest_ip_ts[ip_cand] = max(latest_ip_ts.get(ip_cand, 0.0), ts)

    updated_count = 0
    kept: list[dict[str, Any]] = []
    expired_ips: list[str] = []
    ttl_seconds = max(0, int(ttl_minutes)) * 60

    for item in entries:
        ip_str = item.get("ip", "")
        last_epoch = float(item.get("last_seen_epoch") or now_ts)

        for seen_ip, seen_ts in latest_ip_ts.items():
            if _ip_matches_entry(seen_ip, ip_str) and seen_ts > last_epoch:
                last_epoch = seen_ts
                item["last_seen_epoch"] = last_epoch
                item["last_seen"] = datetime.datetime.fromtimestamp(
                    last_epoch, tz=datetime.timezone.utc
                ).isoformat()
                updated_count += 1

        if ttl_seconds > 0 and (now_ts - last_epoch) > ttl_seconds:
            expired_ips.append(ip_str)
        else:
            kept.append(item)

    if updated_count > 0 or expired_ips:
        tmp = whitelist_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(kept, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, whitelist_path)

    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_st = state_path.with_suffix(".json.tmp")
    tmp_st.write_text(json.dumps(offsets, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_st, state_path)

    if expired_ips and not dry_run:
        _apply_nft_whitelist_only(kept)

    return {"updated": updated_count, "expired": expired_ips, "active": len(kept)}


def _apply_nft_whitelist_only(whitelist: list[dict[str, Any]]) -> None:
    if not shutil.which("nft"):
        return
    subprocess.run(
        ["nft", "flush", "set", "inet", "smart_sni", "smart_sni_whitelist"],
        check=False,
        capture_output=True,
        text=True,
    )
    ips = [e["ip"] for e in whitelist if validate_ipv4_or_cidr(e.get("ip", ""))]
    if ips:
        elems = ", ".join(ips)
        subprocess.run(
            ["nft", "add", "element", "inet", "smart_sni", "smart_sni_whitelist", f"{{ {elems} }}"],
            check=False,
            capture_output=True,
            text=True,
        )


def _dnsmasq_supports_filter_rr() -> bool:
    if not shutil.which("dnsmasq"):
        return True
    res = subprocess.run(["dnsmasq", "--help"], capture_output=True, text=True, check=False)
    return "filter-rr" in (res.stdout + res.stderr)


def validate_settings_ports(settings: dict[str, Any]) -> None:
    """Validate all ports and reject collisions."""
    dns_port = validate_port(settings.get("dns_port", 53))
    alt_dns_port = validate_port(settings.get("alt_dns_port", ""), allow_empty=True)
    sni_port = validate_port(settings.get("sni_port", 443))
    panel_port = validate_port(settings.get("panel_port", 8080))

    seen: dict[int, str] = {}
    for label, port in [
        ("DNS Port", dns_port),
        ("Alternate DNS Port", alt_dns_port),
        ("SNI Proxy Port", sni_port),
        ("Web Panel Port", panel_port),
    ]:
        if port is None:
            continue
        if port in seen:
            raise ValueError(f"Port collision: {label} ({port}) conflicts with {seen[port]}")
        seen[port] = label


def sync_all(
    settings: dict[str, Any],
    groups: list[dict[str, Any]],
    whitelist: list[dict[str, Any]],
    data_dir: Path,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Generate dnsmasq, nginx stream, and nftables configs and reload in live mode."""
    validate_settings_ports(settings)

    vps_ipv4 = validate_ipv4_or_cidr(str(settings.get("vps_ipv4", "")))
    if not vps_ipv4 or "/" in vps_ipv4:
        raise ValueError(f"Invalid VPS IPv4: {settings.get('vps_ipv4')}")

    dns_port = int(settings["dns_port"])
    alt_dns_raw = str(settings.get("alt_dns_port", "") or "").strip()
    alt_dns_port = int(alt_dns_raw) if alt_dns_raw else None
    sni_port = int(settings["sni_port"])
    panel_port = int(settings["panel_port"])
    up1 = str(settings.get("upstream_dns_1", "1.1.1.1")).strip() or "1.1.1.1"
    up2 = str(settings.get("upstream_dns_2", "8.8.8.8")).strip() or "8.8.8.8"

    all_domains = collect_all_domains(groups)

    if dry_run:
        gen_dir = data_dir / "generated"
        gen_dir.mkdir(parents=True, exist_ok=True)
        dnsmasq_conf_path = gen_dir / "dnsmasq-smart-sni.conf"
        nginx_map_path = gen_dir / "smart-sni-map.conf"
        nginx_stream_path = gen_dir / "smart-sni-stream.conf"
        nft_path = gen_dir / "smart-sni.nft"
        dns_log_path = data_dir / "dnsmasq.log"
        sni_log_path = data_dir / "sni-stream.log"
    else:
        dnsmasq_conf_path = Path("/etc/dnsmasq.d/smart-sni.conf")
        nginx_map_path = Path("/etc/nginx/smart-sni-map.conf")
        nginx_stream_path = Path("/etc/nginx/smart-sni-stream.conf")
        nft_path = Path("/etc/smart-sni/smart-sni.nft")
        dns_log_path = Path("/var/log/smart-sni/dnsmasq.log")
        sni_log_path = Path("/var/log/smart-sni/sni-stream.log")
        for p in (dnsmasq_conf_path, nginx_map_path, nft_path, dns_log_path):
            p.parent.mkdir(parents=True, exist_ok=True)

    # 1. dnsmasq config
    dns_lines = [
        "# Generated by Smart SNI Panel — do not edit manually",
        f"port={dns_port}",
        "listen-address=127.0.0.1",
        f"listen-address={vps_ipv4}",
        "bind-interfaces",
        "no-resolv",
        f"server={up1}",
        f"server={up2}",
        "log-queries",
        f"log-facility={dns_log_path}",
    ]
    if dry_run or _dnsmasq_supports_filter_rr():
        dns_lines.append("filter-rr=HTTPS")
        dns_lines.append("filter-rr=SVCB")
    for dom in all_domains:
        dns_lines.append(f"address=/{dom}/{vps_ipv4}")
    dnsmasq_text = "\n".join(dns_lines) + "\n"

    # 2. nginx stream SNI map + stream block
    map_text = "\n".join(f".{dom} allow;" for dom in all_domains) + ("\n" if all_domains else "")
    stream_text = (
        "# Generated by Smart SNI Panel — do not edit manually\n"
        "stream {\n"
        "    map_hash_bucket_size 128;\n"
        "    map_hash_max_size 8192;\n\n"
        f"    resolver {up1} {up2} valid=60s ipv6=off;\n"
        "    resolver_timeout 5s;\n\n"
        "    log_format sni_stats '$msec|$remote_addr|$ssl_preread_server_name|$bytes_sent|$bytes_received|$status';\n\n"
        "    map $ssl_preread_server_name $sni_route {\n"
        "        hostnames;\n"
        "        default reject;\n"
        f"        include {nginx_map_path};\n"
        "    }\n\n"
        "    map $sni_route $sni_host {\n"
        "        allow   $ssl_preread_server_name;\n"
        "        default 127.0.0.1;\n"
        "    }\n\n"
        "    map $sni_route $sni_port {\n"
        "        allow   443;\n"
        "        default 1;\n"
        "    }\n\n"
        "    server {\n"
        f"        listen {sni_port};\n"
        f"        listen [::]:{sni_port};\n"
        "        ssl_preread on;\n"
        "        proxy_pass $sni_host:$sni_port;\n"
        "        proxy_connect_timeout 10s;\n"
        "        proxy_timeout 300s;\n"
        "        proxy_buffer_size 16k;\n"
        f"        access_log {sni_log_path} sni_stats;\n"
        "    }\n"
        "}\n"
    )

    # 3. nftables ruleset (isolated table inet smart_sni)
    wl_ips = [e["ip"] for e in whitelist if validate_ipv4_or_cidr(e.get("ip", ""))]
    wl_block = ", ".join(wl_ips)
    alt_input_rule = ""
    alt_nat_rule = ""
    if alt_dns_port is not None:
        alt_input_rule = (
            f"        iifname != \"lo\" meta l4proto {{ tcp, udp }} th dport {alt_dns_port} drop\n"
        )
        alt_nat_rule = (
            f"        iifname != \"lo\" ip saddr @smart_sni_whitelist meta l4proto {{ tcp, udp }} "
            f"th dport {alt_dns_port} redirect to :{dns_port}\n"
        )

    nft_text = (
        "table inet smart_sni\n"
        "delete table inet smart_sni\n"
        "table inet smart_sni {\n"
        "    set smart_sni_whitelist {\n"
        "        type ipv4_addr\n"
        "        flags interval\n"
        + (f"        elements = {{ {wl_block} }}\n" if wl_block else "")
        + "    }\n\n"
        "    chain input {\n"
        "        type filter hook input priority filter - 5; policy accept;\n"
        f"        iifname != \"lo\" ip saddr @smart_sni_whitelist tcp dport {{ {dns_port}, {sni_port} }} accept\n"
        f"        iifname != \"lo\" ip saddr @smart_sni_whitelist udp dport {dns_port} accept\n"
        f"        iifname != \"lo\" ip saddr @smart_sni_whitelist udp dport {sni_port} reject with icmpx type port-unreachable\n"
        f"        iifname != \"lo\" tcp dport {{ {dns_port}, {sni_port} }} drop\n"
        f"        iifname != \"lo\" udp dport {{ {dns_port}, {sni_port} }} drop\n"
        + alt_input_rule
        + f"        iifname != \"lo\" tcp dport {panel_port} accept\n"
        "    }\n\n"
        "    chain prerouting {\n"
        "        type nat hook prerouting priority dstnat - 5; policy accept;\n"
        + alt_nat_rule
        + "    }\n"
        "}\n"
    )

    backups: dict[Path, str | None] = {}
    for target, content in [
        (dnsmasq_conf_path, dnsmasq_text),
        (nginx_map_path, map_text),
        (nginx_stream_path, stream_text),
        (nft_path, nft_text),
    ]:
        backups[target] = target.read_text(encoding="utf-8") if target.exists() else None
        target.write_text(content, encoding="utf-8")

    if not dry_run:
        try:
            if shutil.which("dnsmasq"):
                res = subprocess.run(["dnsmasq", "--test"], capture_output=True, text=True, check=False)
                if res.returncode != 0:
                    raise RuntimeError(f"dnsmasq --test failed: {res.stderr or res.stdout}")
            if shutil.which("nginx"):
                res = subprocess.run(["nginx", "-t"], capture_output=True, text=True, check=False)
                if res.returncode != 0:
                    raise RuntimeError(f"nginx -t failed: {res.stderr or res.stdout}")
            if shutil.which("nft"):
                res = subprocess.run(["nft", "-f", str(nft_path)], capture_output=True, text=True, check=False)
                if res.returncode != 0:
                    raise RuntimeError(f"nft -f failed: {res.stderr or res.stdout}")
        except Exception:
            for target, prev in backups.items():
                if prev is None:
                    target.unlink(missing_ok=True)
                else:
                    target.write_text(prev, encoding="utf-8")
            raise

        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "restart", "dnsmasq"], check=False, capture_output=True)
            subprocess.run(["systemctl", "reload-or-restart", "nginx"], check=False, capture_output=True)

    return {
        "domains_count": len(all_domains),
        "groups_count": len(groups),
        "whitelist_count": len(wl_ips),
        "files": [str(dnsmasq_conf_path), str(nginx_map_path), str(nginx_stream_path), str(nft_path)],
    }

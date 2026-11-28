#!/usr/bin/env python3
"""Web panel, dynamic IP auth endpoint, and API server for Smart DNS + SNI Proxy."""

from __future__ import annotations

import argparse
import datetime
import html
import json
import mimetypes
import os
import random
import secrets
import shutil
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

APP_DIR = Path(__file__).resolve().parent
PROJECT_DIR = APP_DIR.parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import sync_engine  # noqa: E402


def utc_iso(ts: float | None = None) -> str:
    val = ts if ts is not None else time.time()
    return datetime.datetime.fromtimestamp(val, tz=datetime.timezone.utc).isoformat()


def _ru_plural(n: int, one: str, few: str, many: str) -> str:
    n_abs = abs(n) % 100
    n1 = n_abs % 10
    if 11 <= n_abs <= 19:
        return many
    if n1 == 1:
        return one
    if 2 <= n1 <= 4:
        return few
    return many


def format_ttl_ru(ttl_minutes: int) -> str:
    if ttl_minutes <= 0:
        return "бессрочно"
    if ttl_minutes < 60:
        return f"{ttl_minutes} {_ru_plural(ttl_minutes, 'минута', 'минуты', 'минут')}"
    if ttl_minutes <= 1440:
        hrs = ttl_minutes // 60
        rem_m = ttl_minutes % 60
        h_str = f"{hrs} {_ru_plural(hrs, 'час', 'часа', 'часов')}"
        if rem_m == 0:
            return h_str
        return f"{h_str} {rem_m} {_ru_plural(rem_m, 'минута', 'минуты', 'минут')}"
    days = ttl_minutes // 1440
    rem_after_days = ttl_minutes % 1440
    hrs = rem_after_days // 60
    rem_m = rem_after_days % 60
    parts = [f"{days} {_ru_plural(days, 'день', 'дня', 'дней')}"]
    if hrs:
        parts.append(f"{hrs} {_ru_plural(hrs, 'час', 'часа', 'часов')}")
    if rem_m:
        parts.append(f"{rem_m} {_ru_plural(rem_m, 'минута', 'минуты', 'минут')}")
    return " ".join(parts)


def render_auth_result_html(
    ok: bool,
    client_ip: str = "",
    ttl_minutes: int = 0,
    error_message: str = "Недействительный токен",
) -> bytes:
    if ok:
        ttl_text = format_ttl_ru(ttl_minutes)
        title = "Smart DNS proxy — IP авторизован"
        body_html = f"""
      <div class="result-content">
        <p class="result-text">Ваш IP <span class="ip-code">{html.escape(client_ip)}</span> авторизован.</p>
        <p class="result-subtext">Время жизни авторизации - <strong>{html.escape(ttl_text)}</strong>.</p>
        <div class="icon-circle icon-circle-ok" aria-label="Успешно">
          <svg viewBox="0 0 24 24" fill="none" stroke="#16A34A" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
            <path d="M5 13l4 4L19 7" />
          </svg>
        </div>
      </div>"""
    else:
        title = "Smart DNS proxy — Ошибка авторизации"
        body_html = f"""
      <div class="result-content">
        <p class="result-text result-text-err">{html.escape(error_message)}</p>
        <p class="result-subtext result-subtext-muted">Проверьте ссылку авторизации или получите актуальную в панели управления.</p>
        <div class="icon-circle icon-circle-err" aria-label="Ошибка">
          <svg viewBox="0 0 24 24" fill="none" stroke="#DC2626" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
            <path d="M18 6L6 18M6 6l12 12" />
          </svg>
        </div>
      </div>"""

    doc = f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{html.escape(title)}</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Crect width='24' height='24' rx='6' fill='%23111827'/%3E%3Cpath d='M12 20s6-3 6-7.5V7l-6-2.25L6 7v5.5C6 17 12 20 12 20z' fill='none' stroke='%23ffffff' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E" />
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
  <style>
    *, *::before, *::after {{ box-sizing: border-box; }}
    html, body {{ margin: 0; padding: 0; }}
    body {{
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      background-color: #F8F9FA;
      background-image: radial-gradient(#D1D5DB 1px, transparent 1px);
      background-size: 24px 24px;
      color: #111827;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
    }}
    .card {{
      width: 100%;
      max-width: 400px;
      background: #FFFFFF;
      border: 1px solid #E5E7EB;
      border-radius: 12px;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.03);
      padding: 32px;
      animation: fadeIn 0.22s ease-out forwards;
    }}
    @keyframes fadeIn {{
      from {{ opacity: 0; transform: translateY(4px); }}
      to {{ opacity: 1; transform: translateY(0); }}
    }}
    .brand-header {{
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      margin-bottom: 24px;
    }}
    .brand-row {{
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 8px;
    }}
    .brand-icon {{
      width: 32px;
      height: 32px;
      border-radius: 8px;
      background: #111827;
      display: flex;
      align-items: center;
      justify-content: center;
      color: #FFFFFF;
      flex-shrink: 0;
    }}
    .brand-icon svg {{
      width: 16px;
      height: 16px;
    }}
    .brand-title {{
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.025em;
      color: #111827;
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      padding: 2px 10px;
      border-radius: 9999px;
      font-size: 11px;
      font-weight: 500;
      background: #F3F4F6;
      color: #4B5563;
      border: 1px solid #E5E7EB;
      letter-spacing: 0.025em;
    }}
    .result-content {{
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      padding: 4px 0 8px;
    }}
    .result-text {{
      margin: 0;
      font-size: 16px;
      font-weight: 600;
      line-height: 1.5;
      color: #111827;
    }}
    .result-text-err {{
      font-size: 17px;
      color: #B91C1C;
    }}
    .ip-code {{
      display: inline-block;
      padding: 1px 8px;
      margin: 0 2px;
      border-radius: 6px;
      background: #F3F4F6;
      border: 1px solid #E5E7EB;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 14px;
      font-weight: 600;
      color: #111827;
      font-variant-numeric: tabular-nums;
    }}
    .result-subtext {{
      margin: 10px 0 0;
      font-size: 14px;
      line-height: 1.5;
      color: #4B5563;
    }}
    .result-subtext strong {{
      color: #111827;
      font-weight: 600;
    }}
    .result-subtext-muted {{
      font-size: 12px;
      color: #6B7280;
    }}
    .icon-circle {{
      margin-top: 24px;
      width: 96px;
      height: 96px;
      border-radius: 9999px;
      display: flex;
      align-items: center;
      justify-content: center;
    }}
    .icon-circle-ok {{
      background: #DCFCE7;
      border: 2px solid #86EFAC;
    }}
    .icon-circle-ok svg {{
      width: 48px;
      height: 48px;
    }}
    .icon-circle-err {{
      background: #FEE2E2;
      border: 2px solid #FCA5A5;
    }}
    .icon-circle-err svg {{
      width: 44px;
      height: 44px;
    }}
    .card-footer {{
      margin-top: 28px;
      padding-top: 20px;
      border-top: 1px solid #F3F4F6;
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 11px;
      color: #9CA3AF;
      font-variant-numeric: tabular-nums;
    }}
  </style>
</head>
<body>
  <div class="card">
    <div class="brand-header">
      <div class="brand-row">
        <div class="brand-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          </svg>
        </div>
        <span class="brand-title">Smart DNS proxy</span>
      </div>
      <span class="badge">DNS + SNI PROXY</span>
    </div>
    {body_html}
    <div class="card-footer">
      <span>Smart DNS + L4 SNI</span>
      <span>E2E Encrypted</span>
    </div>
  </div>
</body>
</html>
"""
    return doc.encode("utf-8")


def normalize_auth_path(raw: str) -> str:
    path = (raw or "").strip()
    if not path:
        path = f"/auth/{secrets.token_hex(12)}"
    if not path.startswith("/"):
        path = "/" + path
    if path == "/" or path.startswith("/api/") or path.startswith("/static/"):
        raise ValueError("Auth URL path cannot be '/' or start with '/api/' or '/static/'")
    return path


class AppState:
    def __init__(
        self,
        data_dir: Path,
        log_dir: Path,
        demo_mode: bool = False,
        init_password: str | None = None,
        init_port: int | None = None,
    ) -> None:
        self.data_dir = data_dir
        self.log_dir = log_dir
        self.demo_mode = demo_mode
        self.dry_run = demo_mode
        self.lock = threading.RLock()
        self.sessions: dict[str, dict[str, Any]] = {}

        self.settings_path = data_dir / "settings.json"
        self.domains_path = data_dir / "domains.xml"
        self.whitelist_path = data_dir / "whitelist.json"
        self.reaper_state_path = data_dir / "log-offsets.json"
        self.dns_log_path = log_dir / "dnsmasq.log"
        self.sni_log_path = log_dir / "sni-stream.log"

        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)

        self.initial_generated_password: str | None = None
        self._ensure_initialized(init_password=init_password, init_port=init_port)

    def _ensure_initialized(self, init_password: str | None, init_port: int | None) -> None:
        default_xml = PROJECT_DIR / "config" / "domains.xml"
        if not self.domains_path.exists() and default_xml.exists():
            shutil.copy2(default_xml, self.domains_path)

        if not self.settings_path.exists():
            plain_pw = init_password or sync_engine.generate_password_6()
            self.initial_generated_password = plain_pw
            settings = {
                "admin_user": "admin",
                "admin_password_hash": sync_engine.hash_password(plain_pw),
                "panel_port": init_port or 8080,
                "vps_ipv4": "203.0.113.10" if self.demo_mode else "127.0.0.1",
                "dns_port": 53,
                "alt_dns_port": "5353",
                "sni_port": 443,
                "upstream_dns_1": "1.1.1.1",
                "upstream_dns_2": "8.8.8.8",
                "auth_url_path": f"/auth/{secrets.token_hex(12)}",
                "whitelist_ttl_minutes": 1440,
            }
            self._write_json(self.settings_path, settings)
        elif init_port is not None:
            s = self.get_settings()
            s["panel_port"] = init_port
            self._write_json(self.settings_path, s)

        if not self.whitelist_path.exists():
            if self.demo_mode:
                self._seed_demo_data()
            else:
                self._write_json(self.whitelist_path, [])

    def _seed_demo_data(self) -> None:
        now = time.time()
        demo_whitelist = [
            {
                "ip": "31.130.148.157",
                "last_seen_epoch": now - 95,
                "last_seen": utc_iso(now - 95),
                "source": "auth-url",
            },
            {
                "ip": "95.72.204.180",
                "last_seen_epoch": now - 1420,
                "last_seen": utc_iso(now - 1420),
                "source": "manual",
            },
            {
                "ip": "171.22.130.22",
                "last_seen_epoch": now - 4800,
                "last_seen": utc_iso(now - 4800),
                "source": "dns-query",
            },
            {
                "ip": "198.51.100.42",
                "last_seen_epoch": now - 18300,
                "last_seen": utc_iso(now - 18300),
                "source": "auth-url",
            },
        ]
        self._write_json(self.whitelist_path, demo_whitelist)

        rng = random.Random(42)
        sample_hosts = [
            ("api.openai.com", 180_000, 28_000),
            ("chatgpt.com", 420_000, 45_000),
            ("cdn.oaistatic.com", 950_000, 12_000),
            ("claude.ai", 310_000, 32_000),
            ("api.anthropic.com", 145_000, 22_000),
            ("gemini.google.com", 260_000, 24_000),
            ("generativelanguage.googleapis.com", 120_000, 19_000),
            ("signal.org", 290_000, 35_000),
            ("cdn.signal.org", 680_000, 14_000),
            ("chat.signal.org", 85_000, 18_000),
        ]
        client_ips = ["31.130.148.157", "95.72.204.180", "171.22.130.22", "198.51.100.42"]
        lines: list[str] = []
        for h_offset in range(24):
            base_ts = now - (23 - h_offset) * 3600
            # Simulate higher daytime/evening activity
            conns = 14 + (h_offset % 7) * 3
            for _ in range(conns):
                ts = base_ts + rng.uniform(10, 3550)
                if ts > now:
                    ts = now - rng.uniform(5, 60)
                host, avg_rx, avg_tx = rng.choice(sample_hosts)
                rx = int(avg_rx * rng.uniform(0.35, 1.85))
                tx = int(avg_tx * rng.uniform(0.35, 1.85))
                ip = rng.choice(client_ips)
                lines.append(f"{ts:.3f}|{ip}|{host}|{rx}|{tx}|200\n")
        self.sni_log_path.write_text("".join(lines), encoding="utf-8")

        if not self.dns_log_path.exists():
            self.dns_log_path.write_text("", encoding="utf-8")
        # Mark demo seed logs as already scanned so initial last_seen values stay varied
        self._write_json(
            self.reaper_state_path,
            {
                str(self.dns_log_path): self.dns_log_path.stat().st_size,
                str(self.sni_log_path): self.sni_log_path.stat().st_size,
            },
        )

    @staticmethod
    def _write_json(path: Path, payload: Any) -> None:
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, path)

    def get_settings(self) -> dict[str, Any]:
        with self.lock:
            return json.loads(self.settings_path.read_text(encoding="utf-8"))

    def get_groups(self) -> list[dict[str, Any]]:
        with self.lock:
            return sync_engine.load_domains_xml(self.domains_path)

    def get_whitelist(self) -> list[dict[str, Any]]:
        with self.lock:
            if not self.whitelist_path.exists():
                return []
            return json.loads(self.whitelist_path.read_text(encoding="utf-8"))

    def run_sync(self) -> dict[str, Any]:
        with self.lock:
            return sync_engine.sync_all(
                self.get_settings(),
                self.get_groups(),
                self.get_whitelist(),
                self.data_dir,
                dry_run=self.dry_run,
            )

    def reap_now(self) -> dict[str, Any]:
        with self.lock:
            settings = self.get_settings()
            ttl_min = int(settings.get("whitelist_ttl_minutes", 1440))
            return sync_engine.process_logs_and_reap(
                self.whitelist_path,
                self.dns_log_path,
                self.sni_log_path,
                self.reaper_state_path,
                ttl_minutes=ttl_min,
                dry_run=self.dry_run,
            )

    def create_session(self, username: str) -> str:
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = {"user": username, "expires": time.time() + 86400}
        return token

    def verify_session(self, token: str | None) -> str | None:
        if not token:
            return None
        with self.lock:
            info = self.sessions.get(token)
            if not info:
                return None
            if info["expires"] < time.time():
                del self.sessions[token]
                return None
            return str(info["user"])

    def delete_session(self, token: str | None) -> None:
        if not token:
            return
        with self.lock:
            self.sessions.pop(token, None)


class PanelHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SmartSNIPanel/1.0"

    @property
    def state(self) -> AppState:
        return self.server.app_state  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        # Quiet normal HTTP logs; errors go to stderr
        pass

    def _read_json_body(self) -> dict[str, Any]:
        length_raw = self.headers.get("Content-Length", "0")
        try:
            length = int(length_raw)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc
        if length <= 0:
            return {}
        if length > 2 * 1024 * 1024:
            raise ValueError("Request body too large")
        raw = self.rfile.read(length).decode("utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_html(self, status: int, html_bytes: bytes) -> None:
        self._send_bytes(
            status,
            html_bytes,
            "text/html; charset=utf-8",
            {"Cache-Control": "no-store"},
        )

    def _wants_json(self, query_string: str = "") -> bool:
        if query_string:
            qs = urllib.parse.parse_qs(query_string)
            if "json" in qs.get("format", []):
                return True
        accept = (self.headers.get("Accept") or "").lower()
        return "application/json" in accept and "text/html" not in accept

    def _get_session_token(self) -> str | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        cookie: SimpleCookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            return None
        morsel = cookie.get("smart_sni_session")
        return morsel.value if morsel else None

    def _require_auth(self) -> str | None:
        user = self.state.verify_session(self._get_session_token())
        if not user:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required"})
            return None
        return user

    def _extract_client_ipv4(self) -> str | None:
        raw_ip = self.client_address[0]
        if raw_ip in ("127.0.0.1", "::1"):
            fwd = (self.headers.get("X-Real-IP") or "").strip()
            if fwd:
                raw_ip = fwd
        if raw_ip.startswith("::ffff:"):
            raw_ip = raw_ip[7:]
        canon = sync_engine.validate_ipv4_or_cidr(raw_ip)
        if canon and "/" not in canon:
            return canon
        return None

    def _handle_auth_ip_endpoint(self, query_string: str = "") -> None:
        wants_json = self._wants_json(query_string)
        client_ip = self._extract_client_ipv4()
        if not client_ip:
            if wants_json:
                self._send_json(HTTPStatus.BAD_REQUEST, {"status": "error", "message": "IPv4 address required"})
            else:
                self._send_html(
                    HTTPStatus.BAD_REQUEST,
                    render_auth_result_html(ok=False, error_message="Не удалось определить IPv4-адрес"),
                )
            return
        now = time.time()
        now_iso = utc_iso(now)
        with self.state.lock:
            settings = self.state.get_settings()
            wl = self.state.get_whitelist()
            found = False
            for item in wl:
                if item.get("ip") == client_ip:
                    item["last_seen_epoch"] = now
                    item["last_seen"] = now_iso
                    item["source"] = "auth-url"
                    found = True
                    break
            if not found:
                wl.append(
                    {
                        "ip": client_ip,
                        "last_seen_epoch": now,
                        "last_seen": now_iso,
                        "source": "auth-url",
                    }
                )
            self.state._write_json(self.state.whitelist_path, wl)
            self.state.run_sync()
            ttl_min = int(settings.get("whitelist_ttl_minutes", 1440))

        if wants_json:
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "ip": client_ip,
                    "last_seen": now_iso,
                    "ttl_minutes": ttl_min,
                },
            )
        else:
            self._send_html(
                HTTPStatus.OK,
                render_auth_result_html(ok=True, client_ip=client_ip, ttl_minutes=ttl_min),
            )

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # Check public dynamic IP authorization route first
        auth_url_path = self.state.get_settings().get("auth_url_path", "/auth")
        norm_path = path.rstrip("/") or "/"
        norm_auth = auth_url_path.rstrip("/") or "/"
        if norm_path == norm_auth:
            self._handle_auth_ip_endpoint(parsed.query)
            return

        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/" or path == "/index.html":
            index_file = APP_DIR / "static" / "index.html"
            if not index_file.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "index.html missing"})
                return
            self._send_bytes(
                HTTPStatus.OK,
                index_file.read_bytes(),
                "text/html; charset=utf-8",
                {"Cache-Control": "no-store"},
            )
            return

        if path.startswith("/static/"):
            rel = path[len("/static/"):]
            target = (APP_DIR / "static" / rel).resolve()
            static_root = (APP_DIR / "static").resolve()
            if static_root not in target.parents or not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            ctype, _ = mimetypes.guess_type(str(target))
            self._send_bytes(HTTPStatus.OK, target.read_bytes(), ctype or "application/octet-stream")
            return

        if path == "/api/me":
            user = self.state.verify_session(self._get_session_token())
            if not user:
                self._send_json(HTTPStatus.OK, {"authenticated": False, "demo_mode": self.state.demo_mode})
            else:
                self._send_json(
                    HTTPStatus.OK,
                    {"authenticated": True, "username": user, "demo_mode": self.state.demo_mode},
                )
            return

        if path == "/api/stats":
            if not self._require_auth():
                return
            with self.state.lock:
                settings = self.state.get_settings()
                groups = self.state.get_groups()
                wl = self.state.get_whitelist()
                stats = sync_engine.compute_stats_24h(self.state.sni_log_path, groups)
            stats["summary"] = {
                "whitelist_count": len(wl),
                "groups_count": len(groups),
                "domains_count": len(sync_engine.collect_all_domains(groups)),
                "vps_ipv4": settings.get("vps_ipv4", ""),
                "dns_port": settings.get("dns_port", 53),
                "alt_dns_port": settings.get("alt_dns_port", ""),
                "sni_port": settings.get("sni_port", 443),
                "panel_port": settings.get("panel_port", 8080),
                "whitelist_ttl_minutes": settings.get("whitelist_ttl_minutes", 1440),
                "demo_mode": self.state.demo_mode,
            }
            self._send_json(HTTPStatus.OK, stats)
            return

        if path == "/api/whitelist":
            if not self._require_auth():
                return
            self.state.reap_now()
            with self.state.lock:
                settings = self.state.get_settings()
                wl = self.state.get_whitelist()
                ttl_min = int(settings.get("whitelist_ttl_minutes", 1440))
            now = time.time()
            items = []
            for item in sorted(wl, key=lambda x: -float(x.get("last_seen_epoch", 0))):
                last_ep = float(item.get("last_seen_epoch", now))
                exp_sec = max(0, int(last_ep + ttl_min * 60 - now)) if ttl_min > 0 else -1
                items.append(
                    {
                        "ip": item["ip"],
                        "last_seen": item.get("last_seen", utc_iso(last_ep)),
                        "last_seen_epoch": last_ep,
                        "source": item.get("source", "manual"),
                        "expires_in_seconds": exp_sec,
                    }
                )
            self._send_json(HTTPStatus.OK, {"items": items, "ttl_minutes": ttl_min})
            return

        if path == "/api/domains":
            if not self._require_auth():
                return
            with self.state.lock:
                groups = self.state.get_groups()
                xml_str = sync_engine.serialize_domains_xml(groups)
            self._send_json(HTTPStatus.OK, {"groups": groups, "xml": xml_str})
            return

        if path == "/api/domains/export":
            if not self._require_auth():
                return
            with self.state.lock:
                groups = self.state.get_groups()
                xml_bytes = sync_engine.serialize_domains_xml(groups).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                xml_bytes,
                "application/xml; charset=utf-8",
                {"Content-Disposition": 'attachment; filename="domains.xml"'},
            )
            return

        if path == "/api/settings":
            if not self._require_auth():
                return
            s = self.state.get_settings()
            safe = {k: v for k, v in s.items() if k != "admin_password_hash"}
            safe["demo_mode"] = self.state.demo_mode
            self._send_json(HTTPStatus.OK, safe)
            return

        if path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        if self._wants_json(parsed.query):
            self._send_json(HTTPStatus.FORBIDDEN, {"status": "error", "error": "Недействительный токен"})
        else:
            self._send_html(
                HTTPStatus.FORBIDDEN,
                render_auth_result_html(ok=False, error_message="Недействительный токен"),
            )

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        auth_url_path = self.state.get_settings().get("auth_url_path", "/auth")
        norm_path = path.rstrip("/") or "/"
        norm_auth = auth_url_path.rstrip("/") or "/"
        if norm_path == norm_auth:
            self._handle_auth_ip_endpoint(parsed.query)
            return

        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/login":
            username = str(body.get("username", "")).strip()
            password = str(body.get("password", ""))
            s = self.state.get_settings()
            if username == s.get("admin_user") and sync_engine.verify_password(
                password, s.get("admin_password_hash", "")
            ):
                tok = self.state.create_session(username)
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "username": username},
                    {"Set-Cookie": f"smart_sni_session={tok}; Path=/; HttpOnly; SameSite=Lax"},
                )
            else:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Неверный логин или пароль"})
            return

        if path == "/api/logout":
            self.state.delete_session(self._get_session_token())
            self._send_json(
                HTTPStatus.OK,
                {"ok": True},
                {"Set-Cookie": "smart_sni_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"},
            )
            return

        if not self._require_auth():
            return

        if path == "/api/whitelist":
            raw_ip = str(body.get("ip", "")).strip()
            canon = sync_engine.validate_ipv4_or_cidr(raw_ip)
            if not canon:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Некорректный IPv4 или CIDR"})
                return
            now = time.time()
            now_iso = utc_iso(now)
            with self.state.lock:
                wl = self.state.get_whitelist()
                updated = False
                for item in wl:
                    if item.get("ip") == canon:
                        item["last_seen_epoch"] = now
                        item["last_seen"] = now_iso
                        item["source"] = "manual"
                        updated = True
                        break
                if not updated:
                    wl.append(
                        {
                            "ip": canon,
                            "last_seen_epoch": now,
                            "last_seen": now_iso,
                            "source": "manual",
                        }
                    )
                self.state._write_json(self.state.whitelist_path, wl)
                try:
                    self.state.run_sync()
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
            self._send_json(HTTPStatus.OK, {"ok": True, "ip": canon, "last_seen": now_iso})
            return

        if path == "/api/domains/groups":
            name = str(body.get("name", "")).strip()
            color = str(body.get("color", "#1A73E8")).strip()
            raw_doms = body.get("domains", [])
            if not name:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Название группы обязательно"})
                return
            if isinstance(raw_doms, str):
                dom_list = [ln.strip() for ln in raw_doms.splitlines() if ln.strip()]
            elif isinstance(raw_doms, list):
                dom_list = [str(x).strip() for x in raw_doms if str(x).strip()]
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Неверный формат списка доменов"})
                return

            with self.state.lock:
                groups = self.state.get_groups()
                if any(g["name"].lower() == name.lower() for g in groups):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Группа с таким именем уже существует"})
                    return
                groups.append({"name": name, "color": color, "domains": dom_list})
                saved = sync_engine.save_domains_xml(self.state.domains_path, groups)
                try:
                    self.state.run_sync()
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
            self._send_json(HTTPStatus.OK, {"ok": True, "groups": saved})
            return

        if path == "/api/domains/import":
            xml_text = str(body.get("xml", ""))
            if not xml_text.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Пустой XML файл"})
                return
            try:
                parsed_groups = sync_engine.parse_domains_xml_str(xml_text)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Ошибка парсинга XML: {exc}"})
                return
            with self.state.lock:
                saved = sync_engine.save_domains_xml(self.state.domains_path, parsed_groups)
                try:
                    self.state.run_sync()
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
            self._send_json(HTTPStatus.OK, {"ok": True, "groups": saved})
            return

        if path == "/api/settings/generate-password":
            self._send_json(HTTPStatus.OK, {"password": sync_engine.generate_password_6()})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_PUT(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if not self._require_auth():
            return

        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path.startswith("/api/domains/groups/"):
            gid = urllib.parse.unquote(path[len("/api/domains/groups/"):])
            name = str(body.get("name", "")).strip()
            color = str(body.get("color", "#1A73E8")).strip()
            raw_doms = body.get("domains", [])
            if not name:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Название группы обязательно"})
                return
            if isinstance(raw_doms, str):
                dom_list = [ln.strip() for ln in raw_doms.splitlines() if ln.strip()]
            elif isinstance(raw_doms, list):
                dom_list = [str(x).strip() for x in raw_doms if str(x).strip()]
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Неверный формат списка доменов"})
                return

            with self.state.lock:
                groups = self.state.get_groups()
                target = next((g for g in groups if g["id"] == gid), None)
                if not target:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Группа не найдена"})
                    return
                if any(g["id"] != gid and g["name"].lower() == name.lower() for g in groups):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Группа с таким именем уже существует"})
                    return
                target["name"] = name
                target["color"] = color
                target["domains"] = dom_list
                saved = sync_engine.save_domains_xml(self.state.domains_path, groups)
                try:
                    self.state.run_sync()
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
            self._send_json(HTTPStatus.OK, {"ok": True, "groups": saved})
            return

        if path == "/api/settings":
            with self.state.lock:
                cur = self.state.get_settings()
                updated = dict(cur)

                admin_user = str(body.get("admin_user", cur["admin_user"])).strip()
                if not admin_user:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Логин не может быть пустым"})
                    return
                updated["admin_user"] = admin_user

                new_password = str(body.get("new_password", ""))
                if new_password:
                    if len(new_password) < 4:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Пароль должен быть не короче 4 символов"})
                        return
                    updated["admin_password_hash"] = sync_engine.hash_password(new_password)

                try:
                    updated["dns_port"] = sync_engine.validate_port(body.get("dns_port", cur["dns_port"]))
                    alt_val = sync_engine.validate_port(body.get("alt_dns_port", cur.get("alt_dns_port", "")), allow_empty=True)
                    updated["alt_dns_port"] = str(alt_val) if alt_val is not None else ""
                    updated["sni_port"] = sync_engine.validate_port(body.get("sni_port", cur["sni_port"]))
                    updated["panel_port"] = sync_engine.validate_port(body.get("panel_port", cur["panel_port"]))
                    sync_engine.validate_settings_ports(updated)
                    updated["auth_url_path"] = normalize_auth_path(
                        str(body.get("auth_url_path", cur["auth_url_path"]))
                    )
                    ttl_min = int(body.get("whitelist_ttl_minutes", cur.get("whitelist_ttl_minutes", 1440)))
                    if ttl_min < 1 or ttl_min > 525600:
                        raise ValueError("Время жизни whitelist должно быть от 1 до 525600 минут")
                    updated["whitelist_ttl_minutes"] = ttl_min
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                vps_ipv4 = sync_engine.validate_ipv4_or_cidr(str(body.get("vps_ipv4", cur["vps_ipv4"])))
                if not vps_ipv4 or "/" in vps_ipv4:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Некорректный VPS IPv4"})
                    return
                updated["vps_ipv4"] = vps_ipv4
                updated["upstream_dns_1"] = str(body.get("upstream_dns_1", cur.get("upstream_dns_1", "1.1.1.1"))).strip() or "1.1.1.1"
                updated["upstream_dns_2"] = str(body.get("upstream_dns_2", cur.get("upstream_dns_2", "8.8.8.8"))).strip() or "8.8.8.8"

                prev_text = self.state.settings_path.read_text(encoding="utf-8")
                self.state._write_json(self.state.settings_path, updated)
                try:
                    self.state.run_sync()
                except Exception as exc:
                    self.state.settings_path.write_text(prev_text, encoding="utf-8")
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return

                safe = {k: v for k, v in updated.items() if k != "admin_password_hash"}
                safe["demo_mode"] = self.state.demo_mode
            self._send_json(HTTPStatus.OK, {"ok": True, "settings": safe})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if not self._require_auth():
            return

        if path.startswith("/api/whitelist/"):
            target_ip = urllib.parse.unquote(path[len("/api/whitelist/"):]).strip()
            with self.state.lock:
                wl = self.state.get_whitelist()
                new_wl = [item for item in wl if item.get("ip") != target_ip]
                if len(new_wl) == len(wl):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "IP не найден"})
                    return
                self.state._write_json(self.state.whitelist_path, new_wl)
                try:
                    self.state.run_sync()
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if path.startswith("/api/domains/groups/"):
            gid = urllib.parse.unquote(path[len("/api/domains/groups/"):])
            with self.state.lock:
                groups = self.state.get_groups()
                new_groups = [g for g in groups if g["id"] != gid]
                if len(new_groups) == len(groups):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Группа не найдена"})
                    return
                saved = sync_engine.save_domains_xml(self.state.domains_path, new_groups)
                try:
                    self.state.run_sync()
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
            self._send_json(HTTPStatus.OK, {"ok": True, "groups": saved})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})


def start_reaper_thread(state: AppState, interval: int = 15) -> None:
    def _loop() -> None:
        while True:
            time.sleep(interval)
            try:
                state.reap_now()
            except Exception:
                pass

    t = threading.Thread(target=_loop, daemon=True, name="whitelist-reaper")
    t.start()


def main() -> None:
    parser = argparse.ArgumentParser(description="Smart DNS + SNI Proxy Admin Panel")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default from settings.json)")
    parser.add_argument("--data-dir", default="/etc/smart-sni", help="Config/data directory")
    parser.add_argument("--log-dir", default=None, help="Log directory")
    parser.add_argument("--demo", action="store_true", help="Run in local demo/dry-run mode")
    parser.add_argument("--password", default=None, help="Initial admin password if settings.json is new")
    parser.add_argument("--sync-only", action="store_true", help="Run initial sync and exit")
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    log_dir = Path(args.log_dir) if args.log_dir else (data_dir if args.demo else Path("/var/log/smart-sni"))

    state = AppState(
        data_dir=data_dir,
        log_dir=log_dir,
        demo_mode=args.demo,
        init_password=args.password,
        init_port=args.port,
    )

    state.run_sync()
    if args.sync_only:
        print("Sync complete.")
        return

    listen_port = args.port or int(state.get_settings().get("panel_port", 8080))
    start_reaper_thread(state, interval=15)

    httpd = ThreadingHTTPServer((args.host, listen_port), PanelHandler)
    httpd.app_state = state  # type: ignore[attr-defined]

    if state.initial_generated_password:
        print(f"Initial admin credentials -> login: admin | password: {state.initial_generated_password}", flush=True)
    print(f"Smart SNI Panel listening on http://{args.host}:{listen_port} (demo={state.demo_mode})", flush=True)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()

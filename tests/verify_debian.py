#!/usr/bin/env python3
"""Automated verification tests for debian-smart-sni-proxy."""

from __future__ import annotations

import http.cookiejar
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
APP_DIR = PROJECT_DIR / "app"
sys.path.insert(0, str(APP_DIR))

import sync_engine  # noqa: E402


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def test_syntax_and_compile() -> None:
    install_sh = str(PROJECT_DIR / "install.sh")
    subprocess.run(["sh", "-n", install_sh], check=True)
    subprocess.run(["bash", "-n", install_sh], check=True)
    help_res = subprocess.run(["sh", install_sh, "--help"], capture_output=True, text=True, check=True)
    assert_true("--uninstall" in help_res.stdout and "NONINTERACTIVE=1" in help_res.stdout, "install.sh --help output mismatch")
    subprocess.run(
        ["python3", "-m", "py_compile", str(APP_DIR / "sync_engine.py"), str(APP_DIR / "server.py")],
        check=True,
    )
    print("PASS: sh -n, bash -n, install.sh --help, and py_compile")


def test_password_generation() -> None:
    for _ in range(100):
        pw = sync_engine.generate_password_6()
        assert_true(len(pw) == 6, f"Bad length: {pw}")
        assert_true(re.match(r"^[A-Za-z0-9]{6}$", pw) is not None, f"Bad chars: {pw}")
        assert_true(any(c.isupper() for c in pw), f"Missing upper: {pw}")
        assert_true(any(c.islower() for c in pw), f"Missing lower: {pw}")
        assert_true(any(c.isdigit() for c in pw), f"Missing digit: {pw}")
        h = sync_engine.hash_password(pw)
        assert_true(sync_engine.verify_password(pw, h), "Password hash verify failed")
        assert_true(not sync_engine.verify_password(pw + "x", h), "Wrong password verified")
    print("PASS: 6-char password generator & PBKDF2 hashing")


def test_reaper_and_stats() -> None:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        wl_path = d / "whitelist.json"
        dns_log = d / "dnsmasq.log"
        sni_log = d / "sni-stream.log"
        st_path = d / "offsets.json"
        now = time.time()

        wl_path.write_text(
            json.dumps(
                [
                    {"ip": "1.1.1.10", "last_seen_epoch": now - 7200, "last_seen": "old", "source": "manual"},
                    {"ip": "2.2.2.20", "last_seen_epoch": now - 7200, "last_seen": "old", "source": "manual"},
                ]
            ),
            encoding="utf-8",
        )
        # 1.1.1.10 sends a DNS query right now, 2.2.2.20 does not
        dns_log.write_text("Nov 28 12:00:00 dnsmasq[1]: query[A] openai.com from 1.1.1.10\n", encoding="utf-8")
        sni_log.write_text(f"{now - 100:.3f}|1.1.1.10|chatgpt.com|5000|1000|200\n", encoding="utf-8")

        res = sync_engine.process_logs_and_reap(
            wl_path, dns_log, sni_log, st_path, ttl_minutes=60, dry_run=True, now=now
        )
        assert_true(res["expired"] == ["2.2.2.20"], f"Expected 2.2.2.20 expired, got {res}")
        assert_true(res["active"] == 1, f"Expected 1 active IP, got {res}")

        groups = sync_engine.load_domains_xml(PROJECT_DIR / "config" / "domains.xml")
        stats = sync_engine.compute_stats_24h(sni_log, groups, now=now)
        assert_true(stats["total_bytes"] == 6000, f"Unexpected stats bytes: {stats['total_bytes']}")
        openai_grp = next(g for g in stats["groups"] if "OpenAI" in g["name"])
        assert_true(openai_grp["bytes"] == 6000 and openai_grp["percent"] == 100.0, f"Bad group stats: {openai_grp}")
    print("PASS: DNS activity tracking, TTL reaper, and 24h SNI stats")


def test_api_end_to_end() -> None:
    with tempfile.TemporaryDirectory() as td:
        port = 18089
        proc = subprocess.Popen(
            [
                sys.executable,
                str(APP_DIR / "server.py"),
                "--demo",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--data-dir",
                td,
                "--password",
                "Ab12Cd",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            base = f"http://127.0.0.1:{port}"
            cj = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

            # Wait for server ready
            for _ in range(30):
                try:
                    with opener.open(f"{base}/api/me", timeout=1) as r:
                        if r.status == 200:
                            break
                except Exception:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Demo server did not start in time")

            def req(method: str, path: str, body: dict | None = None) -> tuple[int, dict | bytes]:
                data = json.dumps(body).encode("utf-8") if body is not None else None
                headers = {"Content-Type": "application/json"} if body is not None else {}
                r = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
                try:
                    with opener.open(r, timeout=5) as resp:
                        raw = resp.read()
                        ct = resp.headers.get("Content-Type", "")
                        if "application/json" in ct:
                            return resp.status, json.loads(raw.decode("utf-8"))
                        return resp.status, raw
                except urllib.error.HTTPError as e:
                    raw = e.read()
                    ct = e.headers.get("Content-Type", "")
                    if "application/json" in ct:
                        return e.code, json.loads(raw.decode("utf-8"))
                    return e.code, raw

            # 1. Unauthenticated access rejected
            code, _ = req("GET", "/api/stats")
            assert_true(code == 401, f"Expected 401 before login, got {code}")

            # 2. Bad login rejected
            code, _ = req("POST", "/api/login", {"username": "admin", "password": "wrong"})
            assert_true(code == 401, f"Expected 401 on wrong password, got {code}")

            # 3. Valid login
            code, d = req("POST", "/api/login", {"username": "admin", "password": "Ab12Cd"})
            assert_true(code == 200 and d["ok"], f"Login failed: {code} {d}")

            # 4. Stats & donut groups
            code, st = req("GET", "/api/stats")
            assert_true(code == 200 and st["total_bytes"] > 0 and len(st["groups"]) >= 4, "Stats check failed")

            # 5. Whitelist add & delete
            code, _ = req("POST", "/api/whitelist", {"ip": "203.0.113.77"})
            assert_true(code == 200, "Whitelist add failed")
            code, wl = req("GET", "/api/whitelist")
            assert_true(any(x["ip"] == "203.0.113.77" for x in wl["items"]), "Added IP missing in whitelist")
            code, _ = req("DELETE", "/api/whitelist/203.0.113.77")
            assert_true(code == 200, "Whitelist delete failed")

            # 6. Domains XML: create, update, export, import, delete
            code, d = req("POST", "/api/domains/groups", {"name": "TestGroup", "color": "#EC4899", "domains": ["foo.example.com"]})
            assert_true(code == 200, f"Create group failed: {d}")
            gid = next(g["id"] for g in d["groups"] if g["name"] == "TestGroup")
            code, d = req("PUT", f"/api/domains/groups/{gid}", {"name": "TestGroup2", "color": "#14B8A6", "domains": ["bar.example.com"]})
            assert_true(code == 200, "Update group failed")
            gid2 = next(g["id"] for g in d["groups"] if g["name"] == "TestGroup2")
            code, xml_bytes = req("GET", "/api/domains/export")
            assert_true(code == 200 and b"TestGroup2" in xml_bytes and b"bar.example.com" in xml_bytes, "Export XML missing TestGroup2")
            code, _ = req("DELETE", f"/api/domains/groups/{gid2}")
            assert_true(code == 200, "Delete group failed")
            code, d = req("POST", "/api/domains/import", {"xml": xml_bytes.decode("utf-8")})
            assert_true(code == 200 and any(g["name"] == "TestGroup2" for g in d["groups"]), "Import XML failed")

            # 7. Settings update + auth_url_path + password change + collision rejection
            code, cur_s = req("GET", "/api/settings")
            assert_true(code == 200, "Get settings failed")
            cur_s["alt_dns_port"] = "5353"
            cur_s["dns_port"] = 5353
            code, _ = req("PUT", "/api/settings", cur_s)
            assert_true(code == 400, f"Expected 400 on port collision, got {code}")

            cur_s["dns_port"] = 5300
            cur_s["auth_url_path"] = "/auth/customtest"
            cur_s["whitelist_ttl_minutes"] = 180
            cur_s["new_password"] = "Zy98Xw"
            code, d = req("PUT", "/api/settings", cur_s)
            assert_true(code == 200 and d["settings"]["dns_port"] == 5300, f"Settings update failed: {d}")

            # Test public IP auth endpoint (HTML default + JSON mode + invalid token)
            code, auth_html = req("GET", "/auth/customtest")
            assert_true(isinstance(auth_html, bytes), "Expected HTML bytes from /auth/customtest")
            html_str = auth_html.decode("utf-8")
            assert_true(
                code == 200
                and "Ваш IP" in html_str
                and "127.0.0.1" in html_str
                and "авторизован" in html_str
                and "Время жизни авторизации - " in html_str
                and "3 часа" in html_str
                and "#DCFCE7" in html_str,
                f"Auth HTML mismatch: code={code}",
            )

            code, auth_res = req("GET", "/auth/customtest?format=json")
            assert_true(
                code == 200 and auth_res["status"] == "ok" and auth_res["ip"] == "127.0.0.1" and auth_res["ttl_minutes"] == 180,
                f"Auth JSON URL failed: {auth_res}",
            )

            code, bad_html = req("GET", "/auth/wrongtoken")
            assert_true(isinstance(bad_html, bytes), "Expected HTML bytes for wrong token")
            bad_str = bad_html.decode("utf-8")
            assert_true(
                code == 403 and "Недействительный токен" in bad_str and "#FEE2E2" in bad_str,
                f"Invalid token HTML mismatch: code={code}",
            )

            # Verify generated nginx & dnsmasq files contain updated port & domains
            gen_dns = (Path(td) / "generated" / "dnsmasq-smart-sni.conf").read_text(encoding="utf-8")
            assert_true("port=5300" in gen_dns and "address=/bar.example.com/203.0.113.10" in gen_dns, "Generated dnsmasq mismatch")

            # Re-login with new password
            req("POST", "/api/logout", {})
            code, _ = req("POST", "/api/login", {"username": "admin", "password": "Zy98Xw"})
            assert_true(code == 200, "Re-login with new password failed")

            print("PASS: Full API round-trip (auth, stats, whitelist, XML domains, settings, auth URL)")
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    test_syntax_and_compile()
    test_password_generation()
    test_reaper_and_stats()
    test_api_end_to_end()
    print("\nALL DEBIAN/UBUNTU VERIFICATION TESTS PASSED.")

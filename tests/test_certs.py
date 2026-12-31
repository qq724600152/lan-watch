"""场景 7：证书监测 —— 域名 / IP 有效期、信息与分色闪烁告警。"""
from __future__ import annotations

import datetime
import json
import os
import ssl
import threading
import time
import http.server

from harness import Client, Report, Server


def make_cert(days: int, common_name: str, serial: int) -> tuple[str, str]:
    """生成自签证书（PEM cert/key），有效期 days 天，CN=common_name。"""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days, hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(common_name)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ).decode(),
    )


class TLSServer:
    """单证书 HTTPS 服务：/ 返回 200，证书与有效期由调用方指定。

    PEM 文件写入测试隔离目录并使用 .txt 后缀：沙箱/安全软件对 .pem
    等证书扩展名有写入拦截（实测 %TEMP% 下 open() 直接挂起），txt 不受限。
    """

    def __init__(self, cert_pem: str, key_pem: str):
        import os
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._handler)
        self.port = self.httpd.server_address[1]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        base = os.path.join(os.path.dirname(__file__), ".artifacts", "certs")
        os.makedirs(base, exist_ok=True)
        cert_path = os.path.join(base, f"cert-{self.port}.txt")
        key_path = os.path.join(base, f"key-{self.port}.txt")
        with open(cert_path, "w", encoding="ascii") as f:
            f.write(cert_pem)
        with open(key_path, "w", encoding="ascii") as f:
            f.write(key_pem)
        ctx.load_cert_chain(cert_path, key_path)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    class _handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_):
            pass

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class RdapMock:
    """本地 RDAP mock：`GET /domain/<host>` 返回按 host 配置的 JSON。"""

    def __init__(self):
        self.responses = {}
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._handler)
        self.httpd.parent = self
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    class _handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            host = self.path.rsplit("/", 1)[-1].lower()
            body = self.server.parent.responses.get(host)
            if body is None:
                self.send_response(404)
                msg = b"not found"
            else:
                self.send_response(200)
                msg = json.dumps(body).encode()
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)

        def log_message(self, *_):
            pass

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def rdap_body(expiration_iso: str | None, ns: list[str], registrar: str = "Mock Registrar") -> dict:
    body: dict = {"status": ["clientTransferProhibited"], "nameservers": [{"ldhName": n} for n in ns],
                  "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [
                      ["version", {}, "text", "4.0"], ["fn", {}, "text", registrar]]]}]}
    if expiration_iso:
        body["events"] = [{"eventAction": "expiration", "eventDate": expiration_iso}]
    return body


def run_scenario(quick: bool = False) -> Report:
    rep = Report("cert_monitoring")
    server = Server("certs")
    client: Client | None = None
    ok_server = warn_server = crit_server = None
    # RDAP mock 与 env 注入必须在 server.start() 之前：子进程继承启动时的环境快照
    rdap = RdapMock()
    os.environ["LANWATCH_RDAP_BASE"] = f"http://127.0.0.1:{rdap.port}/domain/"
    future_iso = (datetime.datetime.now(datetime.timezone.utc)
                  + datetime.timedelta(days=400)).isoformat().replace("+00:00", "Z")
    past_iso = (datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(days=10)).isoformat().replace("+00:00", "Z")
    rdap.responses = {
        "good.local": rdap_body(future_iso, ["NS1.CLOUDFLARE.COM.", "ns2.cloudflare.com"]),
        "expired.local": rdap_body(past_iso, ["ns1.gdns.example"]),
        "bad.local": rdap_body(None, []),
    }
    try:
        server.start()
        client = Client(server.url)
        client.ensure_admin()
        client.patch_config({
            "subnets": ["127.0.0.0/30"],
            "enable_icmp": False, "enable_tcp": True,
            "enable_arp": False, "enable_arp_probe": False,
            "enable_service_probe": False, "ports": [server.port],
            "cert_warn_days": 30, "cert_critical_days": 7,
            "cert_check_interval_secs": 3600,
        })

        # 三个本地 TLS 服务：正常（90 天）/ 将到期（20 天）/ 紧急（5 天，触发闪烁）
        ok_server = TLSServer(*make_cert(90, "lanwatch-ok.local", 101))
        warn_server = TLSServer(*make_cert(20, "lanwatch-warn.local", 102))
        crit_server = TLSServer(*make_cert(5, "lanwatch-crit.local", 103))

        targets = [f"127.0.0.1:{ok_server.port}", f"127.0.0.1:{warn_server.port}",
                   f"127.0.0.1:{crit_server.port}", "127.0.0.1:1"]
        r = client.req("PUT", "/api/certs", {"targets": targets})
        rep.check("保存监测目标并触发检查", r.status_code == 200,
                  "200", f'{r.status_code}: {r.text[:160]}')

        def statuses():
            return client.json("GET", "/api/certs")

        by_key = {}
        deadline = time.time() + 30
        while time.time() < deadline:
            data = statuses()
            by_key = {f'{s["host"]}:{s["port"]}': s for s in data["statuses"]}
            need = {"ok", "warn", "critical", "error"}
            if {s["severity"] for s in by_key.values()} >= need:
                break
            time.sleep(0.5)
        rep.check("四类状态全部产出", len(by_key) == 4 and
                  {s["severity"] for s in by_key.values()} == {"ok", "warn", "critical", "error"},
                  "ok/warn/critical/error", str({k: s["severity"] for k, s in by_key.items()}))

        ok_s = by_key[f"127.0.0.1:{ok_server.port}"]
        warn_s = by_key[f"127.0.0.1:{warn_server.port}"]
        crit_s = by_key[f"127.0.0.1:{crit_server.port}"]
        err_s = by_key["127.0.0.1:1"]
        rep.check("正常证书信息完整", ok_s["severity"] == "ok" and ok_s["subject"] == "lanwatch-ok.local"
                  and ok_s["issuer"] == "lanwatch-ok.local" and ok_s["days_left"] >= 88
                  and "lanwatch-ok.local" in ok_s["san"] and len(ok_s["fingerprint"]) == 95,
                  "subject/issuer/days/san/fingerprint",
                  f'severity={ok_s["severity"]}, days={ok_s["days_left"]}, fp_len={len(ok_s["fingerprint"])}')
        rep.check("将到期分级（黄）", warn_s["severity"] == "warn" and 15 <= warn_s["days_left"] <= 20,
                  "warn 且 15~20 天", f'{warn_s["severity"]}, {warn_s["days_left"]}天')
        rep.check("紧急分级（橙红闪烁）", crit_s["severity"] == "critical" and crit_s["days_left"] <= 7,
                  "critical ≤7 天", f'{crit_s["severity"]}, {crit_s["days_left"]}天')
        rep.check("失败目标给出原因", err_s["severity"] == "error" and bool(err_s["error"]),
                  "error + 原因", f'{err_s["severity"]}: {err_s["error"]}')
        summary = data["summary"]
        rep.check("汇总计数与最紧急天数", summary["total"] == 4 and summary["critical"] == 1
                  and summary["ok"] == 1 and summary["warn"] == 1 and summary["error"] == 1
                  and summary["min_days_left"] == crit_s["days_left"],
                  str(summary), str(summary))

        # 手动单目标检查：立即刷新
        r = client.req("POST", "/api/certs/check", {"host": f"127.0.0.1:{warn_server.port}"})
        body = r.json() if r.status_code == 200 else {}
        rep.check("手动单目标检查", r.status_code == 200 and body.get("severity") == "warn",
                  "200 + warn", f'{r.status_code}: {r.text[:160]}')

        # 全量替换语义：PUT 覆盖旧列表
        r = client.req("PUT", "/api/certs", {"targets": [f"127.0.0.1:{ok_server.port}"]})
        data = statuses()
        rep.check("全量替换与幽灵清理", r.status_code == 200 and data["summary"]["total"] == 1
                  and data["statuses"][0]["severity"] == "ok",
                  "仅剩 1 个目标", str(data["summary"]))
        # 恢复三个目标供 UI 验证
        client.req("PUT", "/api/certs", {"targets": targets})
        deadline = time.time() + 20
        while time.time() < deadline:
            data = statuses()
            if data["summary"]["critical"] >= 1:
                break
            time.sleep(0.5)

        # 真实浏览器 UI：抽屉渲染、徽标分色与紧急行闪烁
        from playwright.sync_api import sync_playwright
        console_errors = []
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            ctx = browser.new_context(viewport={"width": 1600, "height": 900}, bypass_csp=True)
            page = ctx.new_page()
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: console_errors.append(str(e)))
            page.goto(server.url + "/", wait_until="domcontentloaded", timeout=20000)
            page.fill("#login-user", "admin")
            page.fill("#login-pass", "StrongPass123!")
            page.click("#login-form button[type=submit]")
            page.wait_for_function("document.getElementById('auth-overlay').hidden === true", timeout=10000)
            page.wait_for_timeout(800)
            badge = page.evaluate("document.getElementById('btn-certs')?.textContent")
            rep.check("顶栏证书徽标告警", "⚠" in (badge or ""), "含 ⚠ 与数量", badge)
            t0 = time.perf_counter()
            page.click("#btn-certs")
            page.wait_for_function("document.getElementById('cert-overlay').hidden === false", timeout=5000)
            page.wait_for_function("document.querySelectorAll('#cert-list .cert-row').length >= 4", timeout=8000)
            open_ms = (time.perf_counter() - t0) * 1000
            badge_colors = page.evaluate("""
                [...document.querySelectorAll('#cert-list .cert-badge')].map(e => e.className)
            """)
            flash = page.evaluate("document.querySelectorAll('#cert-list .cert-row.cert-flash').length")
            rep.check("证书抽屉打开", open_ms <= 1500, "<=1500ms",
                      f"{open_ms:.0f}ms, rows={page.locator('#cert-list .cert-row').count()}")
            rep.check("分色徽标渲染", any("sev-ok" in c for c in badge_colors)
                      and any("sev-warn" in c for c in badge_colors)
                      and any("sev-critical" in c for c in badge_colors)
                      and any("sev-error" in c for c in badge_colors),
                      "ok/warn/critical/error 四色", str(badge_colors))
            rep.check("紧急/过期行闪烁", flash >= 1, ">=1", flash)

            # ---- 域名注册数据（RDAP 到期 + DNS 服务商）----
            domain_targets = ["good.local", "expired.local", "bad.local", f"127.0.0.1:{ok_server.port}"]
            client.req("PUT", "/api/certs", {"targets": domain_targets})

            def domains():
                return client.json("GET", "/api/certs")["domains"]

            deadline = time.time() + 30
            dmap = {}
            need = {"ok", "expired", "error", "not_applicable"}
            while time.time() < deadline:
                dmap = {d["host"]: d for d in domains()}
                if {d["severity"] for d in dmap.values()} >= need:
                    break
                time.sleep(0.5)
            rep.check("域名四态全部产出", len(dmap) == 4 and
                      {d["severity"] for d in dmap.values()} >= need,
                      "ok/expired/error/not_applicable", str({k: d["severity"] for k, d in dmap.items()}))
            good = dmap["good.local"]
            rep.check("域名到期与天数", good["severity"] == "ok" and good["days_left"] >= 399
                      and good["registrar"] == "Mock Registrar",
                      "ok 且 ≥399 天", f'{good["severity"]}, {good["days_left"]}天')
            rep.check("DNS 服务商识别（Cloudflare）",
                      good["dns_provider"] == "Cloudflare"
                      and "ns1.cloudflare.com" in good["nameservers"],
                      "Cloudflare + ns 列表",
                      f'{good["dns_provider"]}, ns={good["nameservers"]}')
            expired_d = dmap["expired.local"]
            rep.check("域名过期分级（红）", expired_d["severity"] == "expired" and expired_d["days_left"] < 0,
                      "expired 负天数", f'{expired_d["severity"]}, {expired_d["days_left"]}天')
            bad_d = dmap["bad.local"]
            rep.check("坏数据不编造", bad_d["severity"] == "error"
                      and bad_d["expiration"] is None and "未提供到期日期" in (bad_d["last_error"] or ""),
                      "error + 明确原因", f'{bad_d["severity"]}: {bad_d["last_error"]}')
            ip_entry = dmap["127.0.0.1"]
            rep.check("IP 目标不适用", ip_entry["severity"] == "not_applicable"
                      and ip_entry["source"] == "not_applicable",
                      "not_applicable（按 host 合成）", str(ip_entry["severity"]))

            # 可靠性核心：先写入好数据，再切回坏数据 → 已有数据不被污染
            rdap.responses["bad.local"] = rdap_body(future_iso, ["ns1.cloudflare.com"], "Real Registrar")
            client.req("POST", "/api/certs/check", {})
            deadline = time.time() + 20
            while time.time() < deadline:
                dmap = {d["host"]: d for d in domains()}
                if dmap["bad.local"]["severity"] == "ok":
                    break
                time.sleep(0.5)
            rep.check("成功数据可靠写入", dmap["bad.local"]["severity"] == "ok"
                      and dmap["bad.local"]["registrar"] == "Real Registrar",
                      "bad.local → ok", dmap["bad.local"]["severity"])
            rdap.responses["bad.local"] = rdap_body(None, [])
            client.req("POST", "/api/certs/check", {})
            deadline = time.time() + 20
            while time.time() < deadline:
                dmap = {d["host"]: d for d in domains()}
                if dmap["bad.local"].get("error_count", 0) >= 1:
                    break
                time.sleep(0.5)
            rep.check("失败不污染已有数据", dmap["bad.local"]["severity"] == "ok"
                      and dmap["bad.local"]["expiration"] is not None
                      and dmap["bad.local"]["error_count"] >= 1
                      and "未提供到期日期" in (dmap["bad.local"]["last_error"] or ""),
                      "好数据保持 + error_count/last_error 记录",
                      f'severity={dmap["bad.local"]["severity"]}, errors={dmap["bad.local"]["error_count"]}')

            # UI：域名信息块渲染（分色徽标 + DNS 服务商）
            page.reload()
            if page.evaluate("!document.getElementById('auth-overlay').hidden"):
                page.fill("#login-user", "admin")
                page.fill("#login-pass", "StrongPass123!")
                page.click("#login-form button[type=submit]")
                page.wait_for_function("document.getElementById('auth-overlay').hidden === true", timeout=10000)
            page.click("#btn-certs")
            page.wait_for_function("document.querySelectorAll('#cert-list .domain-block').length >= 4", timeout=15000)
            domain_badges = page.evaluate("""
                [...document.querySelectorAll('#cert-list .domain-block .cert-badge')].map(e => e.className + '|' + e.textContent)
            """)
            provider = page.evaluate("""
                [...document.querySelectorAll('#cert-list .domain-block')].some(b => b.textContent.includes('Cloudflare'))
            """)
            flash_rows = page.evaluate("document.querySelectorAll('#cert-list .cert-flash').length")
            rep.check("UI 域名分色与 DNS 服务商", len(domain_badges) >= 4
                      and any("域名 正常" in b for b in domain_badges)
                      and any("域名 已过期" in b for b in domain_badges)
                      and provider, "域名徽标分色 + Cloudflare 可见", str(domain_badges[:3]))
            rep.check("域名紧急行闪烁", flash_rows >= 1, ">=1", flash_rows)
            browser.close()
        rep.check("UI 零控制台错误", not console_errors, "0", console_errors[:3])
        del os.environ["LANWATCH_RDAP_BASE"]
        rep.metric("domains", domains())
        rep.metric("rdap_mock", rdap.responses)
        rep.metric("summary", summary)
    finally:
        for s in (ok_server, warn_server, crit_server):
            if s:
                s.close()
        if "rdap" in dir():
            rdap.close()
        os.environ.pop("LANWATCH_RDAP_BASE", None)
        if server:
            server.stop()
    return rep

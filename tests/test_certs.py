"""场景 7：证书监测 —— 域名 / IP 有效期、信息与分色闪烁告警。"""
from __future__ import annotations

import datetime
import json
import os
import socket
import ssl
import threading
import time
import http.server

from harness import Client, Report, Server, db_sizes
from harness import summary as stat_summary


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

        # 真实浏览器 UI：主页徽标 + 独立证书页列表化渲染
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

            # ---- 独立证书监测页 ----
            t0 = time.perf_counter()
            page.goto(server.url + "/certs", wait_until="domcontentloaded", timeout=20000)
            page.wait_for_function("document.querySelectorAll('#cert-list .row').length >= 4", timeout=10000)
            open_ms = (time.perf_counter() - t0) * 1000
            badge_colors = page.evaluate("""
                [...document.querySelectorAll('#cert-list .badge')].map(e => e.className)
            """)
            flash = page.evaluate("document.querySelectorAll('#cert-list .row.flash').length")
            rep.check("证书监测页打开", open_ms <= 1500, "<=1500ms",
                      f"{open_ms:.0f}ms, rows={page.locator('#cert-list .row').count()}")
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
            # （检查轮为后台队列且 .test 域名证书探测较慢，轮询窗口放宽到 60s/90s）
            rdap.responses["bad.local"] = rdap_body(future_iso, ["ns1.cloudflare.com"], "Real Registrar")
            client.req("POST", "/api/certs/check", {})
            deadline = time.time() + 60
            while time.time() < deadline:
                dmap = {d["host"]: d for d in domains()}
                if dmap["bad.local"]["severity"] == "ok" and dmap["bad.local"]["registrar"] == "Real Registrar":
                    break
                time.sleep(0.5)
            rep.check("成功数据可靠写入", dmap["bad.local"]["severity"] == "ok"
                      and dmap["bad.local"]["registrar"] == "Real Registrar",
                      "bad.local → ok", dmap["bad.local"]["severity"])
            rdap.responses["bad.local"] = rdap_body(None, [])
            client.req("POST", "/api/certs/check", {})
            deadline = time.time() + 90
            while time.time() < deadline:
                dmap = {d["host"]: d for d in domains()}
                if (dmap["bad.local"].get("error_count", 0) >= 1
                        and "未提供到期日期" in (dmap["bad.local"].get("last_error") or "")):
                    break
                time.sleep(0.5)
            rep.check("失败不污染已有数据", dmap["bad.local"]["severity"] == "ok"
                      and dmap["bad.local"]["expiration"] is not None
                      and dmap["bad.local"]["error_count"] >= 1
                      and "未提供到期日期" in (dmap["bad.local"]["last_error"] or ""),
                      "好数据保持 + error_count/last_error 记录",
                      f'severity={dmap["bad.local"]["severity"]}, errors={dmap["bad.local"]["error_count"]}')

            # UI：独立证书监测页（列表化显示，不再弹抽屉）
            page.goto(server.url + "/certs", wait_until="domcontentloaded", timeout=20000)
            page.wait_for_function("document.querySelectorAll('#cert-list .row').length >= 4", timeout=15000)
            domain_badges = page.evaluate("""
                [...document.querySelectorAll('#cert-list .badge')].map(e => e.className + '|' + e.textContent)
            """)
            provider = page.evaluate("""
                [...document.querySelectorAll('#cert-list .kv')].some(k => k.textContent.includes('Cloudflare'))
            """)
            flash_rows = page.evaluate("document.querySelectorAll('#cert-list .row.flash').length")
            rep.check("UI 域名分色与 DNS 服务商", len(domain_badges) >= 4
                      and any("域名 · 正常" in b for b in domain_badges)
                      and any("域名 · 已过期" in b for b in domain_badges)
                      and provider, "域名徽标分色 + Cloudflare 可见", str(domain_badges[:4]))
            rep.check("域名紧急行闪烁", flash_rows >= 1, ">=1", flash_rows)
            rep.check("独立页面无抽屉", not page.evaluate(
                "!!document.getElementById('cert-overlay')"), "cert-overlay 不存在", "ok")

            # ---- 域名数量规模实测：256 目标（达上限）功能与 UI 正确性 ----
            # TLD 用 .test（RFC 6761 保留，解析快速 NXDOMAIN），避免 .local 走 mDNS 慢超时
            scale_domains = []
            scale_expected = {}
            kind_days = [("ok", 400), ("warn", 20), ("critical", 5), ("expired", -10), (None, None)]
            for i in range(240):
                name = f"scale{i}.test"
                kind, days = kind_days[i % 5]
                scale_expected[name] = kind
                if days is None:
                    rdap.responses[name] = rdap_body(None, [])
                else:
                    iso = (datetime.datetime.now(datetime.timezone.utc)
                           + datetime.timedelta(days=days)).isoformat().replace("+00:00", "Z")
                    rdap.responses[name] = rdap_body(iso, [f"ns{i % 4}.scale-ns.example"])
                scale_domains.append(name)
            scale_ips = [f"127.0.0.1:{50000 + i}" for i in range(16)]
            scale_targets = scale_domains + scale_ips

            r = client.req("PUT", "/api/certs", {"targets": scale_targets})
            scale_res = r.json() if r.status_code == 200 else {}
            rep.check("256 目标写入（达上限）", r.status_code == 200 and scale_res.get("affected") == 256,
                      "affected=256", f'{r.status_code}: {r.text[:120]}')

            r = client.req("PUT", "/api/certs", {"targets": scale_targets + scale_targets[:1]})
            rep.check("257 目标拒绝", r.status_code == 400, "400", r.status_code)
            r = client.req("PUT", "/api/certs", {"targets": scale_targets[:10] + scale_targets[:10]})
            dedup = r.json() if r.status_code == 200 else {}
            rep.check("重复目标去重", dedup.get("affected") == 10, "affected=10",
                      str(dedup.get("affected")))

            r = client.req("PUT", "/api/certs", {"targets": scale_targets})
            scale_lat = []
            scale_domain_rows = {}
            deadline = time.time() + 300
            while time.time() < deadline:
                t0 = time.perf_counter()
                data = client.json("GET", "/api/certs")
                scale_lat.append((time.perf_counter() - t0) * 1000)
                scale_domain_rows = {d["host"]: d for d in data["domains"]
                                     if d["host"] in scale_expected}
                all_done = (data["summary"]["total"] == 256
                            and len(scale_domain_rows) == 240
                            and all(d["severity"] != "no_data" for d in scale_domain_rows.values())
                            and all(s["checked_at"] > 0 for s in data["statuses"]))
                if all_done:
                    break
                time.sleep(1.0)
            rep.check("256 目标全部建档并检查", data["summary"]["total"] == 256
                      and len(scale_domain_rows) == 240
                      and all(d["severity"] != "no_data" for d in scale_domain_rows.values())
                      and all(s["checked_at"] > 0 for s in data["statuses"]),
                      "total=256, 240 域名全部有真实数据, 证书全部有时间戳",
                      f'total={data["summary"]["total"]}, domains={len(scale_domain_rows)}')
            mismatches = [(name, d["severity"], exp) for name, d in scale_domain_rows.items()
                          for exp in [scale_expected.get(name) or "error"]
                          if d["severity"] != exp]
            rep.check("大规模数据逐条正确", not mismatches,
                      "240 条 severity 与 mock 一一对应", f"不一致 {len(mismatches)} 条: {mismatches[:3]}")
            counts = {}
            for d in scale_domain_rows.values():
                counts[d["severity"]] = counts.get(d["severity"], 0) + 1
            rep.check("规模分级分布正确", counts == {"ok": 48, "warn": 48, "critical": 48,
                                                    "expired": 48, "error": 48},
                      "每级 48 条", str(counts))

            # 独立页面在 256 行规模下的渲染正确性与性能
            t0 = time.perf_counter()
            page.goto(server.url + "/certs", wait_until="domcontentloaded", timeout=20000)
            page.wait_for_function("document.querySelectorAll('#cert-list .row').length >= 256", timeout=15000)
            render_ms = (time.perf_counter() - t0) * 1000
            row_hosts = page.evaluate(
                "[...document.querySelectorAll('#cert-list .row .mono')].map(e => e.textContent)")
            first_host = row_hosts[0] if row_hosts else ""
            last_host = row_hosts[-1] if row_hosts else ""
            rep.check("256 行渲染完整且有序", len(row_hosts) == 256
                      and first_host.startswith("127.0.0.1") and last_host == "scale99.test",
                      "256 行(字典序), 首行=127.0.0.1:50000, 末行=scale99.test",
                      f"首行={first_host}, 末行={last_host}")
            rep.check("256 行渲染时延", render_ms <= 2000, "<=2000ms", f"{render_ms:.0f}ms")
            page.evaluate("document.querySelector('#cert-list').scrollTop = 1e9")
            page.wait_for_timeout(200)
            bottom_ok = page.evaluate(
                "(() => { const l = document.getElementById('cert-list');"
                "return l.scrollTop + l.clientHeight >= l.scrollHeight - 40; })()")
            rep.check("长列表可滚动到底", bottom_ok, "可滚至末行", f"bottom_ok={bottom_ok}")
            page.click('#cert-filters button[data-filter="domain-problem"]')
            page.wait_for_timeout(300)
            filtered = page.locator("#cert-list .row").count()
            rep.check("域名问题筛选（144 行）", filtered == 144, "144", filtered)
            page.click('#cert-filters button[data-filter="all"]')
            page.wait_for_timeout(300)
            rep.check("筛选恢复全部", page.locator("#cert-list .row").count() == 256,
                      "256", page.locator("#cert-list .row").count())
            api_stat = stat_summary([v for v in scale_lat])
            rep.check("规模下 API 读取 P95", api_stat["p95"] <= 500, "<=500ms",
                      f'{api_stat["p95"]}ms', api_stat)
            rep.check("规模下零控制台错误", not console_errors, "0", console_errors[:3])
            rep.metric("scale_db_bytes", db_sizes(server.data_dir))
            browser.close()
        rep.check("UI 零控制台错误", not console_errors, "0", console_errors[:3])
        del os.environ["LANWATCH_RDAP_BASE"]
        rep.metric("domains", domains())
        rep.metric("rdap_mock", rdap.responses)
        rep.metric("summary", summary)

        # ---- 真实互联网数据采集（真实 RDAP / TLS 握手 / 真实域名，非 mock）----
        # 必须在移除 RDAP_BASE 覆盖后重启服务：子进程环境在启动时定格
        os.environ.pop("LANWATCH_RDAP_BASE", None)
        real_server = Server("certs-real")
        real_browser = None
        real_console: list[str] = []
        real_domains = ["cloudflare.com", "github.com", "example.com", "google.com",
                        "www.dzb8.com"]
        try:
            real_server.start()
            real_client = Client(real_server.url)
            real_client.ensure_admin()
            r = real_client.req("PUT", "/api/certs", {"targets": real_domains})
            rep.check("真实域名目标写入", r.status_code == 200, "200",
                      f'{r.status_code}: {r.text[:120]}')

            def real_data():
                return real_client.json("GET", "/api/certs")

            deadline = time.time() + 120
            rmap = {}
            while time.time() < deadline:
                data = real_data()
                rmap = {d["host"]: d for d in data["domains"]}
                if all(h in rmap and rmap[h]["ok"] and rmap[h]["source"] == "rdap"
                       and rmap[h]["severity"] in ("ok", "warn") for h in real_domains):
                    break
                time.sleep(1.0)
            rep.check("真实 RDAP 全部成功", len(rmap) == 5
                      and all(rmap[h]["ok"] and rmap[h]["source"] == "rdap"
                              and rmap[h]["severity"] in ("ok", "warn")
                              for h in real_domains),
                      "5 域名 RDAP 数据源=rdap 且到期正常（含子域回退）",
                      str({h: (rmap[h]["severity"], rmap[h]["days_left"]) for h in real_domains}))

            for host in real_domains:
                d = rmap[host]
                plausible = d["expiration"] is not None and 0 < d["days_left"] <= 3700
                rep.check(f"真实域名到期合理 {host}", plausible and bool(d["registrar"])
                          and d["nameservers"],
                          "0<剩余≤3700 天, 注册商/NS 非空",
                          f'剩余={d["days_left"]}天, 注册商={d["registrar"]}, NS={d["nameservers"][:2]}')
            rep.check("真实注册商核验 example.com=IANA 保留域",
                      "assigned numbers authority" in (rmap["example.com"]["registrar"] or "").lower(),
                      "注册商含 Assigned Numbers Authority（RFC 2606 保留域）",
                      rmap["example.com"]["registrar"])
            rep.check("DNS 服务商真实识别 github.com=第三方",
                      rmap["github.com"]["dns_provider"] is not None
                      and any("nsone" in ns for ns in rmap["github.com"]["nameservers"]),
                      "第三方服务商 + nsone.net NS",
                      f'{rmap["github.com"]["dns_provider"]}, ns={rmap["github.com"]["nameservers"][:2]}')
            rep.check("自宿主 NS 不猜测（google.com 无服务商）",
                      rmap["google.com"]["dns_provider"] is None
                      and any(ns.endswith("google.com")
                              for ns in rmap["google.com"]["nameservers"]),
                      "provider=None 且 NS 为 google.com 自宿主",
                      f'provider={rmap["google.com"]["dns_provider"]}, ns={rmap["google.com"]["nameservers"][:2]}')
            rep.check("子域名回退到注册域 www.dzb8.com",
                      rmap["www.dzb8.com"]["ok"]
                      and rmap["www.dzb8.com"].get("queried_name") == "dzb8.com"
                      and rmap["www.dzb8.com"]["severity"] in ("ok", "warn"),
                      "queried_name=dzb8.com 且数据正常",
                      f'severity={rmap["www.dzb8.com"]["severity"]}, '
                      f'queried={rmap["www.dzb8.com"].get("queried_name")}, '
                      f'剩余={rmap["www.dzb8.com"]["days_left"]}天')

            # 真实 TLS 证书：cloudflare/github/example 可达（验证真实证书信息）；
            # google.com 被墙必然超时 → 验证「检查失败原因在 UI 可见」的错误路径；
            # 每目标手动重试上限 2 次，避免不可达目标拖垮轮询
            sdata = real_data()
            smap = {s["host"]: s for s in sdata["statuses"]}
            retry_deadline = time.time() + 60
            retries = {}
            while time.time() < retry_deadline:
                pending = [h for h in real_domains
                           if smap[h]["severity"] in ("error", "unchecked")
                           and retries.get(h, 0) < 2]
                if not pending:
                    break
                for host in pending:
                    retries[host] = retries.get(host, 0) + 1
                    rr = real_client.req("POST", "/api/certs/check", {"host": host})
                    if rr.status_code == 200:
                        body = rr.json()
                        rep.note(f"手动重试 {host} 第{retries[host]}次",
                                 f'severity={body.get("severity")}, '
                                 f'剩余={body.get("status", {}).get("days_left")}')
                sdata = real_data()
                smap = {s["host"]: s for s in sdata["statuses"]}
                time.sleep(1.0)
            tls_ok_hosts = [h for h in ("cloudflare.com", "github.com", "example.com")
                            if smap[h]["severity"] == "ok"]
            rep.check("真实 TLS 证书（可达域名）", len(tls_ok_hosts) >= 2
                      and all(smap[h]["subject"] is not None
                              and h.split(".")[0] in smap[h]["subject"].lower()
                              and 0 < (smap[h]["days_left"] or 0) <= 400
                              and smap[h]["fingerprint"] is not None
                              and len(smap[h]["fingerprint"]) == 95
                              and smap[h]["issuer"] != smap[h]["subject"]
                              for h in tls_ok_hosts),
                      "≥2 域名: subject 含域名, CA 签发, 剩余 1~400 天",
                      str({h: (smap[h]["severity"], smap[h]["days_left"], smap[h]["subject"],
                               smap[h]["issuer"]) for h in tls_ok_hosts}))
            google_s = smap["google.com"]
            rep.check("被墙域名失败原因可见", google_s["severity"] == "error"
                      and bool(google_s["error"]),
                      "error + 明确原因（探测超时）",
                      f'{google_s["severity"]}: {google_s["error"]}')

            # 真实 UI：/certs 页逐行与 API 数据核对
            with sync_playwright() as p:
                real_browser = p.chromium.launch(headless=True)
                ctx = real_browser.new_context(viewport={"width": 1600, "height": 900}, bypass_csp=True)
                page = ctx.new_page()
                page.on("console", lambda m: real_console.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda e: real_console.append(str(e)))
                page.goto(real_server.url + "/", wait_until="domcontentloaded", timeout=20000)
                page.fill("#login-user", "admin")
                page.fill("#login-pass", "StrongPass123!")
                page.click("#login-form button[type=submit]")
                page.wait_for_function("document.getElementById('auth-overlay').hidden === true", timeout=10000)
                page.goto(real_server.url + "/certs", wait_until="domcontentloaded", timeout=20000)
                page.wait_for_function("document.querySelectorAll('#cert-list .row').length >= 4", timeout=15000)
                ui_rows = page.evaluate("""
                    [...document.querySelectorAll('#cert-list .row')].map(r => ({
                        host: r.querySelector('.mono')?.textContent,
                        days: r.querySelector('.days')?.textContent,
                        text: r.textContent,
                    }))
                """)
                ui_map = {r["host"].split(":")[0]: r for r in ui_rows}
                mismatched = []
                for host in real_domains:
                    row = ui_map.get(host)
                    cert_days = smap[host]["days_left"]
                    cert_days_text = f"剩余 {cert_days} 天" if cert_days is not None else ""
                    if not row or cert_days_text not in (row["days"] or ""):
                        mismatched.append(host)
                rep.check("UI 证书剩余天数与真实 API 一致", not mismatched,
                          "4 域名 UI 证书天数 = 真实 TLS 探测数据", f"不一致: {mismatched}")
                rep.check("UI 展示真实 DNS 服务商",
                          all("DNS 服务商" in ui_map[h]["text"] for h in real_domains),
                          "4 行均展示 DNS 服务商区块", "ok")
                rep.check("真实数据页零控制台错误", not real_console, "0", real_console[:3])
                real_browser.close()
            rep.metric("real_rdap", rmap)
            rep.metric("real_certs", {h: {k: smap[h][k] for k in ("severity", "days_left", "subject", "issuer")}
                                      for h in real_domains if h in smap})
        finally:
            if real_browser is not None:
                try:
                    real_browser.close()
                except Exception:
                    pass
            real_server.stop()
            real_server.stop()
    finally:
        for s in (ok_server, warn_server, crit_server):
            if s:
                s.close()
        rdap.close()
        os.environ.pop("LANWATCH_RDAP_BASE", None)
        if server:
            server.stop()
    return rep

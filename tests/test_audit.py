"""场景 5：IP 规划状态、差异审计清单、同 MAC 冲突与批量处理（API + UI）。"""
from __future__ import annotations

import sqlite3
import time

from playwright.sync_api import sync_playwright

from harness import Client, Report, Server, summary
from test_probe import Fleet, pick_online
import ipaddress


def set_device_mac(db_path, ip: str, mac: str):
    conn = sqlite3.connect(db_path, timeout=10)
    conn.execute("UPDATE devices SET mac = ?1 WHERE ip = ?2", (mac, ip))
    conn.commit()
    conn.close()


def run_scenario(quick: bool = False) -> Report:
    rep = Report("planning_audit")
    fleet_port = __import__("harness").free_port()
    server = Server("audit", extra_args=["--no-icmp"])
    client: Client | None = None
    fleet: Fleet | None = None
    browser = None
    try:
        server.start()
        client = Client(server.url)
        client.ensure_admin()
        hosts = [str(ip) for ip in ipaddress.IPv4Network("127.0.0.0/24").hosts()]
        chosen = pick_online(hosts, 32)
        fleet = Fleet(chosen, fleet_port)
        fleet.start_ips(chosen)
        client.patch_config({
            "subnets": ["127.0.0.0/24"],
            "enable_icmp": False, "enable_tcp": True,
            "enable_arp": False, "enable_arp_probe": False,
            "enable_service_probe": False, "ports": [fleet_port],
            "scan_interval_secs": 6, "concurrency": 256,
            "tcp_timeout_ms": 220, "offline_threshold": 2,
        })
        ok, conv, snap = client.wait_until(
            lambda s: set(chosen).issubset({d["ip"] for d in s["devices"] if d["online"]}),
            timeout=45.0, interval=0.5)
        rep.check("审计前置探测收敛", ok, "32 台模拟在线全部检出", f"{conv}s")

        db_path = server.data_dir / "lan-watch.db"
        # 全部测试 IP 均取自实际在线集合（离线 IP 仅用于 planned_offline）
        online = sorted(chosen)
        offline_ip = next(ip for ip in hosts if ip not in set(online))
        ip_a, ip_b, ip_mismatch, ip_disabled, ip_reserved, ip_unplanned = online[:6]
        # 注入真实 MAC（模拟 ARP 补全），构造全局同 MAC 冲突
        set_device_mac(db_path, ip_a, "02:00:00:00:00:01")
        set_device_mac(db_path, ip_b, "02:00:00:00:00:01")
        set_device_mac(db_path, ip_mismatch, "02:00:00:00:00:21")
        # 静态规划与状态
        client.json("PUT", "/api/labels", {"ip": ip_mismatch, "mac": "AA:BB:CC:DD:EE:21",
                                           "note": "错绑终端", "status": "assigned"})
        client.json("PUT", "/api/labels", {"ip": ip_disabled, "note": "禁用设备", "status": "disabled"})
        client.json("PUT", "/api/labels", {"ip": ip_reserved, "note": "保留设备", "status": "reserved"})
        client.json("PUT", "/api/labels", {"ip": offline_ip, "note": "计划设备", "status": "assigned"})
        client.req("GET", "/api/scan")

        api_lat = []
        def audit_data():
            client.req("GET", "/api/audit")
            api_lat.append(client.latencies[-1])
            return client.json("GET", "/api/audit")

        need_kinds = ("mac_conflict", "mac_mismatch", "disabled_online",
                      "reserved_online", "planned_offline", "unplanned_online")
        t0 = time.perf_counter()
        audit = audit_data()
        while time.perf_counter() - t0 < 25.0 and not all(
            any(i["kind"] == k for i in audit["items"]) for k in need_kinds
        ):
            time.sleep(0.5)
            audit = audit_data()
        ok_a = all(any(i["kind"] == k for i in audit["items"]) for k in need_kinds)
        kinds = {}
        for i in audit["items"]:
            kinds[i["kind"]] = kinds.get(i["kind"], 0) + 1
        rep.check("审计覆盖六类差异", ok_a, "六类差异全部出现", str(kinds), audit["summary"])
        rep.check("全局同 MAC 冲突检出", kinds.get("mac_conflict", 0) == 2,
                  "冲突双方各 1 条", kinds.get("mac_conflict", 0))
        rep.check("审计响应 P95", summary(api_lat)["p95"] <= 500, "<=500ms",
                  f'{summary(api_lat)["p95"]}ms')

        snap = client.snapshot()
        by_ip = {d["ip"]: d for d in snap["devices"]}
        for ip in (ip_a, ip_b, ip_mismatch, ip_disabled, ip_reserved):
            rep.check(f"格子告警注入 {ip}", bool(by_ip.get(ip, {}).get("binding_warning")),
                      "binding_warning 非空", by_ip.get(ip, {}).get("binding_warning"))
        status_rows = {r["ip"]: r for r in client.json("GET", "/api/labels")["items"]}
        rep.check("备注接口返回规划状态", status_rows[ip_disabled]["status"] == "disabled"
                  and status_rows[ip_reserved]["status"] == "reserved",
                  "disabled / reserved",
                  f'{status_rows[ip_disabled]["status"]} / {status_rows[ip_reserved]["status"]}')

        # 批量处理闭环
        batch_lat = []
        def batch(action, ips, extra=None):
            t0 = time.perf_counter()
            body = {"action": action, "ips": ips}
            if extra:
                body.update(extra)
            r = client.req("POST", "/api/labels/batch", body)
            batch_lat.append((time.perf_counter() - t0) * 1000)
            if r.status_code != 200:
                raise RuntimeError(f"batch {action} -> {r.status_code}: {r.text[:200]}")
            return r.json()

        batch("adopt_mac", [ip_mismatch])
        a2 = audit_data()
        rep.check("按实测修正绑定后告警消除",
                  not any(i["ip"] == ip_mismatch and i["kind"] == "mac_mismatch" for i in a2["items"]),
                  f"mac_mismatch 不再包含 {ip_mismatch}", a2["summary"]["mac_mismatch"])
        batch("adopt_online", [ip_unplanned])
        rep.check("批量纳入规划", any(
            r["ip"] == ip_unplanned and r["status"] == "assigned"
            for r in client.json("GET", "/api/labels")["items"]),
            "新增 assigned 标签", "ok")
        batch("set_status", [ip_reserved], {"status": "assigned"})
        batch("delete", [ip_disabled])
        a3 = audit_data()
        rep.check("批量处理后违规在线消除",
                  not any(i["ip"] in (ip_disabled, ip_reserved)
                          and i["kind"] in ("disabled_online", "reserved_online")
                          for i in a3["items"]),
                  "禁用/保留在线差异消失", a3["summary"]["violation_online"])
        rep.check("批量接口 P95", summary(batch_lat)["p95"] <= 1500, "<=1500ms",
                  f'{summary(batch_lat)["p95"]}ms')
        r_bad = client.req("POST", "/api/labels/batch", {"action": "drop_database", "ips": ["127.0.0.1"]})
        rep.check("非法批量动作拒绝", r_bad.status_code == 400, "400", r_bad.status_code)

        # 真实浏览器 UI 验证
        console_errors = []
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1600, "height": 900}, bypass_csp=True)
            page = context.new_page()
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: console_errors.append(str(e)))
            page.goto(server.url + "/", wait_until="domcontentloaded", timeout=20000)
            page.fill("#login-user", "admin")
            page.fill("#login-pass", "StrongPass123!")
            page.click("#login-form button[type=submit]")
            page.wait_for_function("document.getElementById('auth-overlay').hidden === true", timeout=10000)
            page.wait_for_function("document.querySelectorAll('.slot').length >= 254", timeout=20000)

            t_open = time.perf_counter()
            page.click("#btn-audit")
            page.wait_for_function("document.getElementById('audit-overlay').hidden === false", timeout=5000)
            page.wait_for_function("document.querySelectorAll('#audit-list .audit-row').length > 0", timeout=8000)
            open_ms = (time.perf_counter() - t_open) * 1000
            ui_rows = page.locator("#audit-list .audit-row").count()
            ui_high = page.locator("#audit-summary .audit-chip.high b").first.text_content()
            rep.check("审计抽屉打开响应", open_ms <= 1000 and ui_rows >= 4,
                      "<=1000ms 且差异行>=4", f"{open_ms:.0f}ms, rows={ui_rows}, high={ui_high}")

            # 勾选并按实测修正绑定
            bad_row = page.locator(f'#audit-list input[data-ip="{ip_a}"]').first
            if bad_row.count():
                bad_row.check()
            else:
                page.locator('#audit-list input[type=checkbox]').first.check()
            page.click('#audit-batch button[data-batch="adopt_mac"]')
            page.wait_for_timeout(600)
            rep.check("UI 批量操作回执", "已处理" in (page.locator("#audit-msg").text_content() or ""),
                      "回执包含已处理", page.locator("#audit-msg").text_content())

            # 绑定不符格子闪烁样式
            flash = page.evaluate("document.querySelectorAll('.slot.binding-mismatch').length")
            rep.check("绑定不符格子闪烁样式", flash > 0, ">0", flash)

            # 关闭审计并打开规划抽屉，检查状态选择器与标签
            page.click("#audit-close")
            page.click("#btn-labels")
            page.wait_for_function("document.getElementById('labels-overlay').hidden === false", timeout=5000)
            has_status = page.locator("#labels-status").count() == 1
            plan_tags = page.evaluate("document.querySelectorAll('#labels-list .plan-tag').length")
            rep.check("规划抽屉状态表单与标签", has_status and plan_tags > 0,
                      "存在状态下拉与状态标签", f"select={has_status}, tags={plan_tags}")
            rep.check("UI 零控制台错误", not console_errors, "0", console_errors[:3])
            browser.close()
            browser = None
        rep.metric("audit_summary_after_batch", a3["summary"])
        rep.metric("api_latency_ms", summary(api_lat))
        rep.metric("batch_latency_ms", summary(batch_lat))
    finally:
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass
        if fleet:
            fleet.close()
        if server:
            server.stop()
    return rep

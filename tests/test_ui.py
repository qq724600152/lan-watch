"""场景 3：真实浏览器 UI 响应速度与交互可靠性（Playwright Chromium）。

在 /22（1022 槽位）满网格规模下，测量主页 `/` 与上屏看板 `/wall` 的
首屏、网格就绪、KPI 一致性、WebSocket 首帧、横竖屏适配、弹窗交互与错误日志。
"""
from __future__ import annotations

import time

from playwright.sync_api import sync_playwright

from harness import Client, Report, Server, summary


def run_scenario(quick: bool = False) -> Report:
    rep = Report("ui_responsiveness")
    server = Server("ui", extra_args=["--no-icmp"])
    client: Client | None = None
    browser = None
    try:
        server.start()
        client = Client(server.url)
        client.ensure_admin()
        client.patch_config({
            "subnets": ["127.0.0.0/22"],
            "enable_icmp": False,
            "enable_tcp": True,
            "enable_arp": False,
            "enable_arp_probe": False,
            "enable_service_probe": False,
            "ports": [server.port],
            "scan_interval_secs": 6,
            "concurrency": 256,
            "tcp_timeout_ms": 220,
            "trend_hours": 72,
        })
        ok, conv, snap = client.wait_until(lambda s: len(s.get("devices", [])) > 0, timeout=30)
        expected_slots = sum(len(d["slots"]) for d in snap.get("domains", []))
        rep.check("UI 测试前置快照", ok and expected_slots == 1022, "1022 槽位", f"{expected_slots}, 收敛={conv}s")

        console_errors: list[str] = []
        page_errors: list[str] = []
        metrics: dict = {}
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            # 仅为安装 PerformanceObserver / wait_for_function 测量钩子而绕过 CSP；
            # CSP 实际生效性由 system 场景独立断言。
            context = browser.new_context(viewport={"width": 1920, "height": 1080}, bypass_csp=True)
            page = context.new_page()
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: page_errors.append(str(e)))

            # 主页：导航 -> 登录 -> 1022 格就绪
            t0 = time.perf_counter()
            page.goto(server.url + "/", wait_until="domcontentloaded", timeout=20000)
            dom_ms = (time.perf_counter() - t0) * 1000
            page.fill("#login-user", "admin")
            page.fill("#login-pass", "StrongPass123!")
            t_login = time.perf_counter()
            page.click("#login-form button[type=submit]")
            page.wait_for_function("document.getElementById('auth-overlay').hidden === true", timeout=10000)
            login_ms = (time.perf_counter() - t_login) * 1000
            t_grid = time.perf_counter()
            page.wait_for_function("document.querySelectorAll('.slot').length >= 1022", timeout=20000)
            grid_ms = (time.perf_counter() - t_grid) * 1000
            total_ready_ms = (time.perf_counter() - t0) * 1000
            perf = page.evaluate("""() => {
                const nav = performance.getEntriesByType('navigation')[0] || {};
                const res = performance.getEntriesByType('resource').map(r => ({
                    name: r.name.split('/').pop(), ms: Math.round(r.duration), size: r.transferSize
                }));
                return {dom_content_loaded: Math.round(nav.domContentLoadedEventEnd || 0),
                        load: Math.round(nav.loadEventEnd || 0), resources: res};
            }""")
            kpi = page.evaluate("""() => ({
                online: document.getElementById('kpi-online')?.textContent,
                total: document.getElementById('kpi-total')?.textContent,
                targets: document.getElementById('kpi-targets')?.textContent,
                rate: document.getElementById('kpi-rate')?.textContent,
                slots: document.querySelectorAll('.slot').length,
                overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
            })""")
            rep.check("主页 DOM 就绪", dom_ms <= 2500, "<=2500ms", f"{dom_ms:.0f}ms")
            rep.check("主页登录响应", login_ms <= 2000, "<=2000ms", f"{login_ms:.0f}ms")
            rep.check("主页 1022 格渲染", grid_ms <= 3000 and kpi["slots"] >= 1022,
                      "<=3000ms 且格数=1022", f"{grid_ms:.0f}ms, slots={kpi['slots']}")
            rep.check("主页首屏总就绪", total_ready_ms <= 6000, "<=6000ms", f"{total_ready_ms:.0f}ms")
            rep.check("主页无横向溢出", kpi["overflow"] <= 2, "<=2px", f'{kpi["overflow"]}px')
            rep.check("主页 KPI 与快照一致", str(kpi["targets"]) == "1022", "1022",
                      f'targets={kpi["targets"]}, online={kpi["online"]}, rate={kpi["rate"]}')
            metrics["home"] = {"dom_ms": round(dom_ms), "login_ms": round(login_ms),
                               "grid_ms": round(grid_ms), "total_ready_ms": round(total_ready_ms),
                               "perf": perf, "kpi": kpi}

            browser_cookies = "; ".join(f"{c['name']}={c['value']}" for c in context.cookies())

            # 设置抽屉：未保存关闭确认 + 保存并关闭一步完成
            t_cfg = time.perf_counter()
            page.click("#btn-config")
            page.wait_for_function("document.getElementById('config-overlay').hidden === false", timeout=5000)
            page.fill('#config-form input[name="scan_interval_secs"]', "12")
            cfg_open_ms = (time.perf_counter() - t_cfg) * 1000
            dialogs = []
            def on_dialog(d):
                dialogs.append(d.message)
                d.accept()
            page.on("dialog", on_dialog)
            page.keyboard.press("Escape")
            page.wait_for_timeout(150)
            rep.check("设置未保存确认弹窗", bool(dialogs) and "未保存" in dialogs[0],
                      "出现未保存确认", dialogs[:1])
            page.remove_listener("dialog", on_dialog)
            page.on("dialog", lambda d: d.accept())
            # 拒绝放弃后确认弹窗已关闭设置抽屉；重新打开并直接「保存并关闭」
            page.click("#btn-config")
            page.wait_for_function("document.getElementById('config-overlay').hidden === false", timeout=5000)
            page.fill('#config-form input[name="scan_interval_secs"]', "12")
            t_save = time.perf_counter()
            page.click("#config-form button[type=submit]")
            page.wait_for_function("document.getElementById('config-overlay').hidden === true", timeout=10000)
            save_ms = (time.perf_counter() - t_save) * 1000
            rep.check("设置保存并关闭响应", save_ms <= 3000, "<=3000ms", f"{save_ms:.0f}ms")
            metrics["config"] = {"open_ms": round(cfg_open_ms), "save_and_close_ms": round(save_ms)}

            # 备注抽屉 + 绑定不符闪烁：写入与实际 MAC 不符的绑定
            snap_now = client.snapshot()
            dev = next((d for d in snap_now["devices"] if d.get("observed_mac")), None)
            if dev:
                wrong_mac = "AA:BB:CC:DD:EE:FF" if dev["observed_mac"] != "AA:BB:CC:DD:EE:FF" else "11:22:33:44:55:66"
                client.json("PUT", "/api/labels", {"ip": dev["ip"], "mac": wrong_mac, "note": "测试绑定"})
                ok_warn, _, sw = client.wait_until(
                    lambda s: any(x["ip"] == dev["ip"] and x.get("binding_warning") for x in s["devices"]),
                    timeout=20)
                rep.check("绑定不符告警传播", ok_warn, "devices.binding_warning 非空",
                          str(next((x.get("binding_warning") for x in sw["devices"] if x["ip"] == dev["ip"]), None)))
            # /wall 看板：KPI + 1022 格 + 横竖屏适配
            t_wall = time.perf_counter()
            page.goto(server.url + "/wall", wait_until="domcontentloaded", timeout=20000)
            page.wait_for_function("document.querySelectorAll('.wall-slot').length >= 1022", timeout=20000)
            wall_ms = (time.perf_counter() - t_wall) * 1000
            wall_kpi = page.evaluate("""() => ({
                online: document.getElementById('w-online')?.textContent,
                total: document.getElementById('w-total')?.textContent,
                rate: document.getElementById('w-rate')?.textContent,
                slots: document.querySelectorAll('.wall-slot').length,
                overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
                overflowY: document.documentElement.scrollHeight - document.documentElement.clientHeight,
            })""")
            rep.check("看板 1022 格就绪", wall_ms <= 3500 and wall_kpi["slots"] >= 1022,
                      "<=3500ms 且格数=1022", f"{wall_ms:.0f}ms, slots={wall_kpi['slots']}")
            rep.check("看板核心 KPI 渲染", wall_kpi["total"] not in (None, "--", ""),
                      "已发现设备有值", str(wall_kpi))
            rep.check("看板无横向溢出", wall_kpi["overflow"] <= 2, "<=2px", f'{wall_kpi["overflow"]}px')
            metrics["wall"] = {"ready_ms": round(wall_ms), "kpi": wall_kpi}

            # 竖屏 1080x1920 与横屏 1366x768 适配
            for label, w, h in [("竖屏", 1080, 1920), ("横屏低高度", 1366, 768)]:
                page.set_viewport_size({"width": w, "height": h})
                page.wait_for_timeout(300)
                box = page.evaluate("""() => ({
                    overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,
                    slots: document.querySelectorAll('.wall-slot').length,
                    cellW: Math.round(document.querySelector('.wall-slot')?.getBoundingClientRect().width || 0),
                    cellH: Math.round(document.querySelector('.wall-slot')?.getBoundingClientRect().height || 0),
                    visible: [...document.querySelectorAll('.wall-slot')].filter(e => {
                        const r = e.getBoundingClientRect(); return r.width>0 && r.height>0; }).length,
                })""")
                rep.check(f"看板{label}适配", box["overflowX"] <= 2 and box["cellW"] >= 16 and box["visible"] >= 1022,
                          "无横向溢出/格子可见", str(box))
                metrics[f"viewport_{label}"] = box

            rep.check("浏览器控制台零错误", not console_errors and not page_errors,
                      "0 errors", f"console={console_errors[:3]}, page={page_errors[:3]}")
            metrics["console_errors"] = console_errors
            metrics["page_errors"] = page_errors
            rep.metric("details", metrics)
            browser.close()
            browser = None

        # WebSocket 首帧时延（放在 Playwright 事件循环之外，避免嵌套 asyncio.run）
        import asyncio
        import websockets

        async def ws_first_frame():
            t = time.perf_counter()
            async with websockets.connect(
                f"ws://127.0.0.1:{server.port}/ws",
                additional_headers={"Cookie": browser_cookies, "Origin": server.url},
                max_size=4 * 1024 * 1024,
            ) as ws:
                data = await asyncio.wait_for(ws.recv(), timeout=10)
                return (time.perf_counter() - t) * 1000, len(data)

        ws_ms, ws_bytes = asyncio.run(ws_first_frame())
        rep.check("WebSocket 首帧时延", ws_ms <= 3000, "<=3000ms", f"{ws_ms:.0f}ms ({ws_bytes/1024:.1f}KiB)")
        metrics["ws_first_frame_ms"] = round(ws_ms)
        metrics["ws_first_frame_bytes"] = ws_bytes
        rep.metric("details", metrics)
    finally:
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass
        if server:
            server.stop()
    return rep

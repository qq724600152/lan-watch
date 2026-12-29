"""场景 4：系统整体可靠性与安全防黑回归。

覆盖首装引导令牌、认证与会话、CSRF、请求体/WS 上限、单实例锁、
并发 API 负载与短时稳定性浸泡（RSS/句柄/库体积无单调泄露）。
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import time

import requests
import websockets

from harness import Client, Report, Server, db_sizes, summary


def run_scenario(quick: bool = False) -> Report:
    rep = Report("system_reliability")
    base_dir = __import__("harness").fresh_dir("system-primary")
    server = Server("system", listen="0.0.0.0", data_dir=base_dir)
    client: Client | None = None
    try:
        server.start()
        client = Client(server.url)

        # 首装引导令牌
        st = client.auth_status()
        token_file = base_dir / "lan-watch-auth.setup.token"
        token = token_file.read_text(encoding="utf-8").strip() if token_file.exists() else ""
        rep.check("对外监听首装令牌要求", st.get("needs_setup") and st.get("setup_token_required") and len(token) == 64,
                  "needs_setup & token_required & 64hex",
                  f'needs_setup={st.get("needs_setup")}, token_required={st.get("setup_token_required")}, token_len={len(token)}')
        r0 = client.req("POST", "/api/setup", {"username": "attacker", "password": "StrongPass123!"}, auth=False)
        rep.check("无令牌抢注被拒", r0.status_code == 401, "401", r0.status_code)
        r1 = client.req("POST", "/api/setup", {"username": "attacker", "password": "StrongPass123!",
                                               "setup_token": "0" * 64}, auth=False)
        rep.check("错误令牌抢注被拒", r1.status_code == 401, "401", r1.status_code)
        client.setup(token)
        rep.check("正确令牌首装成功", not token_file.exists() and client.auth_status()["authenticated"],
                  "令牌失效且已登录", f"token_exists={token_file.exists()}")

        # 安全响应头
        r = requests.get(server.url + "/", timeout=5)
        csp = r.headers.get("content-security-policy", "")
        rep.check("CSP 纵深防御", "default-src 'self'" in csp and "script-src 'self'" in csp
                  and "frame-ancestors 'none'" in csp, "严格 CSP", csp)
        rep.check("未鉴权 API 拒绝", requests.get(server.url + "/api/snapshot", timeout=5).status_code == 401,
                  "401", requests.get(server.url + "/api/snapshot", timeout=5).status_code)
        r_csrf = client.req("GET", "/api/scan",
                            extra_headers={"User-Agent": "Mozilla/5.0", "Sec-Fetch-Site": "cross-site"})
        rep.check("跨站 CSRF 拒绝", r_csrf.status_code == 403, "403", r_csrf.status_code)
        r_body = client.req("PUT", "/api/labels", {"ip": "127.0.0.1", "note": "x" * 70_000})
        rep.check("超大请求体拒绝", r_body.status_code in (413, 400), "413/400", r_body.status_code)
        r_arr = client.req("PUT", "/api/config", {"subnets": ["10.0.0.0/24"] * 129})
        rep.check("超大配置数组拒绝", r_arr.status_code == 400, "400", r_arr.status_code)

        # WS 帧上限
        import asyncio
        cookie = "; ".join(f"{c.name}={c.value}" for c in client.session.cookies)
        async def ws_big_frame():
            async with websockets.connect(f"ws://127.0.0.1:{server.port}/ws",
                                          additional_headers={"Cookie": cookie, "Origin": server.url}) as ws:
                await ws.recv()
                try:
                    await ws.send("A" * 300_000)
                    await asyncio.wait_for(ws.recv(), timeout=3)
                    return "accepted"
                except Exception:
                    return "rejected"
        ws_result = asyncio.run(ws_big_frame())
        rep.check("WS 超大帧拒绝", ws_result == "rejected", "rejected", ws_result)

        # 单实例锁
        dup = Server("system-dup", listen="127.0.0.1", data_dir=base_dir,
                     port=__import__("harness").free_port())
        dup_ok = False
        try:
            dup.start(timeout=6)
            dup_ok = True
        except RuntimeError as err:
            rep.check("单实例锁生效", "已被另一个" in str(err) or "占用" in str(err),
                      "拒绝第二实例", str(err)[:120])
        finally:
            dup.stop()
        if dup_ok:
            rep.check("单实例锁生效", False, "拒绝第二实例", "第二实例竟启动成功")

        # 并发 API 负载
        client.patch_config({"subnets": ["127.0.0.0/22"], "enable_icmp": False, "enable_tcp": True,
                             "enable_arp": False, "enable_arp_probe": False, "enable_service_probe": False,
                             "ports": [server.port], "scan_interval_secs": 6, "concurrency": 256})
        def worker(i: int):
            c = Client(server.url)
            c.ensure_admin()
            paths = ["/api/snapshot", "/api/devices", "/api/events?limit=200&hours=24",
                     "/api/occupancy?minutes=1440", "/api/access?minutes=1440"]
            out = []
            for p in paths:
                r = c.req("GET", p)
                out.append((p, r.status_code, c.latencies[-1]))
            return out
        results = []
        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            for chunk in pool.map(worker, range(12)):
                results.extend(chunk)
        elapsed = time.perf_counter() - t0
        codes = [r[1] for r in results]
        err_rate = sum(1 for c in codes if c >= 400) / len(codes)
        lat = summary([r[2] for r in results])
        rep.check("并发负载零错误", err_rate == 0, "0%", f"{err_rate*100:.2f}% ({len(results)} req / {elapsed:.1f}s)", lat)
        rep.check("并发负载 P95", lat["p95"] <= 2500, "<=2500ms", f'{lat["p95"]}ms')

        # 重启会话保持与退出结算
        st_cookie = client.session.cookies.get("lw_session")
        client.req("POST", "/api/logout", {})
        client.login()
        token_after_login = client.session.cookies.get("lw_session")
        proc_before = server.process_metrics()
        server.stop()
        server.start()
        client.session.cookies.set("lw_session", token_after_login, domain="127.0.0.1", path="/")
        rep.check("重启后会话仍有效", client.auth_status().get("authenticated"), "authenticated",
                  f'{client.auth_status()}')
        rep.note("重启前进程指标", str(proc_before), proc_before)

        # 短时稳定性浸泡：持续 /22 扫描并周期采样 RSS/句柄/库体积
        soak_s = 30 if quick else 120
        samples = []
        t_start = time.perf_counter()
        while time.perf_counter() - t_start < soak_s:
            pm = server.process_metrics()
            sz = db_sizes(server.data_dir)
            samples.append({"t": round(time.perf_counter() - t_start, 1),
                            "rss_mb": pm.get("rss_mb", 0), "handles": pm.get("handles", 0),
                            "db_mb": round(sz["total"] / 1048576, 2)})
            time.sleep(5)
        if len(samples) >= 4:
            import statistics
            rss_growth = samples[-1]["rss_mb"] - samples[0]["rss_mb"]
            head = statistics.median(x["handles"] for x in samples[:3])
            tail = statistics.median(x["handles"] for x in samples[-3:])
            handle_growth = tail - head
            handle_spread = max(x["handles"] for x in samples) - min(x["handles"] for x in samples)
            db_growth = samples[-1]["db_mb"] - samples[0]["db_mb"]
            rep.check("浸泡 RSS 无单调泄露", rss_growth <= 40, "<=40MB", f"{rss_growth:+.2f}MB", samples)
            # /22 每轮 1022 次 TCP 连接在 Windows TIME_WAIT 期会短时抬高句柄数，
            # 峰值波动不构成泄露；以首末中位数趋势判是否单调增长。
            rep.check("浸泡句柄无泄露", handle_growth <= 150,
                      "前后中位数增长<=150",
                      f"中位数 {head:.0f}->{tail:.0f} ({handle_growth:+.0f}), 波动={handle_spread:.0f}", samples)
            rep.check("浸泡数据库体积有界", db_growth <= 20, "<=20MB", f"{db_growth:+.2f}MB", samples)
        rep.metric("concurrency", {"requests": len(results), "elapsed_s": round(elapsed, 2),
                                   "error_rate": err_rate, "latency_ms": lat})
        rep.metric("soak", {"duration_s": soak_s, "samples": samples})
    finally:
        if server:
            server.stop()
    return rep

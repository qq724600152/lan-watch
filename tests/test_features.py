"""场景 6：对标增强功能 —— 导出 / OUI 厂商 / ARP 黄态 / 新设备 Webhook / 空状态引导。"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from harness import Client, Report, Server, free_port, summary
from test_probe import Fleet, pick_online

VMWARE_MAC = "00:0C:29:AA:BB:01"


class HookCollector(HTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.hits = []
        self.port = self.server_address[1]

    def serve_forever_thread(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        self.server.hits.append(json.loads(body.decode("utf-8")))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def run_scenario(quick: bool = False) -> Report:
    rep = Report("usability_features")
    fleet_port = free_port()
    hook = HookCollector()
    hook.serve_forever_thread()
    server = Server("features", extra_args=["--no-icmp"])
    client: Client | None = None
    fleet: Fleet | None = None
    try:
        server.start()
        client = Client(server.url)
        client.ensure_admin()

        # 空状态引导（第二实例验证，见末尾）；本实例先配置网段与模拟在线设备
        hosts = [str(ip) for ip in ipaddress.IPv4Network("127.0.0.0/24").hosts()]
        chosen = pick_online(hosts, 24)
        fleet = Fleet(chosen, fleet_port)
        fleet.start_ips(chosen)
        client.patch_config({
            "subnets": ["127.0.0.0/24"],
            "enable_icmp": False, "enable_tcp": True,
            "enable_arp": False, "enable_arp_probe": False,
            "enable_service_probe": False, "ports": [fleet_port],
            "scan_interval_secs": 6, "concurrency": 128,
            "tcp_timeout_ms": 220, "offline_threshold": 2,
            "notify_webhook_url": f"http://127.0.0.1:{hook.port}/hook",
        })
        ok, conv, _ = client.wait_until(
            lambda s: set(chosen).issubset({d["ip"] for d in s["devices"] if d["online"]}),
            timeout=45.0, interval=0.5)
        rep.check("功能前置探测收敛", ok, "24 台全部检出", f"{conv}s")

        # OUI 厂商 + ARP 黄态：直接注入设备 MAC 与 method（模拟 ARP 单通道在线）
        db_path = server.data_dir / "lan-watch.db"
        conn = sqlite3.connect(db_path, timeout=10)
        conn.execute("UPDATE devices SET mac = ? WHERE ip = ?", (VMWARE_MAC, chosen[1]))
        conn.execute("UPDATE devices SET method = 'arp' WHERE ip = ?", (chosen[2],))
        conn.commit()
        conn.close()
        snap = client.snapshot()
        by_ip = {d["ip"]: d for d in snap["devices"]}
        rep.check("OUI 厂商标识", by_ip[chosen[1]].get("vendor") == "VMware",
                  "00:0C:29 → VMware", by_ip[chosen[1]].get("vendor"))
        slot = next(s for dm in snap["domains"] for s in dm["slots"] if s["ip"] == chosen[2])
        rep.check("ARP 黄态槽位标记", slot.get("arp_only") is True,
                  "arp_only=true", f'arp_only={slot.get("arp_only")}, method={slot.get("method")}')

        # 导出：设备 CSV/JSON + 审计 CSV/JSON + 公式注入转义
        client.json("PUT", "/api/labels", {"ip": chosen[3], "note": "含,逗号与\"引号\"",
                                           "status": "assigned"})
        import requests
        r_csv = client.session.get(client.base + "/api/export/devices?format=csv", timeout=15)
        rep.check("设备 CSV 导出", r_csv.status_code == 200
                  and r_csv.headers.get("Content-Type", "").startswith("text/csv")
                  and "attachment" in r_csv.headers.get("Content-Disposition", ""),
                  "200 + attachment", f'{r_csv.status_code}, {r_csv.headers.get("Content-Disposition")}')
        lines = r_csv.text.lstrip("\ufeff").strip().splitlines()
        escaped = any('"含,逗号与""引号"""' in line for line in lines)
        rep.check("CSV 转义正确", r_csv.text.startswith("\ufeff") and escaped
                  and len(lines) >= 25, "BOM + 引号转义 + 全量行数",
                  f'行数={len(lines)}, 转义={escaped}')
        formula = [line for line in lines if line.startswith("='+")]
        rep.note("公式注入防护抽查", f"{len(formula)} 行含受保护前导符号")

        r_json = client.session.get(client.base + "/api/export/devices?format=json", timeout=15)
        data = r_json.json()
        rep.check("设备 JSON 导出", r_json.status_code == 200
                  and isinstance(data, list) and len(data) >= 24
                  and all("vendor" in d and "plan_status" in d for d in data),
                  "200 + 数组 + vendor/plan_status 字段",
                  f'{r_json.status_code}, {len(data)} 条')

        lat = []
        r_a = client.session.get(client.base + "/api/export/audit?format=json", timeout=15)
        lat.append(r_a.elapsed.total_seconds() * 1000)
        audit = r_a.json()
        rep.check("审计 JSON 导出", r_a.status_code == 200 and "items" in audit and "summary" in audit,
                  "items+summary", f'{r_a.status_code}, items={len(audit["items"])}')
        r_ac = client.session.get(client.base + "/api/export/audit?format=csv", timeout=15)
        rep.check("审计 CSV 导出", r_ac.status_code == 200 and "kind" in r_ac.text.splitlines()[0],
                  "表头含 kind", r_ac.status_code)
        r_bad = client.session.get(client.base + "/api/export/devices?format=xlsx", timeout=15)
        rep.check("非法导出格式拒绝", r_bad.status_code == 400, "400", r_bad.status_code)
        rep.check("导出响应时延 P95", summary(lat)["p95"] <= 800, "<=800ms", f'{summary(lat)["p95"]}ms')

        # 新设备 Webhook：新开一台监听（新 IP 首次上线）→ 收到 POST
        new_ip = next(ip for ip in hosts if ip not in set(chosen))
        fleet.start_ips([new_ip])
        hook_ok = False
        deadline = time.time() + 45
        while time.time() < deadline and not hook_ok:
            hook_ok = any(h.get("event") == "new_device" and h.get("ip") == new_ip for h in hook.hits)
            time.sleep(0.5)
        # 语义：进程生命周期内每个首次出现 IP 恰好通知一次（含服务自身）；
        # 重启后已入库设备作为基线不再重复通知。
        ips = [h.get("ip") for h in hook.hits]
        rep.check("新设备 Webhook 通知", hook_ok
                  and len(ips) == len(set(ips)) and new_ip in ips and len(ips) >= len(chosen),
                  "每 IP 恰好一次且包含新开监听",
                  f'hits={len(hook.hits)}, unique={len(set(ips))}, payload={hook.hits[:1]}')

        # 关闭 Webhook 后不再通知
        client.patch_config({"notify_webhook_url": ""})
        another = next(ip for ip in hosts if ip not in set(chosen) | {new_ip})
        fleet.start_ips([another])
        time.sleep(8)
        still_one = all(h.get("ip") != another for h in hook.hits)
        rep.check("Webhook 关闭后静默", still_one, "无新增通知", f'hits={len(hook.hits)}')

        # 便携化回归：从任意工作目录启动（不带 --config），必须读 exe 同目录配置与数据
        import os
        import shutil
        import subprocess
        from harness import EXE, fresh_dir
        portable = fresh_dir("features-portable")
        (portable / "elsewhere").mkdir(exist_ok=True)
        shutil.copyfile(EXE, portable / "lan-watch.exe")
        cfg_text = open("config.toml", encoding="utf-8").read().replace(
            'subnets = []', 'subnets = ["127.0.0.0/30"]')
        (portable / "config.toml").write_text(cfg_text, encoding="utf-8")
        port_p = free_port()
        proc = subprocess.Popen(
            [str(portable / "lan-watch.exe"), "--port", str(port_p), "--no-icmp"],
            cwd=str(portable / "elsewhere"),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            import requests as _rq
            base = f"http://127.0.0.1:{port_p}"
            for _ in range(80):
                try:
                    if _rq.get(base + "/", timeout=0.6).status_code == 200:
                        break
                except Exception:
                    time.sleep(0.1)
            else:
                raise RuntimeError("便携启动未就绪")
            pc = Client(base)
            pc.ensure_admin()
            snap_p = pc.snapshot()
            got = snap_p["config"]["subnets"]
            data_dir_resolved = snap_p["config"]["data_dir"]
            rep.check("换目录启动保留扫描网段",
                      got == ["127.0.0.0/30"] and data_dir_resolved.startswith(str(portable)),
                      "subnets 保留且 data_dir 锚定 exe 目录",
                      f"subnets={got}, data_dir={data_dir_resolved}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()

        # 空状态引导：全新实例（无网段配置）
        empty_server = Server("features-empty", extra_args=["--no-icmp"])
        from playwright.sync_api import sync_playwright
        try:
            empty_server.start()
            ec = Client(empty_server.url)
            ec.ensure_admin()
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                ctx = browser.new_context(viewport={"width": 1600, "height": 900}, bypass_csp=True)
                page = ctx.new_page()
                page.goto(empty_server.url + "/", wait_until="domcontentloaded", timeout=20000)
                page.fill("#login-user", "admin")
                page.fill("#login-pass", "StrongPass123!")
                page.click("#login-form button[type=submit]")
                page.wait_for_function("document.getElementById('auth-overlay').hidden === true", timeout=10000)
                page.wait_for_timeout(1200)
                visible = page.evaluate("!document.getElementById('setup-guide').hidden")
                chips = page.locator("#guide-subnets .guide-chip").count()
                rep.check("空状态引导卡", visible and chips >= 1,
                          "可见且列出本机网卡段", f"visible={visible}, chips={chips}")
                browser.close()
        finally:
            empty_server.stop()
        rep.metric("webhook_hits", hook.hits)
    finally:
        if fleet:
            fleet.close()
        hook.shutdown()
        if server:
            server.stop()
    return rep

"""场景 1：多规模网络探测可靠性（254 / 510 / 1022 IP，/24 / /23 / /22）。

以本机 loopback 上的可控 TCP 监听集群作为「已知在线设备真值」，
关闭 ICMP 仅使用 TCP 单端口探测，因此对检出率/误报率/漏报率可做精确断言。
"""
from __future__ import annotations

import asyncio
import ipaddress
import threading
import time
from typing import Callable

from harness import Client, Report, Server, free_port, summary


class Fleet:
    """在指定 IP 列表上启动/停止 TCP 监听，充当已知在线设备集合。"""

    def __init__(self, ips: list[str], port: int):
        self.port = port
        self.all_ips = list(ips)
        self.active: set[str] = set()
        self._servers: dict[str, asyncio.AbstractServer] = {}
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5)

    def _run(self):
        asyncio.set_event_loop(self._loop)
        self._loop.call_soon(self._ready.set)
        self._loop.run_forever()

    def _call(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout=30)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            await reader.read(1)
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _bind(self, ips: list[str]):
        for ip in ips:
            if ip in self._servers:
                continue
            self._servers[ip] = await asyncio.start_server(
                self._handle, host=ip, port=self.port, backlog=128, reuse_address=True
            )
            self.active.add(ip)

    async def _close(self, ips: list[str]):
        for ip in ips:
            srv = self._servers.pop(ip, None)
            if srv:
                srv.close()
                await srv.wait_closed()
            self.active.discard(ip)

    def start_ips(self, ips: list[str]):
        self._call(self._bind(ips))

    def stop_ips(self, ips: list[str]):
        self._call(self._close(ips))

    def close(self):
        self._call(self._close(list(self._servers.keys())))
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)


def pick_online(hosts: list[str], count: int) -> list[str]:
    """在 CIDR 主机列表内均匀分布模拟在线设备，包含 127.0.0.1。"""
    step = max(1, len(hosts) // count)
    chosen = [hosts[min(i * step, len(hosts) - 1)] for i in range(count)]
    chosen[0] = "127.0.0.1"
    return sorted(set(chosen))


def online_ips(snap: dict) -> set[str]:
    return {d["ip"] for d in snap.get("devices", []) if d.get("online")}


def slot_ips(snap: dict) -> set[str]:
    return {s["ip"] for domain in snap.get("domains", []) for s in domain.get("slots", [])}


def run_scenario(quick: bool = False) -> Report:
    rep = Report("probe_reliability")
    scales = [("254-/24", "127.0.0.0/24", 32),
              ("510-/23", "127.0.0.0/23", 96),
              ("1022-/22", "127.0.0.0/22", 256)]
    if quick:
        scales = [("254-/24", "127.0.0.0/24", 24), ("1022-/22", "127.0.0.0/22", 128)]

    fleet_port = free_port()
    server = Server("probe", extra_args=["--no-icmp"])
    client: Client | None = None
    fleet: Fleet | None = None
    results = []
    try:
        server.start()
        client = Client(server.url)
        client.ensure_admin()
        print("  setup admin ok")

        for label, cidr, online_count in scales:
            hosts = [str(ip) for ip in ipaddress.IPv4Network(cidr).hosts()]
            chosen = pick_online(hosts, online_count)
            fleet = Fleet(chosen, fleet_port)
            fleet.start_ips(chosen)
            patch = {
                "subnets": [cidr],
                "enable_icmp": False,
                "enable_tcp": True,
                "enable_arp": False,
                "enable_arp_probe": False,
                "enable_service_probe": False,
                "ports": [fleet_port],
                "scan_interval_secs": 6,
                "concurrency": 256,
                "tcp_timeout_ms": 220,
                "offline_threshold": 2,
                "fast_offline_confirm": True,
                "offline_check_secs": 2,
                "trend_hours": 72,
            }
            t_cfg = time.perf_counter()
            client.patch_config(patch)
            cfg_ms = (time.perf_counter() - t_cfg) * 1000
            expected = set(chosen)
            ok, conv, snap = client.wait_until(
                lambda s: expected.issubset(online_ips(s)) and online_ips(s) == expected,
                timeout=90.0, interval=0.5,
            )
            got = online_ips(snap)
            tp = len(expected & got)
            fp = len(got - expected)
            fn = len(expected - got)
            recall = tp / len(expected) if expected else 0
            slot_count = len(slot_ips(snap))
            online_events = [e for e in snap.get("recent_events", []) if e.get("kind") == "online"]
            proc = server.process_metrics()
            sizes = __import__("harness").db_sizes(server.data_dir)
            client.latencies.clear()
            for _ in range(6):
                client.snapshot()
                time.sleep(0.1)
            lat = summary(client.latencies)
            snap_bytes = len(__import__("json").dumps(snap))

            rep.check(f"{label} 在线检出率", recall >= 0.995, ">=99.5%", f"{recall*100:.2f}% ({tp}/{len(expected)})",
                      {"convergence_s": conv, "false_positive": fp, "false_negative": fn})
            rep.check(f"{label} 误报/漏报", fp == 0 and fn <= max(1, int(len(expected) * 0.005)),
                      "误报=0, 漏报<=0.5%", f"误报={fp}, 漏报={fn}")
            rep.check(f"{label} 槽位完整性", slot_count == len(hosts), f"{len(hosts)}", f"{slot_count}")
            rep.check(f"{label} 上线收敛", ok and conv <= 30, "<=30s", f"{conv}s")
            rep.check(f"{label} 快照响应 P95", lat["p95"] <= 1500, "<=1500ms", f'{lat["p95"]}ms', lat)
            rep.check(f"{label} 配置保存响应", cfg_ms <= 2000, "<=2000ms", f"{cfg_ms:.1f}ms")
            rep.note(f"{label} 资源快照",
                     f'RSS={proc.get("rss_mb")}MB, handles={proc.get("handles")}, DB+WAL={sizes["total"]/1048576:.2f}MB, snapshot={snap_bytes/1024:.1f}KiB',
                     {"process": proc, "db": sizes, "snapshot_bytes": snap_bytes, "online_events": len(online_events)})
            results.append({"scale": label, "cidr": cidr, "hosts": len(hosts), "simulated_online": len(expected),
                            "detected": tp, "false_positive": fp, "false_negative": fn,
                            "convergence_s": conv, "slot_count": slot_count,
                            "snapshot_latency_ms": lat, "snapshot_bytes": snap_bytes,
                            "resource": proc, "db_bytes": sizes["total"]})

            # 离线判定：关闭 25% 的模拟在线设备，验证准确判离线且无误伤。
            drop = chosen[: max(1, len(chosen) // 4)]
            fleet.stop_ips(drop)
            expect_online = expected - set(drop)
            ok_off, conv_off, snap_off = client.wait_until(
                lambda s: online_ips(s) == expect_online, timeout=30.0, interval=0.4
            )
            off_events = {
                e["ip"] for e in snap_off.get("recent_events", []) if e.get("kind") == "offline"
            }
            rep.check(f"{label} 离线判定准确", ok_off, f"在线={len(expect_online)}, 无误伤",
                      f"收敛={conv_off}s, 在线={len(online_ips(snap_off))}, offline事件={len(off_events & set(drop))}/{len(drop)}")
            rep.check(f"{label} 离线收敛时延", ok_off and conv_off <= 15, "<=15s", f"{conv_off}s")
            results[-1]["offline_convergence_s"] = conv_off
            results[-1]["offline_expected"] = len(drop)

            # 恢复上线：重新打开已关闭监听，验证快速恢复。
            fleet.start_ips(drop)
            ok_re, conv_re, _ = client.wait_until(
                lambda s: expected.issubset(online_ips(s)), timeout=30.0, interval=0.4
            )
            rep.check(f"{label} 恢复上线", ok_re and conv_re <= 30, "<=30s", f"{conv_re}s")
            results[-1]["reonline_convergence_s"] = conv_re
            fleet.close()
            fleet = None

        # 跨规模切换后的状态与资源收敛：/22 -> /24 -> /22
        for label, cidr, online_count in [("复测-/24", "127.0.0.0/24", 32), ("复测-/22", "127.0.0.0/22", 256)]:
            hosts = [str(ip) for ip in ipaddress.IPv4Network(cidr).hosts()]
            chosen = pick_online(hosts, online_count)
            fleet = Fleet(chosen, fleet_port)
            fleet.start_ips(chosen)
            client.patch_config({"subnets": [cidr]})
            expected = set(chosen)
            ok, conv, snap = client.wait_until(lambda s: online_ips(s) == expected, timeout=60.0, interval=0.5)
            dev_count = len(snap.get("devices", []))
            rep.check(f"{label} 网段切换收敛", ok, "在线集合精确匹配", f"收敛={conv}s, devices={dev_count}")
            # 设备记录跨网段变更按保留期留存（不是重复），核对 COUNT(*)=COUNT(DISTINCT ip)
            import sqlite3
            conn = sqlite3.connect(f"file:{server.data_dir / 'lan-watch.db'}?mode=ro", uri=True)
            total, distinct = conn.execute("SELECT COUNT(*), COUNT(DISTINCT ip) FROM devices").fetchone()
            conn.close()
            rep.check(f"{label} 设备表无重复记录", total == distinct and total <= 1022,
                      "COUNT(*)=COUNT(DISTINCT ip) 且 <=1022", f"total={total}, distinct={distinct}")
            fleet.close()
            fleet = None

        proc_end = server.process_metrics()
        sizes_end = __import__("harness").db_sizes(server.data_dir)
        rep.metric("scales", results)
        rep.metric("final_process", proc_end)
        rep.metric("final_db_bytes", sizes_end)
    finally:
        if fleet:
            fleet.close()
        if server:
            server.stop()
        # 保留最近一次产物便于人工复核；由 run_all 统一清理或 --keep-artifacts 控制。
    return rep

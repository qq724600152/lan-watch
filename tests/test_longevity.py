"""场景 2：1 年以上长期数据健壮性与自清洁能力评估。

向真实 Store 表结构注入 400+ 天合成历史（含触发硬行数上限的数据量），
由真实 lan-watch.exe 执行启动清理与逐月滚动清理（累计推进 420 天 > 1 年），
以真实 SQL 查询与 API 延迟验证保留期准确性、空间回收、查询稳定性与无爆炸增长。
"""
from __future__ import annotations

import random
import sqlite3
import time
from pathlib import Path

from harness import Client, Report, Server, db_sizes, summary

DAY = 86_400_000
MAX_EVENT_ROWS = 2_000_000
MAX_USAGE_ROWS = 400_000
MAX_DEVICE_ROWS = 65_536

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL UNIQUE,
    ip_num INTEGER NOT NULL DEFAULT 0,
    mac TEXT, hostname TEXT,
    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    is_online INTEGER NOT NULL DEFAULT 0, online_since INTEGER,
    miss_streak INTEGER NOT NULL DEFAULT 0,
    total_online_ms INTEGER NOT NULL DEFAULT 0,
    sessions INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL, method TEXT,
    probes INTEGER NOT NULL DEFAULT 0, hits INTEGER NOT NULL DEFAULT 0,
    open_ports TEXT, service_info TEXT
);
CREATE INDEX IF NOT EXISTS idx_devices_ip_num ON devices(ip_num);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL, ts INTEGER NOT NULL, kind TEXT NOT NULL, latency_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON events(ip, ts);
CREATE INDEX IF NOT EXISTS idx_events_offline_ts ON events(ts, ip) WHERE kind = 'offline';
CREATE TABLE IF NOT EXISTS ip_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL, mac TEXT, hostname TEXT,
    start_ts INTEGER NOT NULL, end_ts INTEGER, last_seen INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_usage_ip_start ON ip_usage(ip, start_ts);
CREATE INDEX IF NOT EXISTS idx_usage_start ON ip_usage(start_ts);
CREATE INDEX IF NOT EXISTS idx_usage_open ON ip_usage(end_ts, last_seen);
CREATE INDEX IF NOT EXISTS idx_usage_end ON ip_usage(end_ts);
CREATE TABLE IF NOT EXISTS ip_labels (
    ip TEXT PRIMARY KEY, mac TEXT, note TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL
);
"""


def ip_text(n: int) -> str:
    return f"127.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}"


def ip_num(ip: str) -> int:
    a, b, c, d = map(int, ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def seed_history(db_path: Path, days: int, ip_count: int, event_target: int, usage_target: int,
                 rng_seed: int = 20260101) -> dict:
    """生成 `days` 天历史；事件/使用区间按均匀分布跨全时段，确保包含开放段与离线设备。"""
    rng = random.Random(rng_seed)
    now = int(time.time() * 1000)
    start = now - days * DAY
    ips = [ip_text(0x7F000001 + i) for i in range(ip_count)]
    macs = {ip: f"02:00:{i >> 16 & 255:02X}:{i >> 8 & 255:02X}:{i & 255:02X}:01"
            for i, ip in enumerate(ips)}

    if db_path.exists():
        db_path.unlink()
    for suffix in ("-wal", "-shm"):
        if Path(str(db_path) + suffix).exists():
            Path(str(db_path) + suffix).unlink()
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    conn.execute("PRAGMA synchronous = OFF")
    conn.execute("PRAGMA temp_store = MEMORY")
    conn.execute("BEGIN")

    # 设备：多数离线且久未活动，少量在最近 1 天内活动（其中 127.0.0.1 由在线探测保持在线）
    dev_rows = []
    for i, ip in enumerate(ips):
        active = i < 8 or rng.random() < 0.35
        last_seen = now - rng.randint(0, 15 * DAY) if active else start + rng.randint(0, max(1, days - 100)) * DAY
        first_seen = max(start, last_seen - rng.randint(1, days) * DAY)
        dev_rows.append((ip, ip_num(ip), macs[ip], None, first_seen, last_seen,
                         0, None, rng.randint(0, 3), rng.randint(0, 180_000),
                         rng.randint(0, 200), rng.uniform(0.2, 12.0), "tcp",
                         rng.randint(100, 5000), rng.randint(90, 4000)))
    conn.executemany(
        "INSERT INTO devices (ip, ip_num, mac, hostname, first_seen, last_seen, is_online, "
        "online_since, miss_streak, total_online_ms, sessions, latency_ms, method, probes, hits) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", dev_rows)

    # 事件：均匀分布 + 最近 30 天加密，确保保留期边界与硬上限都可测
    total_events = 0
    batch = []
    per = max(1, event_target // days)
    for d in range(days):
        base = start + d * DAY
        density = 2 if d < days - 30 else 3
        for _ in range(per * density // 2):
            if total_events >= event_target:
                break
            ip = ips[rng.randrange(len(ips))]
            ts = base + rng.randrange(DAY)
            kind = "online" if rng.random() < 0.5 else "offline"
            batch.append((ip, ts, kind, round(rng.uniform(0.3, 20.0), 2)))
            total_events += 1
        if len(batch) >= 50_000:
            conn.executemany("INSERT INTO events (ip, ts, kind, latency_ms) VALUES (?,?,?,?)", batch)
            batch.clear()
    if batch:
        conn.executemany("INSERT INTO events (ip, ts, kind, latency_ms) VALUES (?,?,?,?)", batch)
        batch.clear()

    # 使用区间：约 10% 为开放在线段，且 last_seen 较新；其余为已关闭段
    total_usage = 0
    for i in range(usage_target):
        ip = ips[rng.randrange(len(ips))]
        st = start + rng.randrange(days * DAY - 2 * DAY)
        open_seg = rng.random() < 0.10
        if open_seg:
            end = None
            last = min(now - rng.randrange(0, 2 * DAY), st + rng.randrange(DAY, 7 * DAY))
        else:
            length = rng.randrange(60_000, 3 * DAY)
            end = st + length
            last = end
        batch.append((ip, macs[ip], None, st, end, last))
        total_usage += 1
        if len(batch) >= 50_000:
            conn.executemany(
                "INSERT INTO ip_usage (ip, mac, hostname, start_ts, end_ts, last_seen) VALUES (?,?,?,?,?,?)",
                batch)
            batch.clear()
    if batch:
        conn.executemany(
            "INSERT INTO ip_usage (ip, mac, hostname, start_ts, end_ts, last_seen) VALUES (?,?,?,?,?,?)",
            batch)

    conn.commit()
    counts = {
        "devices": conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0],
        "events": conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
        "ip_usage": conn.execute("SELECT COUNT(*) FROM ip_usage").fetchone()[0],
        "open_usage": conn.execute("SELECT COUNT(*) FROM ip_usage WHERE end_ts IS NULL").fetchone()[0],
    }
    conn.close()
    return {"now": now, "start": start, "days": days, "counts": counts,
            "seed_bytes": db_path.stat().st_size}


def read_counts(db_path: Path, cutoff_ms: int | None = None) -> dict:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    conn.execute("PRAGMA query_only = ON")
    try:
        cutoff = cutoff_ms if cutoff_ms is not None else int(time.time() * 1000) - 90 * DAY
        return {
            "devices": conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0],
            "events": conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            "ip_usage": conn.execute("SELECT COUNT(*) FROM ip_usage").fetchone()[0],
            "min_event_ts": conn.execute("SELECT MIN(ts) FROM events").fetchone()[0],
            "max_event_ts": conn.execute("SELECT MAX(ts) FROM events").fetchone()[0],
            "orphan_usage": conn.execute(
                "SELECT COUNT(*) FROM ip_usage u WHERE NOT EXISTS (SELECT 1 FROM devices d WHERE d.ip=u.ip)"
            ).fetchone()[0],
            "stale_open_usage": conn.execute(
                "SELECT COUNT(*) FROM ip_usage WHERE end_ts IS NULL AND last_seen < ?",
                (cutoff,),
            ).fetchone()[0],
            "freelist": conn.execute("PRAGMA freelist_count").fetchone()[0],
            "page_count": conn.execute("PRAGMA page_count").fetchone()[0],
        }
    finally:
        conn.close()


def run_scenario(quick: bool = False) -> Report:
    rep = Report("longevity_self_clean")
    days = 400
    if quick:
        days = 120
        event_target, usage_target, ip_count, cycles = 220_000, 45_000, 256, 5
    else:
        event_target, usage_target, ip_count, cycles = 2_050_000, 410_000, 1024, 14

    server = Server("longevity", extra_args=["--no-icmp"])
    client: Client | None = None
    cycle_records = []
    try:
        seed = seed_history(server.data_dir / "lan-watch.db", days, ip_count, event_target, usage_target)
        rep.note("合成历史数据", f'{days}天 / {ip_count} IP / {seed["counts"]}',
                 {"seed": seed, "seed_mb": round(seed["seed_bytes"] / 1048576, 2)})
        server.start()
        client = Client(server.url)
        client.ensure_admin()

        # 通过修改保留天数立即触发一次真实 prune（无需等待 10 分钟清理周期）
        client.patch_config({"history_retention_days": 90})
        snap0 = client.snapshot()
        prune0 = snap0.get("maintenance", {}).get("last_prune") or {}
        c0 = read_counts(server.data_dir / "lan-watch.db", prune0.get("cutoff"))
        rep.check("启动清理历史事件", c0["min_event_ts"] >= prune0.get("cutoff", 0) - DAY,
                  "最旧事件 >= 清理锚点附近", f'min_event_ts={c0["min_event_ts"]}, cutoff={prune0.get("cutoff")}', c0)
        rep.check("事件硬行数上限", c0["events"] <= MAX_EVENT_ROWS, f"<= {MAX_EVENT_ROWS}", c0["events"])
        rep.check("使用区间硬行数上限", c0["ip_usage"] <= MAX_USAGE_ROWS, f"<= {MAX_USAGE_ROWS}", c0["ip_usage"])
        rep.check("设备硬行数上限", c0["devices"] <= MAX_DEVICE_ROWS, f"<= {MAX_DEVICE_ROWS}", c0["devices"])
        rep.check("无孤儿使用区间", c0["orphan_usage"] == 0, "0", c0["orphan_usage"])
        rep.check("无过期开放在线段", c0["stale_open_usage"] == 0, "0", c0["stale_open_usage"])
        sizes0 = db_sizes(server.data_dir)
        rep.note("首次清理后库体积", f'{sizes0["total"]/1048576:.2f}MB', sizes0)

        # 模拟 14 个月（420 天 > 1 年）滚动运行：每个周期注入 30 天新数据并触发真实 prune。
        now = seed["now"]
        rng = random.Random(777)
        ips = [ip_text(0x7F000001 + i) for i in range(ip_count)]
        vnow = now - days * DAY
        real_now = int(time.time() * 1000)
        api_latencies = []
        read_latencies = []
        sizes_series = []
        prune_events_series = []
        for cycle in range(1, cycles + 1):
            vnext = vnow + 30 * DAY
            conn = sqlite3.connect(server.data_dir / "lan-watch.db", timeout=15)
            conn.execute("PRAGMA synchronous = OFF")
            conn.execute("BEGIN")
            ev, us = [], []
            # 新事件 30 天 × ~1500 条/天（按 IP 规模缩放）
            per_day = max(400, event_target // max(1, days) // 2)
            for d in range(30):
                base = vnow + d * DAY
                for _ in range(per_day):
                    ev.append((ips[rng.randrange(len(ips))], base + rng.randrange(DAY),
                               "online" if rng.random() < 0.5 else "offline",
                               round(rng.uniform(0.3, 15.0), 2)))
            for _ in range(max(400, usage_target // 30)):
                st = vnow + rng.randrange(30 * DAY)
                end = st + rng.randrange(60_000, 2 * DAY)
                us.append((ips[rng.randrange(len(ips))], None, None, st, end, end))
            conn.executemany("INSERT INTO events (ip, ts, kind, latency_ms) VALUES (?,?,?,?)", ev)
            conn.executemany("INSERT INTO ip_usage (ip, mac, hostname, start_ts, end_ts, last_seen) VALUES (?,?,?,?,?,?)", us)
            conn.commit()
            conn.close()

            # 设置虚拟时钟对应的保留天数，使服务端 prune 的 cutoff 精确等于 vnext - 90 天
            retention = max(1, int(round((real_now - vnext) / DAY)) + 90)
            client.patch_config({"history_retention_days": retention})
            snap = client.snapshot()
            prune = snap.get("maintenance", {}).get("last_prune") or {}
            counts = read_counts(server.data_dir / "lan-watch.db", prune.get("cutoff"))
            sz = db_sizes(server.data_dir)["total"]
            api_latencies.append(client.latencies[-2:])
            sizes_series.append(round(sz / 1048576, 2))
            prune_events_series.append(prune.get("events", 0) + prune.get("usage", 0))
            cycle_records.append({"cycle": cycle, "virtual_month": cycle,
                                  "retention_days": retention, "cutoff": prune.get("cutoff"),
                                  "db_mb": round(sz / 1048576, 2), "counts": counts,
                                  "pruned": prune})
            for path in ("/api/snapshot", "/api/devices", "/api/events?limit=200&hours=8760",
                         "/api/occupancy?minutes=10080&bucket=1800", "/api/access?minutes=10080"):
                client.req("GET", path)
                read_latencies.append(client.latencies[-1])
            vnow = vnext

        flat = [v for pair in api_latencies for v in pair]
        api_stat = summary(flat)
        read_stat = summary(read_latencies)
        cutoffs = [r["cutoff"] for r in cycle_records if r["cutoff"]]
        max_mb, min_mb = max(sizes_series), min(sizes_series)
        late = sizes_series[-min(3, len(sizes_series)):]
        first_stable = sizes_series[min(2, len(sizes_series) - 1)]

        if quick:
            rep.note("快速模式滚动天数", f"{cycles*30}天（全量模式为 420 天 > 1 年）")
        else:
            rep.check("滚动周期数 > 1 年", cycles * 30 > 365, ">365天", f"{cycles*30}天")
        rep.check("清理锚点逐周期推进", len(cutoffs) == cycles
                  and all(b >= a for a, b in zip(cutoffs, cutoffs[1:]))
                  and cutoffs[-1] > cutoffs[0],
                  "cutoff 单调前进", f'{cutoffs[0]} -> {cutoffs[-1]}')
        rep.check("长期库体积有界", max_mb <= (400 if not quick else 120),
                  f"<= {400 if not quick else 120}MB", f"峰值 {max_mb}MB / 谷值 {min_mb}MB")
        rep.check("长期库体积无单调爆炸", max(late) <= first_stable * 1.8,
                  "末期 <= 稳定期 1.8 倍", f"稳定期={first_stable}MB, 末期={late}")
        rep.check("硬行数上限持续成立", all(r["counts"]["events"] <= MAX_EVENT_ROWS and
                                            r["counts"]["ip_usage"] <= MAX_USAGE_ROWS
                                            for r in cycle_records),
                  "每周期 events<=2M & usage<=400k",
                  f'峰值 events={max(r["counts"]["events"] for r in cycle_records)}, usage={max(r["counts"]["ip_usage"] for r in cycle_records)}')
        rep.check("长期无孤儿使用时间段", all(r["counts"]["orphan_usage"] == 0 for r in cycle_records),
                  "0", max(r["counts"]["orphan_usage"] for r in cycle_records))
        rep.check("大数据量读 API P95", read_stat["p95"] <= 1200, "<=1200ms",
                  f'{read_stat["p95"]}ms', read_stat)
        rep.check("配置保存+即时清理 P95", api_stat["p95"] <= 4000, "<=4000ms",
                  f'{api_stat["p95"]}ms', api_stat)
        rep.note("库体积曲线(MB)", str(sizes_series), {"series": sizes_series,
                                                   "pruned_per_cycle": prune_events_series})

        # 设备表硬上限专项：注入 66,000 台久未活动离线设备，验证裁剪且不误删在线设备
        conn = sqlite3.connect(server.data_dir / "lan-watch.db", timeout=15)
        conn.execute("PRAGMA synchronous = OFF")
        conn.execute("BEGIN")
        now_ms = int(time.time() * 1000)
        extra = [(f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}",
                  (10 << 24) | i, None, None, now_ms - 200 * DAY, now_ms - 199 * DAY,
                  0, None, 0, 0, 0, None, "tcp", 1, 0) for i in range(66_000)]
        conn.executemany(
            "INSERT OR IGNORE INTO devices (ip, ip_num, mac, hostname, first_seen, last_seen, "
            "is_online, online_since, miss_streak, total_online_ms, sessions, latency_ms, method, probes, hits) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", extra)
        conn.commit()
        conn.close()
        before_dev = read_counts(server.data_dir / "lan-watch.db")["devices"]
        client.patch_config({"history_retention_days": 90})
        after_dev = read_counts(server.data_dir / "lan-watch.db")["devices"]
        rep.check("设备表硬上限裁剪", before_dev > MAX_DEVICE_ROWS and after_dev <= MAX_DEVICE_ROWS,
                  f"注入后>{MAX_DEVICE_ROWS}, 清理后<={MAX_DEVICE_ROWS}",
                  f"{before_dev} -> {after_dev}", {"before": before_dev, "after": after_dev})

        rep.metric("seed", seed)
        rep.metric("cycles", cycle_records)
        rep.metric("api_latency_ms", api_stat)
        rep.metric("read_api_latency_ms", read_stat)
        rep.metric("db_size_mb_series", sizes_series)
    finally:
        if server:
            server.stop()
    return rep

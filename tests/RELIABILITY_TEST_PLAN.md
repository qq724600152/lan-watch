# LAN Watch 网络探测与系统可靠性测试方案

版本：v0.2.0 · 被测产物：`target/release/lan-watch.exe`（Rust 2024 / axum / bundled SQLite WAL）
套件入口：`python tests/run_all.py`（`--quick` 快速回归，`--only <场景>` 单项运行）

## 1. 范围与原则

| 维度 | 覆盖内容 |
| --- | --- |
| 探测规模 | 254（`/24`）、510（`/23`）、1022（`/22`），并做 `/22 → /24 → /22` 网段切换复测 |
| 探测可靠性 | 真阳性检出率、误报率、漏报率、上线/离线/恢复收敛时延、槽位完整性、通道并发上限 |
| 长期数据健壮性 | 400 天合成历史 + 14 个月（420 天）逐月滚动清理，累计跨度 > 1 年 |
| 自清洁能力 | 90 天保留期、events 2,000,000 / ip_usage 400,000 / devices 65,536 硬上限、在线锚点、孤儿/开放在线段清理、WAL 与 VACUUM 空间回收 |
| UI 响应速度 | 真实 Chromium 在 1022 槽位下的首屏、登录、网格渲染、WS 首帧、交互响应、横竖屏适配 |
| 系统可靠性与防黑 | 首装引导令牌、CSRF、CSP、请求体与 WS 帧上限、单实例锁、并发 API、重启会话保持、120s 浸泡 |

**真值构造原则**：不依赖外部网络设备或真实局域网。在 `127.0.0.x` loopback 上启动可控 TCP 监听集群作为「已知在线设备集合」，关闭 ICMP，仅用单端口 TCP 探测（`/api/config` + `--no-icmp`），使检出率、误报率、漏报率可做精确断言；每个场景使用独立配置与数据目录，互不污染。

## 2. 场景、评估指标与预期结果

### 场景 A：多规模网络探测可靠性（`tests/test_probe.py`）

| 规模 | CIDR | 槽位数 | 模拟在线设备 | 关闭 ICMP / 单端口 TCP |
| --- | --- | ---: | ---: | --- |
| 254 IP | `127.0.0.0/24` | 254 | 32 | `ports=[动态端口]`、`concurrency=256` |
| 510 IP | `127.0.0.0/23` | 510 | 96 | 同上 |
| 1022 IP | `127.0.0.0/22` | 1022 | 256 | 同上 |

| 指标 | 定义 | 预期（PASS 阈值） |
| --- | --- | --- |
| 在线检出率 | TP / 模拟在线数 | ≥ 99.5%（实测目标 100%） |
| 误报率 | 非监听 IP 被判在线数 | 0 |
| 漏报率 | 监听 IP 未被检出数 | ≤ 0.5% |
| 槽位完整性 | `sum(domains[].slots)` 与 CIDR 主机数一致 | 254 / 510 / 1022 精确一致 |
| 上线收敛 | 从配置/监听就绪到在线集合完全匹配 | ≤ 30s（≤ 2 个扫描周期） |
| 离线判定 | 关闭 25% 监听后离线集合精确匹配且无误伤 | ≤ 15s |
| 恢复上线 | 重开监听后在线集合恢复 | ≤ 30s |
| 快照响应 | `/api/snapshot` P95 | ≤ 1500ms |
| 设备表唯一性 | `COUNT(*)=COUNT(DISTINCT ip)` 且不超已探测主机总数 | 完全相等，无重复膨胀 |
| 资源稳定性 | RSS / 句柄 / DB+WAL | 无单调递增 |

### 场景 B：1 年以上长期数据健壮性与自清洁（`tests/test_longevity.py`）

- **种子阶段**：直接写入真实 `devices` / `events` / `ip_usage` 表 400 天历史，1024 IP、2,050,000 条事件、410,000 条使用区间（其中约 10% 为开放在线段），种子库约 260MB，**刻意突破 events 200 万与 usage 40 万硬上限**。
- **立即清理**：通过 `PUT /api/config` 设置 `history_retention_days=90`，触发 `prune_now()`。
- **滚动阶段**：14 个周期 × 30 天 = **420 天（>1 年）**；每周期注入新事件/使用区间，并按虚拟时钟精确调整 `history_retention_days` 使服务端 `Store::prune()` 的 cutoff 前进 30 天；逐周期采样库体积、表行数、清理统计与 API 延迟。
- **设备硬上限专项**：注入 66,000 台久未活动的离线设备后触发清理。

| 指标 | 预期（PASS 阈值） |
| --- | --- |
| 保留期准确性 | 最旧事件 ≥ 清理 cutoff 附近，过期事件/开放在线段清零 |
| 硬行数上限 | events ≤ 2,000,000、ip_usage ≤ 400,000、devices ≤ 65,536，持续成立 |
| 开放段保护 | 高水位淘汰仅针对已关闭区间，不删除当前在线段 |
| 数据一致性 | 孤儿 `ip_usage` = 0；在线设备保留期内存在 online 锚点 |
| 库体积有界 | 全量峰值 ≤ 400MB；末期 ≤ 稳定期 1.8 倍；无逐周期单调爆炸 |
| 读 API 延迟 P95 | `/api/snapshot`、`/api/devices`、`/api/events`、`/api/occupancy`、`/api/access` ≤ 1200ms |
| 配置保存+即时清理 P95 | ≤ 4000ms（含 prune、锚点补写与快照推送） |
| 设备硬上限裁剪 | 注入后 > 65,536，清理后 ≤ 65,536 |

### 场景 C：UI 响应速度与交互可靠性（`tests/test_ui.py`）

在 `/22`（1022 槽位）满网格下使用 Playwright Chromium 实测；测试浏览器启用 `bypass_csp` 仅为安装 `wait_for_function` 测量钩子，CSP 生效性在场景 D 独立断言。

| 指标 | 预期（PASS 阈值） |
| --- | --- |
| 主页 DOM 就绪 / 登录响应 | ≤ 2500ms / ≤ 2000ms |
| 主页 1022 格渲染 / 首屏总就绪 | ≤ 3000ms / ≤ 6000ms |
| 看板 `/wall` 1022 格就绪 | ≤ 3500ms |
| WebSocket 首帧（含初始快照） | ≤ 3000ms |
| KPI 与快照一致 | 扫描目标 = 1022，在线数/在线率与 API 一致 |
| 设置防误关 | 未保存 Esc 弹出确认；「保存并关闭」一步完成 ≤ 3000ms |
| 绑定不符传播 | `devices.binding_warning` 非空并驱动格子闪烁 |
| 横竖屏适配 | 1920×1080、1080×1920、1366×768 均无横向溢出，1022 格全部可见 |
| 浏览器错误 | console error = 0、pageerror = 0 |

### 场景 D：系统整体可靠性与防黑（`tests/test_system.py`）

| 指标 | 预期（PASS 阈值） |
| --- | --- |
| 对外监听首装引导令牌 | 64hex 一次性令牌；无/错令牌抢注 401；正确令牌 201 且令牌文件删除 |
| 未鉴权 API / 跨站 CSRF | 401 / 403 |
| CSP | `default-src 'self'`、`script-src 'self'`、`frame-ancestors 'none'` |
| 请求体 / 配置数组 / WS 帧 | 70KB body → 413；129 个 subnets → 400；300KB WS 帧被拒 |
| 单实例锁 | 同数据目录第二实例拒绝启动 |
| 并发 API（12 线程 × 5 端点） | 错误率 0%，P95 ≤ 2500ms |
| 重启会话保持 | 有效 Cookie 重启后 `authenticated=true` |
| 120s 浸泡（/22 扫描） | RSS 增长 ≤ 40MB；句柄首末中位数增长 ≤ 150；DB 增长 ≤ 20MB |

> Windows 下 `/22` 每轮 1022 次 TCP 连接会使 TIME_WAIT 句柄短时抬升（实测波动约 2600），属 OS 回收窗口而非进程泄露；因此句柄以首末中位数趋势判定，避免把 TIME_WAIT 误判为泄露。

## 3. 实测结果（v0.2.0，2026-12-29，Windows x86_64）

全量运行 `python tests/run_all.py`：**79 项检查全部 PASS（0 FAIL）**，耗时约 18 分钟；明细见 `tests/RESULTS.md` 与 `tests/results/reliability-20261229-145055.json`。

| 场景 | PASS/FAIL | 关键实测 |
| --- | ---: | --- |
| 探测可靠性 | 31 / 0 | 254/510/1022 检出 32/32、96/96、256/256，**误报 0、漏报 0**；上线收敛 0.51s / 4.62s / 8.89s；离线收敛 1.67~2.07s；恢复 3.27~3.50s；快照 P95 6.3 / 9.5 / 16.6ms；快照体积 0.27 / 0.56 / 1.14MiB |
| 长期健壮性 | 15 / 0 | 种子 2,050,000 事件 + 410,000 区间（261.8MB）→ 首次清理 67.49MB；420 天滚动后稳定在 98.72MB（0 次异常增长）；读 API P95 859ms；配置+即时清理 P95 2773ms；设备表 67,024 → 602；孤儿 0 |
| UI 响应速度 | 16 / 0 | 主页 DOM 174ms、登录 72ms、1022 格 179ms；看板 141ms；WS 首帧 35ms；设置保存 104ms；竖屏格 31px、横屏低高度 35px，均 0 横向溢出；0 控制台错误 |
| 系统可靠性 | 17 / 0 | 全安全防黑项 PASS；并发 60 请求错误率 0%、P95 9.7ms；120s 浸泡 RSS −1.06MB、DB +0.15MB、句柄中位数无增长 |

### 测试中发现并修复的真实缺陷

并发 12 客户端登录触发 **Argon2 门闩与会话清理的 ABBA 死锁**（`failures` 表锁 → 单账号门闩锁，与 `login` 持门闩 → `conn` → `cleanup_failures` 形成锁序倒置），导致 3/12 登录永不返回。已修复 `src/auth.rs` 锁序（表锁外评估门闩、`cleanup_sessions` 先释放 `conn`），并增加单测 `concurrent_successful_logins_do_not_deadlock`（12 线程 15s 超时守护）。这是本次可靠性测试的核心收益。

## 4. 运行方式与产物

```powershell
cargo build --release
python tests/run_all.py            # 全量
python tests/run_all.py --quick    # 快速回归
python tests/run_all.py --only probe --keep-artifacts
```

- `tests/harness.py`：隔离实例、HTTP/WS 客户端、指标统计与结果落盘。
- `tests/test_probe.py`、`test_longevity.py`、`test_ui.py`、`test_system.py`：四套场景。
- `tests/RESULTS.md`：最近一次运行的逐项检查表；`tests/results/*.json`：机器可读原始指标。
- `tests/.artifacts/`：隔离配置/数据库/日志（`.gitignore` 忽略；默认运行结束自动清理）。

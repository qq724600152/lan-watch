# LAN Watch 可靠性测试实测报告

- 生成时间：2026-12-29 14:55:07
- 被测二进制：`G:\PING\target\release\lan-watch.exe`
- 总体结论：**全部 PASS**

| 场景 | PASS | FAIL | 耗时(s) |
| --- | ---: | ---: | ---: |
| probe_reliability | 31 | 0 | 1798527307.2 |
| longevity_self_clean | 15 | 0 | 1798527307.2 |
| ui_responsiveness | 16 | 0 | 1798527307.2 |
| system_reliability | 17 | 0 | 1798527307.2 |

## probe_reliability

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 254-/24 在线检出率 | PASS | >=99.5% | 100.00% (32/32) |
| 254-/24 误报/漏报 | PASS | 误报=0, 漏报<=0.5% | 误报=0, 漏报=0 |
| 254-/24 槽位完整性 | PASS | 254 | 254 |
| 254-/24 上线收敛 | PASS | <=30s | 0.51s |
| 254-/24 快照响应 P95 | PASS | <=1500ms | 6.278ms |
| 254-/24 配置保存响应 | PASS | <=2000ms | 6.8ms |
| 254-/24 资源快照 | INFO | - | RSS=17.5MB, handles=237, DB+WAL=0.37MB, snapshot=273.4KiB |
| 254-/24 离线判定准确 | PASS | 在线=24, 无误伤 | 收敛=2.07s, 在线=24, offline事件=8/8 |
| 254-/24 离线收敛时延 | PASS | <=15s | 2.07s |
| 254-/24 恢复上线 | PASS | <=30s | 3.27s |
| 510-/23 在线检出率 | PASS | >=99.5% | 100.00% (96/96) |
| 510-/23 误报/漏报 | PASS | 误报=0, 漏报<=0.5% | 误报=0, 漏报=0 |
| 510-/23 槽位完整性 | PASS | 510 | 510 |
| 510-/23 上线收敛 | PASS | <=30s | 4.62s |
| 510-/23 快照响应 P95 | PASS | <=1500ms | 9.506ms |
| 510-/23 配置保存响应 | PASS | <=2000ms | 9.5ms |
| 510-/23 资源快照 | INFO | - | RSS=23.65MB, handles=826, DB+WAL=1.32MB, snapshot=561.2KiB |
| 510-/23 离线判定准确 | PASS | 在线=72, 无误伤 | 收敛=1.67s, 在线=72, offline事件=24/24 |
| 510-/23 离线收敛时延 | PASS | <=15s | 1.67s |
| 510-/23 恢复上线 | PASS | <=30s | 3.34s |
| 1022-/22 在线检出率 | PASS | >=99.5% | 100.00% (256/256) |
| 1022-/22 误报/漏报 | PASS | 误报=0, 漏报<=0.5% | 误报=0, 漏报=0 |
| 1022-/22 槽位完整性 | PASS | 1022 | 1022 |
| 1022-/22 上线收敛 | PASS | <=30s | 8.89s |
| 1022-/22 快照响应 P95 | PASS | <=1500ms | 16.602ms |
| 1022-/22 配置保存响应 | PASS | <=2000ms | 11.6ms |
| 1022-/22 资源快照 | INFO | - | RSS=32.47MB, handles=1754, DB+WAL=4.07MB, snapshot=1114.8KiB |
| 1022-/22 离线判定准确 | PASS | 在线=192, 无误伤 | 收敛=1.77s, 在线=192, offline事件=64/64 |
| 1022-/22 离线收敛时延 | PASS | <=15s | 1.77s |
| 1022-/22 恢复上线 | PASS | <=30s | 3.5s |
| 复测-/24 网段切换收敛 | PASS | 在线集合精确匹配 | 收敛=6.97s, devices=1022 |
| 复测-/24 设备表无重复记录 | PASS | COUNT(*)=COUNT(DISTINCT ip) 且 <=1022 | total=1022, distinct=1022 |
| 复测-/22 网段切换收敛 | PASS | 在线集合精确匹配 | 收敛=4.82s, devices=1022 |
| 复测-/22 设备表无重复记录 | PASS | COUNT(*)=COUNT(DISTINCT ip) 且 <=1022 | total=1022, distinct=1022 |

## longevity_self_clean

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 合成历史数据 | INFO | - | 400天 / 1024 IP / {'devices': 1024, 'events': 2050000, 'ip_usage': 410000, 'open_usage': 41294} |
| 启动清理历史事件 | PASS | 最旧事件 >= 清理锚点附近 | min_event_ts=1790830356357, cutoff=1790830345297 |
| 事件硬行数上限 | PASS | <= 2000000 | 456530 |
| 使用区间硬行数上限 | PASS | <= 400000 | 91548 |
| 设备硬行数上限 | PASS | <= 65536 | 1024 |
| 无孤儿使用区间 | PASS | 0 | 0 |
| 无过期开放在线段 | PASS | 0 | 0 |
| 首次清理后库体积 | INFO | - | 55.50MB |
| 滚动周期数 > 1 年 | PASS | >365天 | 420天 |
| 清理锚点逐周期推进 | PASS | cutoff 单调前进 | 1758862345297 -> 1792558345297 |
| 长期库体积有界 | PASS | <= 400MB | 峰值 98.72MB / 谷值 67.49MB |
| 长期库体积无单调爆炸 | PASS | 末期 <= 稳定期 1.8 倍 | 稳定期=86.72MB, 末期=[98.72, 98.72, 98.72] |
| 硬行数上限持续成立 | PASS | 每周期 events<=2M & usage<=400k | 峰值 events=684763, usage=132615 |
| 长期无孤儿使用时间段 | PASS | 0 | 0 |
| 大数据量读 API P95 | PASS | <=1200ms | 859.437ms |
| 配置保存+即时清理 P95 | PASS | <=4000ms | 2772.864ms |
| 库体积曲线(MB) | INFO | - | [67.49, 77.49, 86.72, 96.02, 97.77, 98.11, 98.18, 98.21, 98.25, 98.26, 98.26, 98.72, 98.72, 98.72] |
| 设备表硬上限裁剪 | PASS | 注入后>65536, 清理后<=65536 | 67024 -> 602 |

## ui_responsiveness

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| UI 测试前置快照 | PASS | 1022 槽位 | 1022, 收敛=0.42s |
| 主页 DOM 就绪 | PASS | <=2500ms | 174ms |
| 主页登录响应 | PASS | <=2000ms | 72ms |
| 主页 1022 格渲染 | PASS | <=3000ms 且格数=1022 | 179ms, slots=1022 |
| 主页首屏总就绪 | PASS | <=6000ms | 459ms |
| 主页无横向溢出 | PASS | <=2px | 0px |
| 主页 KPI 与快照一致 | PASS | 1022 | targets=1022, online=1, rate=0.1% |
| 设置未保存确认弹窗 | PASS | 出现未保存确认 | ['参数设置存在未保存的修改，确定放弃修改并关闭吗？'] |
| 设置保存并关闭响应 | PASS | <=3000ms | 104ms |
| 看板 1022 格就绪 | PASS | <=3500ms 且格数=1022 | 141ms, slots=1022 |
| 看板核心 KPI 渲染 | PASS | 已发现设备有值 | {'online': '1', 'total': '1022', 'rate': '0.1%', 'slots': 1022, 'overflow': 0, 'overflowY': 58} |
| 看板无横向溢出 | PASS | <=2px | 0px |
| 看板竖屏适配 | PASS | 无横向溢出/格子可见 | {'overflowX': 0, 'slots': 1022, 'cellW': 31, 'cellH': 31, 'visible': 1022} |
| 看板横屏低高度适配 | PASS | 无横向溢出/格子可见 | {'overflowX': 0, 'slots': 1022, 'cellW': 35, 'cellH': 35, 'visible': 1022} |
| 浏览器控制台零错误 | PASS | 0 errors | console=[], page=[] |
| WebSocket 首帧时延 | PASS | <=3000ms | 35ms (963.9KiB) |

## system_reliability

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 对外监听首装令牌要求 | PASS | needs_setup & token_required & 64hex | needs_setup=True, token_required=True, token_len=64 |
| 无令牌抢注被拒 | PASS | 401 | 401 |
| 错误令牌抢注被拒 | PASS | 401 | 401 |
| 正确令牌首装成功 | PASS | 令牌失效且已登录 | token_exists=False |
| CSP 纵深防御 | PASS | 严格 CSP | default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; base-uri 'none'; form-action 'self'; frame-ancestors 'none' |
| 未鉴权 API 拒绝 | PASS | 401 | 401 |
| 跨站 CSRF 拒绝 | PASS | 403 | 403 |
| 超大请求体拒绝 | PASS | 413/400 | 413 |
| 超大配置数组拒绝 | PASS | 400 | 400 |
| WS 超大帧拒绝 | PASS | rejected | rejected |
| 单实例锁生效 | PASS | 拒绝第二实例 | 服务启动失败 (exit=1): [2m2026-12-29T06:48:50.746365Z[0m [32m INFO[0m 数据库: G:\PING\tests\.artifacts\system-primary\lan-wat |
| 并发负载零错误 | PASS | 0% | 0.00% (60 req / 0.3s) |
| 并发负载 P95 | PASS | <=2500ms | 9.679ms |
| 重启后会话仍有效 | PASS | authenticated | {'needs_setup': False, 'authenticated': True, 'username': 'admin', 'expires_at': 1801118932466, 'setup_token_required': False} |
| 重启前进程指标 | INFO | - | {'rss_mb': 30.53, 'handles': 964, 'cpu_percent': 143.3} |
| 浸泡 RSS 无单调泄露 | PASS | <=40MB | -1.06MB |
| 浸泡句柄无泄露 | PASS | 前后中位数增长<=60 | 中位数 2725->265 (-2460), 波动=2623 |
| 浸泡数据库体积有界 | PASS | <=20MB | +0.15MB |

# LAN Watch 可靠性测试实测报告

- 生成时间：2026-12-31 11:37:10
- 被测二进制：`G:\PING\target\release\lan-watch.exe`
- 总体结论：**全部 PASS**

| 场景 | PASS | FAIL | 耗时(s) |
| --- | ---: | ---: | ---: |
| probe_reliability | 31 | 0 | 443.9 |
| longevity_self_clean | 15 | 0 | 401.4 |
| ui_responsiveness | 16 | 0 | 152.2 |
| system_reliability | 17 | 0 | 148.2 |
| planning_audit | 20 | 0 | 23.4 |
| usability_features | 13 | 0 | 20.0 |

## probe_reliability

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 254-/24 在线检出率 | PASS | >=99.5% | 100.00% (32/32) |
| 254-/24 误报/漏报 | PASS | 误报=0, 漏报<=0.5% | 误报=0, 漏报=0 |
| 254-/24 槽位完整性 | PASS | 254 | 254 |
| 254-/24 上线收敛 | PASS | <=30s | 0.51s |
| 254-/24 快照响应 P95 | PASS | <=1500ms | 5.533ms |
| 254-/24 配置保存响应 | PASS | <=2000ms | 7.4ms |
| 254-/24 资源快照 | INFO | - | RSS=17.48MB, handles=235, DB+WAL=0.37MB, snapshot=303.9KiB |
| 254-/24 离线判定准确 | PASS | 在线=24, 无误伤 | 收敛=2.05s, 在线=24, offline事件=8/8 |
| 254-/24 离线收敛时延 | PASS | <=15s | 2.05s |
| 254-/24 恢复上线 | PASS | <=30s | 3.28s |
| 510-/23 在线检出率 | PASS | >=99.5% | 100.00% (96/96) |
| 510-/23 误报/漏报 | PASS | 误报=0, 漏报<=0.5% | 误报=0, 漏报=0 |
| 510-/23 槽位完整性 | PASS | 510 | 510 |
| 510-/23 上线收敛 | PASS | <=30s | 4.63s |
| 510-/23 快照响应 P95 | PASS | <=1500ms | 25.845ms |
| 510-/23 配置保存响应 | PASS | <=2000ms | 9.1ms |
| 510-/23 资源快照 | INFO | - | RSS=24.03MB, handles=825, DB+WAL=1.32MB, snapshot=622.2KiB |
| 510-/23 离线判定准确 | PASS | 在线=72, 无误伤 | 收敛=1.71s, 在线=72, offline事件=24/24 |
| 510-/23 离线收敛时延 | PASS | <=15s | 1.71s |
| 510-/23 恢复上线 | PASS | <=30s | 3.35s |
| 1022-/22 在线检出率 | PASS | >=99.5% | 100.00% (256/256) |
| 1022-/22 误报/漏报 | PASS | 误报=0, 漏报<=0.5% | 误报=0, 漏报=0 |
| 1022-/22 槽位完整性 | PASS | 1022 | 1022 |
| 1022-/22 上线收敛 | PASS | <=30s | 8.43s |
| 1022-/22 快照响应 P95 | PASS | <=1500ms | 17.275ms |
| 1022-/22 配置保存响应 | PASS | <=2000ms | 36.1ms |
| 1022-/22 资源快照 | INFO | - | RSS=32.69MB, handles=1673, DB+WAL=3.95MB, snapshot=1237.2KiB |
| 1022-/22 离线判定准确 | PASS | 在线=192, 无误伤 | 收敛=1.75s, 在线=192, offline事件=64/64 |
| 1022-/22 离线收敛时延 | PASS | <=15s | 1.75s |
| 1022-/22 恢复上线 | PASS | <=30s | 3.51s |
| 复测-/24 网段切换收敛 | PASS | 在线集合精确匹配 | 收敛=4.27s, devices=1022 |
| 复测-/24 设备表无重复记录 | PASS | COUNT(*)=COUNT(DISTINCT ip) 且 <=1022 | total=1022, distinct=1022 |
| 复测-/22 网段切换收敛 | PASS | 在线集合精确匹配 | 收敛=5.36s, devices=1022 |
| 复测-/22 设备表无重复记录 | PASS | COUNT(*)=COUNT(DISTINCT ip) 且 <=1022 | total=1022, distinct=1022 |

## longevity_self_clean

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 合成历史数据 | INFO | - | 400天 / 1024 IP / {'devices': 1024, 'events': 2050000, 'ip_usage': 410000, 'open_usage': 41294} |
| 启动清理历史事件 | PASS | 最旧事件 >= 清理锚点附近 | min_event_ts=1790991519963, cutoff=1790991508903 |
| 事件硬行数上限 | PASS | <= 2000000 | 456530 |
| 使用区间硬行数上限 | PASS | <= 400000 | 91548 |
| 设备硬行数上限 | PASS | <= 65536 | 1024 |
| 无孤儿使用区间 | PASS | 0 | 0 |
| 无过期开放在线段 | PASS | 0 | 0 |
| 首次清理后库体积 | INFO | - | 55.50MB |
| 滚动周期数 > 1 年 | PASS | >365天 | 420天 |
| 清理锚点逐周期推进 | PASS | cutoff 单调前进 | 1759023508903 -> 1792719508903 |
| 长期库体积有界 | PASS | <= 400MB | 峰值 98.72MB / 谷值 67.49MB |
| 长期库体积无单调爆炸 | PASS | 末期 <= 稳定期 1.8 倍 | 稳定期=86.72MB, 末期=[98.72, 98.72, 98.72] |
| 硬行数上限持续成立 | PASS | 每周期 events<=2M & usage<=400k | 峰值 events=684763, usage=132615 |
| 长期无孤儿使用时间段 | PASS | 0 | 0 |
| 大数据量读 API P95 | PASS | <=1200ms | 772.38ms |
| 配置保存+即时清理 P95 | PASS | <=4000ms | 2715.256ms |
| 库体积曲线(MB) | INFO | - | [67.49, 77.49, 86.72, 96.02, 97.77, 98.11, 98.18, 98.21, 98.25, 98.26, 98.26, 98.72, 98.72, 98.72] |
| 设备表硬上限裁剪 | PASS | 注入后>65536, 清理后<=65536 | 67024 -> 602 |

## ui_responsiveness

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| UI 测试前置快照 | PASS | 1022 槽位 | 1022, 收敛=0.41s |
| 主页 DOM 就绪 | PASS | <=2500ms | 186ms |
| 主页登录响应 | PASS | <=2000ms | 71ms |
| 主页 1022 格渲染 | PASS | <=3000ms 且格数=1022 | 158ms, slots=1022 |
| 主页首屏总就绪 | PASS | <=6000ms | 452ms |
| 主页无横向溢出 | PASS | <=2px | 0px |
| 主页 KPI 与快照一致 | PASS | 1022 | targets=1022, online=1, rate=0.1% |
| 设置未保存确认弹窗 | PASS | 出现未保存确认 | ['参数设置存在未保存的修改，确定放弃修改并关闭吗？'] |
| 设置保存并关闭响应 | PASS | <=3000ms | 119ms |
| 看板 1022 格就绪 | PASS | <=3500ms 且格数=1022 | 144ms, slots=1022 |
| 看板核心 KPI 渲染 | PASS | 已发现设备有值 | {'online': '1', 'total': '1022', 'rate': '0.1%', 'slots': 1022, 'overflow': 0, 'overflowY': 58} |
| 看板无横向溢出 | PASS | <=2px | 0px |
| 看板竖屏适配 | PASS | 无横向溢出/格子可见 | {'overflowX': 0, 'slots': 1022, 'cellW': 31, 'cellH': 31, 'visible': 1022} |
| 看板横屏低高度适配 | PASS | 无横向溢出/格子可见 | {'overflowX': 0, 'slots': 1022, 'cellW': 35, 'cellH': 35, 'visible': 1022} |
| 浏览器控制台零错误 | PASS | 0 errors | console=[], page=[] |
| WebSocket 首帧时延 | PASS | <=3000ms | 46ms (1074.7KiB) |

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
| 单实例锁生效 | PASS | 拒绝第二实例 | 服务启动失败 (exit=1): [2m2026-12-31T03:34:41.884589Z[0m [32m INFO[0m 数据库: G:\PING\tests\.artifacts\system-primary\lan-wat |
| 并发负载零错误 | PASS | 0% | 0.00% (60 req / 0.3s) |
| 并发负载 P95 | PASS | <=2500ms | 13.296ms |
| 重启后会话仍有效 | PASS | authenticated | {'needs_setup': False, 'authenticated': True, 'username': 'admin', 'expires_at': 1801280083532, 'setup_token_required': False} |
| 重启前进程指标 | INFO | - | {'rss_mb': 30.36, 'handles': 938, 'cpu_percent': 186.4} |
| 浸泡 RSS 无单调泄露 | PASS | <=40MB | +1.05MB |
| 浸泡句柄无泄露 | PASS | 前后中位数增长<=150 | 中位数 2731->272 (-2459), 波动=2595 |
| 浸泡数据库体积有界 | PASS | <=20MB | +0.17MB |

## planning_audit

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 审计前置探测收敛 | PASS | 32 台模拟在线全部检出 | 0.52s |
| 审计覆盖六类差异 | PASS | 六类差异全部出现 | {'mac_conflict': 2, 'mac_mismatch': 1, 'disabled_online': 1, 'reserved_online': 1, 'unplanned_online': 29, 'planned_offline': 1} |
| 全局同 MAC 冲突检出 | PASS | 冲突双方各 1 条 | 2 |
| 审计响应 P95 | PASS | <=500ms | 2.454ms |
| 格子告警注入 127.0.0.1 | PASS | binding_warning 非空 | MAC 冲突：02:00:00:00:00:01 同时出现在 127.0.0.1、127.0.0.106 |
| 格子告警注入 127.0.0.106 | PASS | binding_warning 非空 | MAC 冲突：02:00:00:00:00:01 同时出现在 127.0.0.1、127.0.0.106 |
| 格子告警注入 127.0.0.113 | PASS | binding_warning 非空 | 绑定不符：127.0.0.113 实际 MAC 为 02:00:00:00:00:21，与绑定 AA:BB:CC:DD:EE:21 不一致 |
| 格子告警注入 127.0.0.120 | PASS | binding_warning 非空 | 规划违规：禁用 IP 127.0.0.120 实际在线 |
| 格子告警注入 127.0.0.127 | PASS | binding_warning 非空 | 规划违规：保留 IP 127.0.0.127 实际在线 |
| 备注接口返回规划状态 | PASS | disabled / reserved | disabled / reserved |
| 按实测修正绑定后告警消除 | PASS | mac_mismatch 不再包含 127.0.0.113 | 0 |
| 批量纳入规划 | PASS | 新增 assigned 标签 | ok |
| 批量处理后违规在线消除 | PASS | 禁用/保留在线差异消失 | 0 |
| 批量接口 P95 | PASS | <=1500ms | 2.744ms |
| 非法批量动作拒绝 | PASS | 400 | 400 |
| 审计抽屉打开响应 | PASS | <=1000ms 且差异行>=4 | 145ms, rows=32, high=2 |
| UI 批量操作回执 | PASS | 回执包含已处理 | 已处理 2 个 IP |
| 绑定不符格子闪烁样式 | PASS | >0 | 2 |
| 规划抽屉状态表单与标签 | PASS | 存在状态下拉与状态标签 | select=True, tags=5 |
| UI 零控制台错误 | PASS | 0 | [] |

## usability_features

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 功能前置探测收敛 | PASS | 24 台全部检出 | 0.51s |
| OUI 厂商标识 | PASS | 00:0C:29 → VMware | VMware |
| ARP 黄态槽位标记 | PASS | arp_only=true | arp_only=True, method=arp |
| 设备 CSV 导出 | PASS | 200 + attachment | 200, attachment; filename="lan-watch-devices-20261231-113651.csv" |
| CSV 转义正确 | PASS | BOM + 引号转义 + 全量行数 | 行数=255, 转义=True |
| 公式注入防护抽查 | INFO | - | 0 行含受保护前导符号 |
| 设备 JSON 导出 | PASS | 200 + 数组 + vendor/plan_status 字段 | 200, 254 条 |
| 审计 JSON 导出 | PASS | items+summary | 200, items=23 |
| 审计 CSV 导出 | PASS | 表头含 kind | 200 |
| 非法导出格式拒绝 | PASS | 400 | 400 |
| 导出响应时延 P95 | PASS | <=800ms | 1.267ms |
| 新设备 Webhook 通知 | PASS | 每 IP 恰好一次且包含新开监听 | hits=25, unique=25, payload=[{'event': 'new_device', 'ip': '127.0.0.1', 'mac': None, 'ts': 1798688210961}] |
| Webhook 关闭后静默 | PASS | 无新增通知 | hits=25 |
| 空状态引导卡 | PASS | 可见且列出本机网卡段 | visible=True, chips=3 |

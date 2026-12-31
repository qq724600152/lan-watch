# LAN Watch 可靠性测试实测报告

- 生成时间：2026-12-31 14:45:05
- 被测二进制：`G:\PING\target\release\lan-watch.exe`
- 总体结论：**全部 PASS**

| 场景 | PASS | FAIL | 耗时(s) |
| --- | ---: | ---: | ---: |
| probe_reliability | 31 | 0 | 504.4 |
| longevity_self_clean | 15 | 0 | 457.0 |
| ui_responsiveness | 16 | 0 | 172.4 |
| system_reliability | 17 | 0 | 168.5 |
| planning_audit | 20 | 0 | 43.6 |
| usability_features | 14 | 0 | 40.2 |
| cert_monitoring | 24 | 0 | 18.8 |

## probe_reliability

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 254-/24 在线检出率 | PASS | >=99.5% | 100.00% (32/32) |
| 254-/24 误报/漏报 | PASS | 误报=0, 漏报<=0.5% | 误报=0, 漏报=0 |
| 254-/24 槽位完整性 | PASS | 254 | 254 |
| 254-/24 上线收敛 | PASS | <=30s | 0.51s |
| 254-/24 快照响应 P95 | PASS | <=1500ms | 16.467ms |
| 254-/24 配置保存响应 | PASS | <=2000ms | 13.9ms |
| 254-/24 资源快照 | INFO | - | RSS=18.27MB, handles=243, DB+WAL=0.40MB, snapshot=303.9KiB |
| 254-/24 离线判定准确 | PASS | 在线=24, 无误伤 | 收敛=2.05s, 在线=24, offline事件=8/8 |
| 254-/24 离线收敛时延 | PASS | <=15s | 2.05s |
| 254-/24 恢复上线 | PASS | <=30s | 3.28s |
| 510-/23 在线检出率 | PASS | >=99.5% | 100.00% (96/96) |
| 510-/23 误报/漏报 | PASS | 误报=0, 漏报<=0.5% | 误报=0, 漏报=0 |
| 510-/23 槽位完整性 | PASS | 510 | 510 |
| 510-/23 上线收敛 | PASS | <=30s | 4.7s |
| 510-/23 快照响应 P95 | PASS | <=1500ms | 33.746ms |
| 510-/23 配置保存响应 | PASS | <=2000ms | 12.3ms |
| 510-/23 资源快照 | INFO | - | RSS=24.82MB, handles=840, DB+WAL=1.34MB, snapshot=621.9KiB |
| 510-/23 离线判定准确 | PASS | 在线=72, 无误伤 | 收敛=1.7s, 在线=72, offline事件=24/24 |
| 510-/23 离线收敛时延 | PASS | <=15s | 1.7s |
| 510-/23 恢复上线 | PASS | <=30s | 3.38s |
| 1022-/22 在线检出率 | PASS | >=99.5% | 100.00% (256/256) |
| 1022-/22 误报/漏报 | PASS | 误报=0, 漏报<=0.5% | 误报=0, 漏报=0 |
| 1022-/22 槽位完整性 | PASS | 1022 | 1022 |
| 1022-/22 上线收敛 | PASS | <=30s | 7.96s |
| 1022-/22 快照响应 P95 | PASS | <=1500ms | 18.494ms |
| 1022-/22 配置保存响应 | PASS | <=2000ms | 16.8ms |
| 1022-/22 资源快照 | INFO | - | RSS=34.15MB, handles=1830, DB+WAL=3.78MB, snapshot=1237.0KiB |
| 1022-/22 离线判定准确 | PASS | 在线=192, 无误伤 | 收敛=1.82s, 在线=192, offline事件=64/64 |
| 1022-/22 离线收敛时延 | PASS | <=15s | 1.82s |
| 1022-/22 恢复上线 | PASS | <=30s | 3.08s |
| 复测-/24 网段切换收敛 | PASS | 在线集合精确匹配 | 收敛=10.19s, devices=1022 |
| 复测-/24 设备表无重复记录 | PASS | COUNT(*)=COUNT(DISTINCT ip) 且 <=1022 | total=1022, distinct=1022 |
| 复测-/22 网段切换收敛 | PASS | 在线集合精确匹配 | 收敛=4.92s, devices=1022 |
| 复测-/22 设备表无重复记录 | PASS | COUNT(*)=COUNT(DISTINCT ip) 且 <=1022 | total=1022, distinct=1022 |

## longevity_self_clean

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 合成历史数据 | INFO | - | 400天 / 1024 IP / {'devices': 1024, 'events': 2050000, 'ip_usage': 410000, 'open_usage': 41294} |
| 启动清理历史事件 | PASS | 最旧事件 >= 清理锚点附近 | min_event_ts=1791002739674, cutoff=1791002728614 |
| 事件硬行数上限 | PASS | <= 2000000 | 456530 |
| 使用区间硬行数上限 | PASS | <= 400000 | 91548 |
| 设备硬行数上限 | PASS | <= 65536 | 1024 |
| 无孤儿使用区间 | PASS | 0 | 0 |
| 无过期开放在线段 | PASS | 0 | 0 |
| 首次清理后库体积 | INFO | - | 55.52MB |
| 滚动周期数 > 1 年 | PASS | >365天 | 420天 |
| 清理锚点逐周期推进 | PASS | cutoff 单调前进 | 1759034728614 -> 1792730728614 |
| 长期库体积有界 | PASS | <= 400MB | 峰值 98.75MB / 谷值 67.53MB |
| 长期库体积无单调爆炸 | PASS | 末期 <= 稳定期 1.8 倍 | 稳定期=86.74MB, 末期=[98.75, 98.75, 98.75] |
| 硬行数上限持续成立 | PASS | 每周期 events<=2M & usage<=400k | 峰值 events=684763, usage=132615 |
| 长期无孤儿使用时间段 | PASS | 0 | 0 |
| 大数据量读 API P95 | PASS | <=1200ms | 961.024ms |
| 配置保存+即时清理 P95 | PASS | <=4000ms | 2766.995ms |
| 库体积曲线(MB) | INFO | - | [67.53, 77.52, 86.74, 96.04, 97.8, 98.14, 98.2, 98.23, 98.29, 98.29, 98.29, 98.75, 98.75, 98.75] |
| 设备表硬上限裁剪 | PASS | 注入后>65536, 清理后<=65536 | 67024 -> 602 |

## ui_responsiveness

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| UI 测试前置快照 | PASS | 1022 槽位 | 1022, 收敛=0.42s |
| 主页 DOM 就绪 | PASS | <=2500ms | 190ms |
| 主页登录响应 | PASS | <=2000ms | 78ms |
| 主页 1022 格渲染 | PASS | <=3000ms 且格数=1022 | 165ms, slots=1022 |
| 主页首屏总就绪 | PASS | <=6000ms | 472ms |
| 主页无横向溢出 | PASS | <=2px | 0px |
| 主页 KPI 与快照一致 | PASS | 1022 | targets=1022, online=1, rate=0.1% |
| 设置未保存确认弹窗 | PASS | 出现未保存确认 | ['参数设置存在未保存的修改，确定放弃修改并关闭吗？'] |
| 设置保存并关闭响应 | PASS | <=3000ms | 75ms |
| 看板 1022 格就绪 | PASS | <=3500ms 且格数=1022 | 157ms, slots=1022 |
| 看板核心 KPI 渲染 | PASS | 已发现设备有值 | {'online': '1', 'total': '1022', 'rate': '0.1%', 'slots': 1022, 'overflow': 0, 'overflowY': 58} |
| 看板无横向溢出 | PASS | <=2px | 0px |
| 看板竖屏适配 | PASS | 无横向溢出/格子可见 | {'overflowX': 0, 'slots': 1022, 'cellW': 31, 'cellH': 31, 'visible': 1022} |
| 看板横屏低高度适配 | PASS | 无横向溢出/格子可见 | {'overflowX': 0, 'slots': 1022, 'cellW': 35, 'cellH': 35, 'visible': 1022} |
| 浏览器控制台零错误 | PASS | 0 errors | console=[], page=[] |
| WebSocket 首帧时延 | PASS | <=3000ms | 46ms (1074.8KiB) |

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
| 单实例锁生效 | PASS | 拒绝第二实例 | 服务启动失败 (exit=1): [2m2026-12-31T06:42:16.892988Z[0m [32m INFO[0m 数据库: G:\PING\tests\.artifacts\system-primary\lan-wat |
| 并发负载零错误 | PASS | 0% | 0.00% (60 req / 0.4s) |
| 并发负载 P95 | PASS | <=2500ms | 13.493ms |
| 重启后会话仍有效 | PASS | authenticated | {'needs_setup': False, 'authenticated': True, 'username': 'admin', 'expires_at': 1801291338593, 'setup_token_required': False} |
| 重启前进程指标 | INFO | - | {'rss_mb': 30.6, 'handles': 992, 'cpu_percent': 184.8} |
| 浸泡 RSS 无单调泄露 | PASS | <=40MB | -3.60MB |
| 浸泡句柄无泄露 | PASS | 前后中位数增长<=150 | 中位数 2732->219 (-2513), 波动=2666 |
| 浸泡数据库体积有界 | PASS | <=20MB | +0.13MB |

## planning_audit

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 审计前置探测收敛 | PASS | 32 台模拟在线全部检出 | 0.51s |
| 审计覆盖六类差异 | PASS | 六类差异全部出现 | {'mac_conflict': 2, 'mac_mismatch': 1, 'disabled_online': 1, 'reserved_online': 1, 'unplanned_online': 29, 'planned_offline': 1} |
| 全局同 MAC 冲突检出 | PASS | 冲突双方各 1 条 | 2 |
| 审计响应 P95 | PASS | <=500ms | 1.481ms |
| 格子告警注入 127.0.0.1 | PASS | binding_warning 非空 | MAC 冲突：02:00:00:00:00:01 同时出现在 127.0.0.1、127.0.0.106 |
| 格子告警注入 127.0.0.106 | PASS | binding_warning 非空 | MAC 冲突：02:00:00:00:00:01 同时出现在 127.0.0.1、127.0.0.106 |
| 格子告警注入 127.0.0.113 | PASS | binding_warning 非空 | 绑定不符：127.0.0.113 实际 MAC 为 02:00:00:00:00:21，与绑定 AA:BB:CC:DD:EE:21 不一致 |
| 格子告警注入 127.0.0.120 | PASS | binding_warning 非空 | 规划违规：禁用 IP 127.0.0.120 实际在线 |
| 格子告警注入 127.0.0.127 | PASS | binding_warning 非空 | 规划违规：保留 IP 127.0.0.127 实际在线 |
| 备注接口返回规划状态 | PASS | disabled / reserved | disabled / reserved |
| 按实测修正绑定后告警消除 | PASS | mac_mismatch 不再包含 127.0.0.113 | 0 |
| 批量纳入规划 | PASS | 新增 assigned 标签 | ok |
| 批量处理后违规在线消除 | PASS | 禁用/保留在线差异消失 | 0 |
| 批量接口 P95 | PASS | <=1500ms | 2.993ms |
| 非法批量动作拒绝 | PASS | 400 | 400 |
| 审计抽屉打开响应 | PASS | <=1000ms 且差异行>=4 | 136ms, rows=32, high=2 |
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
| 设备 CSV 导出 | PASS | 200 + attachment | 200, attachment; filename="lan-watch-devices-20261231-144426.csv" |
| CSV 转义正确 | PASS | BOM + 引号转义 + 全量行数 | 行数=255, 转义=True |
| 公式注入防护抽查 | INFO | - | 0 行含受保护前导符号 |
| 设备 JSON 导出 | PASS | 200 + 数组 + vendor/plan_status 字段 | 200, 254 条 |
| 审计 JSON 导出 | PASS | items+summary | 200, items=23 |
| 审计 CSV 导出 | PASS | 表头含 kind | 200 |
| 非法导出格式拒绝 | PASS | 400 | 400 |
| 导出响应时延 P95 | PASS | <=800ms | 1.053ms |
| 新设备 Webhook 通知 | PASS | 每 IP 恰好一次且包含新开监听 | hits=25, unique=25, payload=[{'event': 'new_device', 'ip': '127.0.0.1', 'mac': None, 'ts': 1798699465985}] |
| Webhook 关闭后静默 | PASS | 无新增通知 | hits=25 |
| 换目录启动保留扫描网段 | PASS | subnets 保留且 data_dir 锚定 exe 目录 | subnets=['127.0.0.0/30'], data_dir=G:\PING\tests\.artifacts\features-portable\data |
| 空状态引导卡 | PASS | 可见且列出本机网卡段 | visible=True, chips=3 |

## cert_monitoring

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 保存监测目标并触发检查 | PASS | 200 | 200: {"affected":4,"message":"已保存 4 个证书监测目标并立即开始检查","ok":true} |
| 四类状态全部产出 | PASS | ok/warn/critical/error | {'127.0.0.1:1': 'error', '127.0.0.1:16321': 'ok', '127.0.0.1:16322': 'warn', '127.0.0.1:16323': 'critical'} |
| 正常证书信息完整 | PASS | subject/issuer/days/san/fingerprint | severity=ok, days=90, fp_len=95 |
| 将到期分级（黄） | PASS | warn 且 15~20 天 | warn, 20天 |
| 紧急分级（橙红闪烁） | PASS | critical ≤7 天 | critical, 5天 |
| 失败目标给出原因 | PASS | error + 原因 | error: 探测失败: TCP 连接失败: 由于目标计算机积极拒绝，无法连接。 (os error 10061) |
| 汇总计数与最紧急天数 | PASS | {'critical': 1, 'error': 1, 'expired': 0, 'min_days_left': 5, 'ok': 1, 'total': 4, 'warn': 1} | {'critical': 1, 'error': 1, 'expired': 0, 'min_days_left': 5, 'ok': 1, 'total': 4, 'warn': 1} |
| 手动单目标检查 | PASS | 200 + warn | 200: {"ok":true,"severity":"warn","status":{"days_left":20,"error":null,"fingerprint":"B8:FB:F5:E7:9F:14:30:99:FD:4F:E7:50:CF:C6:CC:83:88:1F:EC:2E:69:F1:0C:09:11:C2: |
| 全量替换与幽灵清理 | PASS | 仅剩 1 个目标 | {'critical': 0, 'error': 0, 'expired': 0, 'min_days_left': 90, 'ok': 1, 'total': 1, 'warn': 0} |
| 顶栏证书徽标告警 | PASS | 含 ⚠ 与数量 | 证书监测 ⚠ 2 |
| 证书抽屉打开 | PASS | <=1500ms | 56ms, rows=4 |
| 分色徽标渲染 | PASS | ok/warn/critical/error 四色 | ['cert-badge sev-error', 'cert-badge sev-not_applicable', 'cert-badge sev-ok', 'cert-badge sev-not_applicable', 'cert-badge sev-warn', 'cert-badge sev-not_applicable', 'cert-badge sev-critical', 'cert-badge sev-not_applicable'] |
| 紧急/过期行闪烁 | PASS | >=1 | 1 |
| 域名四态全部产出 | PASS | ok/expired/error/not_applicable | {'127.0.0.1': 'not_applicable', 'bad.local': 'error', 'expired.local': 'expired', 'good.local': 'ok'} |
| 域名到期与天数 | PASS | ok 且 ≥399 天 | ok, 399天 |
| DNS 服务商识别（Cloudflare） | PASS | Cloudflare + ns 列表 | Cloudflare, ns=['ns1.cloudflare.com', 'ns2.cloudflare.com'] |
| 域名过期分级（红） | PASS | expired 负天数 | expired, -10天 |
| 坏数据不编造 | PASS | error + 明确原因 | error: 注册局未提供到期日期（该 TLD 暂不支持） |
| IP 目标不适用 | PASS | not_applicable（按 host 合成） | not_applicable |
| 成功数据可靠写入 | PASS | bad.local → ok | ok |
| 失败不污染已有数据 | PASS | 好数据保持 + error_count/last_error 记录 | severity=ok, errors=1 |
| UI 域名分色与 DNS 服务商 | PASS | 域名徽标分色 + Cloudflare 可见 | ['cert-badge sev-not_applicable|域名 非域名', 'cert-badge sev-ok|域名 正常', 'cert-badge sev-expired|域名 已过期'] |
| 域名紧急行闪烁 | PASS | >=1 | 1 |
| UI 零控制台错误 | PASS | 0 | [] |

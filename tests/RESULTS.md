# LAN Watch 可靠性测试实测报告

- 生成时间：2026-12-31 15:54:16
- 被测二进制：`G:\PING\target\release\lan-watch.exe`
- 总体结论：**全部 PASS**

| 场景 | PASS | FAIL | 耗时(s) |
| --- | ---: | ---: | ---: |
| cert_monitoring | 25 | 0 | 36.7 |

## cert_monitoring

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 保存监测目标并触发检查 | PASS | 200 | 200: {"affected":4,"message":"已保存 4 个证书监测目标并立即开始检查","ok":true} |
| 四类状态全部产出 | PASS | ok/warn/critical/error | {'127.0.0.1:1': 'error', '127.0.0.1:26778': 'ok', '127.0.0.1:26779': 'warn', '127.0.0.1:26780': 'critical'} |
| 正常证书信息完整 | PASS | subject/issuer/days/san/fingerprint | severity=ok, days=90, fp_len=95 |
| 将到期分级（黄） | PASS | warn 且 15~20 天 | warn, 20天 |
| 紧急分级（橙红闪烁） | PASS | critical ≤7 天 | critical, 5天 |
| 失败目标给出原因 | PASS | error + 原因 | error: 探测失败: TCP 连接失败: 由于目标计算机积极拒绝，无法连接。 (os error 10061) |
| 汇总计数与最紧急天数 | PASS | {'critical': 1, 'error': 1, 'expired': 0, 'min_days_left': 5, 'ok': 1, 'total': 4, 'warn': 1} | {'critical': 1, 'error': 1, 'expired': 0, 'min_days_left': 5, 'ok': 1, 'total': 4, 'warn': 1} |
| 手动单目标检查 | PASS | 200 + warn | 200: {"ok":true,"severity":"warn","status":{"days_left":20,"error":null,"fingerprint":"AF:5F:6A:93:19:DA:7D:35:22:5B:BA:1A:B0:B8:BC:98:55:C2:46:FD:63:3F:A8:F8:1B:DF: |
| 全量替换与幽灵清理 | PASS | 仅剩 1 个目标 | {'critical': 0, 'error': 0, 'expired': 0, 'min_days_left': 90, 'ok': 1, 'total': 1, 'warn': 0} |
| 顶栏证书徽标告警 | PASS | 含 ⚠ 与数量 | 证书监测 ⚠ 2 |
| 证书监测页打开 | PASS | <=1500ms | 58ms, rows=4 |
| 分色徽标渲染 | PASS | ok/warn/critical/error 四色 | ['badge sev-error', 'badge sev-ok', 'badge sev-warn', 'badge sev-critical'] |
| 紧急/过期行闪烁 | PASS | >=1 | 1 |
| 域名四态全部产出 | PASS | ok/expired/error/not_applicable | {'127.0.0.1': 'not_applicable', 'bad.local': 'error', 'expired.local': 'expired', 'good.local': 'ok'} |
| 域名到期与天数 | PASS | ok 且 ≥399 天 | ok, 399天 |
| DNS 服务商识别（Cloudflare） | PASS | Cloudflare + ns 列表 | Cloudflare, ns=['ns1.cloudflare.com', 'ns2.cloudflare.com'] |
| 域名过期分级（红） | PASS | expired 负天数 | expired, -10天 |
| 坏数据不编造 | PASS | error + 明确原因 | error: 全部数据源失败（共 2 个）: http://127.0.0.1:26770/domain/bad.local: 注册局未提供到期日期（该 TLD 暂不支持）；WHOIS: WHOIS 查询超时（>20s） |
| IP 目标不适用 | PASS | not_applicable（按 host 合成） | not_applicable |
| 成功数据可靠写入 | PASS | bad.local → ok | ok |
| 失败不污染已有数据 | PASS | 好数据保持 + error_count/last_error 记录 | severity=ok, errors=1 |
| UI 域名分色与 DNS 服务商 | PASS | 域名徽标分色 + Cloudflare 可见 | ['badge sev-ok|证书 · 正常', 'badge sev-error|证书 · 检查失败', 'badge sev-ok|域名 · 正常', 'badge sev-error|证书 · 检查失败'] |
| 域名紧急行闪烁 | PASS | >=1 | 1 |
| 独立页面无抽屉 | PASS | cert-overlay 不存在 | ok |
| UI 零控制台错误 | PASS | 0 | [] |

# LAN Watch 可靠性测试实测报告

- 生成时间：2026-12-31 17:03:51
- 被测二进制：`G:\PING\target\release\lan-watch.exe`
- 总体结论：**全部 PASS**

| 场景 | PASS | FAIL | 耗时(s) |
| --- | ---: | ---: | ---: |
| cert_monitoring | 54 | 0 | 281.5 |

## cert_monitoring

| 检查项 | 结果 | 预期 | 实测 |
| --- | --- | --- | --- |
| 保存监测目标并触发检查 | PASS | 200 | 200: {"affected":4,"message":"已保存 4 个证书监测目标并立即开始检查","ok":true} |
| 四类状态全部产出 | PASS | ok/warn/critical/error | {'127.0.0.1:1': 'error', '127.0.0.1:18945': 'ok', '127.0.0.1:18946': 'warn', '127.0.0.1:18947': 'critical'} |
| 正常证书信息完整 | PASS | subject/issuer/days/san/fingerprint | severity=ok, days=90, fp_len=95 |
| 将到期分级（黄） | PASS | warn 且 15~20 天 | warn, 20天 |
| 紧急分级（橙红闪烁） | PASS | critical ≤7 天 | critical, 5天 |
| 失败目标给出原因 | PASS | error + 原因 | error: 探测失败: TCP 连接失败: 由于目标计算机积极拒绝，无法连接。 (os error 10061) |
| 汇总计数与最紧急天数 | PASS | {'critical': 1, 'error': 1, 'expired': 0, 'min_days_left': 5, 'ok': 1, 'total': 4, 'warn': 1} | {'critical': 1, 'error': 1, 'expired': 0, 'min_days_left': 5, 'ok': 1, 'total': 4, 'warn': 1} |
| 手动单目标检查 | PASS | 200 + warn | 200: {"ok":true,"severity":"warn","status":{"days_left":20,"error":null,"fingerprint":"5C:ED:9C:AF:8A:7D:B3:00:B2:DB:65:42:12:50:5C:0A:50:10:7E:60:B5:6B:40:E8:DF:C5: |
| 全量替换与幽灵清理 | PASS | 仅剩 1 个目标 | {'critical': 0, 'error': 0, 'expired': 0, 'min_days_left': 90, 'ok': 1, 'total': 1, 'warn': 0} |
| 顶栏证书徽标告警 | PASS | 含 ⚠ 与数量 | 证书监测 ⚠ 2 |
| 证书监测页打开 | PASS | <=1500ms | 60ms, rows=4 |
| 分色徽标渲染 | PASS | ok/warn/critical/error 四色 | ['badge sev-error', 'badge sev-ok', 'badge sev-warn', 'badge sev-critical'] |
| 紧急/过期行闪烁 | PASS | >=1 | 1 |
| 域名四态全部产出 | PASS | ok/expired/error/not_applicable | {'127.0.0.1': 'not_applicable', 'bad.local': 'error', 'expired.local': 'expired', 'good.local': 'ok'} |
| 域名到期与天数 | PASS | ok 且 ≥399 天 | ok, 399天 |
| DNS 服务商识别（Cloudflare） | PASS | Cloudflare + ns 列表 | Cloudflare, ns=['ns1.cloudflare.com', 'ns2.cloudflare.com'] |
| 域名过期分级（红） | PASS | expired 负天数 | expired, -10天 |
| 坏数据不编造 | PASS | error + 明确原因 | error: 全部数据源失败（共 2 个）: http://127.0.0.1:18935/domain/bad.local: 注册局未提供到期日期（该 TLD 暂不支持）；WHOIS: WHOIS 查询超时（>20s） |
| IP 目标不适用 | PASS | not_applicable（按 host 合成） | not_applicable |
| 成功数据可靠写入 | PASS | bad.local → ok | ok |
| 失败不污染已有数据 | PASS | 好数据保持 + error_count/last_error 记录 | severity=ok, errors=1 |
| UI 域名分色与 DNS 服务商 | PASS | 域名徽标分色 + Cloudflare 可见 | ['badge sev-ok|证书 · 正常', 'badge sev-error|证书 · 检查失败', 'badge sev-ok|域名 · 正常', 'badge sev-error|证书 · 检查失败'] |
| 域名紧急行闪烁 | PASS | >=1 | 1 |
| 独立页面无抽屉 | PASS | cert-overlay 不存在 | ok |
| 256 目标写入（达上限） | PASS | affected=256 | 200: {"affected":256,"message":"已保存 256 个证书监测目标并立即开始检查","ok":true} |
| 257 目标拒绝 | PASS | 400 | 400 |
| 重复目标去重 | PASS | affected=10 | 10 |
| 256 目标全部建档并检查 | PASS | total=256, 240 域名全部有真实数据, 证书全部有时间戳 | total=256, domains=240 |
| 大规模数据逐条正确 | PASS | 240 条 severity 与 mock 一一对应 | 不一致 0 条: [] |
| 规模分级分布正确 | PASS | 每级 48 条 | {'ok': 48, 'warn': 48, 'critical': 48, 'expired': 48, 'error': 48} |
| 256 行渲染完整且有序 | PASS | 256 行(字典序), 首行=127.0.0.1:50000, 末行=scale99.test | 首行=127.0.0.1:50000, 末行=scale99.test |
| 256 行渲染时延 | PASS | <=2000ms | 113ms |
| 长列表可滚动到底 | PASS | 可滚至末行 | bottom_ok=True |
| 域名问题筛选（144 行） | PASS | 144 | 144 |
| 筛选恢复全部 | PASS | 256 | 256 |
| 规模下 API 读取 P95 | PASS | <=500ms | 8.629ms |
| 规模下零控制台错误 | PASS | 0 | [] |
| UI 零控制台错误 | PASS | 0 | [] |
| 真实域名目标写入 | PASS | 200 | 200: {"affected":4,"message":"已保存 4 个证书监测目标并立即开始检查","ok":true} |
| 真实 RDAP 全部成功 | PASS | 4 域名 RDAP 数据源=rdap 且到期正常 | {'cloudflare.com': ('ok', 2240), 'github.com': ('ok', 648), 'example.com': ('ok', 224), 'google.com': ('ok', 622)} |
| 真实域名到期合理 cloudflare.com | PASS | 0<剩余≤3700 天, 注册商/NS 非空 | 剩余=2240天, 注册商=Cloudflare, Inc., NS=['ns3.cloudflare.com', 'ns4.cloudflare.com'] |
| 真实域名到期合理 github.com | PASS | 0<剩余≤3700 天, 注册商/NS 非空 | 剩余=648天, 注册商=MarkMonitor Inc., NS=['dns1.p08.nsone.net', 'dns2.p08.nsone.net'] |
| 真实域名到期合理 example.com | PASS | 0<剩余≤3700 天, 注册商/NS 非空 | 剩余=224天, 注册商=RESERVED-Internet Assigned Numbers Authority, NS=['elliott.ns.cloudflare.com', 'hera.ns.cloudflare.com'] |
| 真实域名到期合理 google.com | PASS | 0<剩余≤3700 天, 注册商/NS 非空 | 剩余=622天, 注册商=MarkMonitor Inc., NS=['ns1.google.com', 'ns2.google.com'] |
| 真实注册商核验 example.com=IANA 保留域 | PASS | 注册商含 Assigned Numbers Authority（RFC 2606 保留域） | RESERVED-Internet Assigned Numbers Authority |
| DNS 服务商真实识别 github.com=第三方 | PASS | 第三方服务商 + nsone.net NS | Amazon Route 53, ns=['dns1.p08.nsone.net', 'dns2.p08.nsone.net'] |
| 自宿主 NS 不猜测（google.com 无服务商） | PASS | provider=None 且 NS 为 google.com 自宿主 | provider=None, ns=['ns1.google.com', 'ns2.google.com'] |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=error, 剩余=None |
| 手动重试 google.com | INFO | - | severity=ok, 剩余=52 |
| 真实 TLS 证书 cloudflare.com | PASS | severity=ok, subject 含域名, CA 签发非自签, 剩余 1~400 天 | subject=cloudflare.com, 签发者=WE1, 剩余=32天, error=None |
| 真实 TLS 证书 github.com | PASS | severity=ok, subject 含域名, CA 签发非自签, 剩余 1~400 天 | subject=github.com, 签发者=YE2, 剩余=86天, error=None |
| 真实 TLS 证书 example.com | PASS | severity=ok, subject 含域名, CA 签发非自签, 剩余 1~400 天 | subject=example.com, 签发者=Cloudflare TLS Issuing ECC CA 3, 剩余=53天, error=None |
| 真实 TLS 证书 google.com | PASS | severity=ok, subject 含域名, CA 签发非自签, 剩余 1~400 天 | subject=*.google.com, 签发者=WR2, 剩余=52天, error=None |
| UI 证书剩余天数与真实 API 一致 | PASS | 4 域名 UI 证书天数 = 真实 TLS 探测数据 | 不一致: [] |
| UI 展示真实 DNS 服务商 | PASS | 4 行均展示 DNS 服务商区块 | ok |
| 真实数据页零控制台错误 | PASS | 0 | [] |

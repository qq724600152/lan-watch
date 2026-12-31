# LAN Watch

基于 Rust 的局域网 IP 在线状态统计工具。自动发现网段、并发探测设备在线状态，并把在线分布、累计在线时长、状态变化趋势通过内置 Web 图表展示。单进程持续运行，数据落地 SQLite。

## 功能

- **手动配置扫描网段**：首次使用需自行在 `config.toml` 或 Web「参数设置」填写 CIDR；`subnets` 为空时不自动扫描或铺开本机网卡的所有 IP，参数抽屉会列出本机网卡网段仅作填写参考。
- **多通道并发探测**：ICMP Echo（非特权 socket）+ TCP 端口连接探测并行执行；Linux 同网段额外主动 ARP 探测用于补齐真实 MAC，默认**不**凭 ARP 回复单独判在线（过滤默认网关/虚拟交换机 MAC，避免代理 ARP 造成「设备没开却出现 0~3 分钟使用区间」的假在线）；被动读取 `arp -a` / `/proc/net/arp` 补全 MAC，且每轮整体重置不跨轮残留。TCP 命中端口明细、HTTP/HTTPS 服务指纹（状态/Server/标题）、mDNS / NetBIOS 主机名在上线时异步补充采集，不阻塞扫描周期。
- **抗抖动 + 快速离线判定**：在线设备单次失联会立即短超时复核两次，真实关机在当轮即判离线（约 1~2 秒）；复核仍失败才累计失败轮数，避免偶发丢包误报。大网段边扫边分批写库推快照，不等整轮扫完。进程正常退出与重启时都会结算遗留在线会话，停机时间不计入在线时长；网段变更或排除 IP 后脱离扫描范围的设备也会即时结算，不会永久停留在关机前的动态。
- **配置保存即时生效**：Web「参数设置」保存后立即触发一轮扫描并推送新快照，无需等当前扫描间隔结束。
- **累计在线时长与可用率**：按会话累加，记录上线次数、平均延迟、探测次数。
- **按域分组**：`subnets` 中每个 CIDR 视为一个域，看板顶部可切换「全部域 / 某个网段」，切换后 KPI、三张图、事件流和设备清单都只显示该域，不与其他网段混在一起。
- **可视化**：在线/离线环形图、累计在线时长 TOP10 柱状图、在线数趋势折线图、实时状态变更流、设备清单与单 IP 在线时间线。全部图表由内嵌 ECharts 渲染，无需外网。
- **IP 网格总览**：参考 Advanced IP Scanner / Angry IP Scanner / NetTools Pro 的网格视图，网段内每个 IP 一个小格子全部铺开。每格由三条独立竖条组成，互不覆盖：① 状态（绿=在线、红=离线、灰=未发现），② 探测方式（青绿=ICMP、蓝=TCP、紫=主动 ARP、暗=非在线），③ 近期标记（橙=刚离线 30 分钟内按离线判定起算、白=48 小时内 MAC/设备变化、暗=无）。双通道同时成功时固定优先 ICMP，避免绿/蓝每轮反转。支持 16/24/32 列或自适应、显示 IP 末位、高亮在线/离线/已发现；悬浮显示主机名、MAC、延迟、累计在线、可用率、上线次数与近期标记，点击打开历史时间线。
- **坐席占用图 · IP 点阵四象图**：每个 IP 一个点，横轴为所选时段在线率（已知时间桶中在线的比例），上排为当前在线、下排为当前离线，以 80% 为界分成四象：右上长期在线、左上偶发在线、右下异常掉线、左下长期离线。支持近 30 分钟 / 1 小时 / 6 小时 / 24 小时 / 7 天范围与 5 分钟 ~ 1 小时粒度；一键快捷筛选全部 / 当前在线 / 当前离线 / 长期在线 / 异常掉线 / 偶发在线 / 长期离线；汇总在线/离线数量、完全在线与长期在线 IP、上下线变化、末桶状态。悬浮查看在线率、MAC/主机名、累计在线与最近状态，点击圆点打开该 IP 历史时间线。
- **IP 占用变化 · 上屏大屏（`/wall`）**：独立大屏页面，从看板顶部「波动大屏」进入。以 **IP 小格子铺开**为核心单元（按域分组，绿=在线、红=离线、灰=未发现），每格显示 IP 末位、主机名/MAC 与「变动 xx 前」角标，并标注 `↑上线` / `↓掉线` / `MAC变` / `刚离线` / 较基准差异。支持时间轴**闪烁轮播**（×1/×3/×8/×20 倍速、播放/暂停、拖动定格、「上一变动 / 下一变动」跳转），轮播时状态翻转的格子高亮脉冲闪烁并联动底部变动快讯条；可选「与上一时间片 / 区间起点」对比基准及「仅突出变化」。支持 30 分钟 ~ 7 天范围与 5 / 15 / 30 / 60 分钟时间片、紧凑/标准/大格尺寸、跟随当前每 30 秒自动刷新、浏览器全屏（`F` 键）；悬浮格子可查看最近变动时间、MAC 变更明细、在线率与波动次数。
- **IP 规划与差异审计**：「IP 规划」抽屉除静态 MAC 与备注外，可为每个 IP 设置规划状态（已分配 / 保留 / 禁用）；「规划审计」抽屉对照静态规划与实测结果，集中列出绑定不符、全局同 MAC 多 IP 冲突、禁用/保留 IP 违规在线、未规划在线、已规划未在线六类差异，勾选后可一键「按实测修正绑定」「纳入规划」「标记保留/禁用」「删除备注」批量处理，并可导出差异整改清单（CSV/JSON）。高危差异会注入设备 DTO，使对应格子橙红闪烁并在顶栏「规划审计」按钮显示告警数。
- **厂商与置信度标注**：内置常见虚拟化/嵌入式平台 OUI 前缀表（VMware / Hyper-V / VirtualBox / QEMU / Xen / 树莓派等），可在数据目录放 `oui.csv`（`前缀或完整MAC,厂商` 每行一条）扩展覆盖；厂商显示在设备清单、悬浮与详情中。仅凭主动 ARP 回复判在线的设备显示琥珀黄态并在悬浮中说明置信度，避免与 ICMP/TCP 绿态混淆。
- **CSV / JSON 导出**：设备清单与审计差异均可一键导出 CSV（带 BOM，Excel 直接打开；含引号/逗号/换行转义与公式注入防护）或 JSON；字段含 IP、MAC、实测 MAC、厂商、主机名、备注、规划状态、可用率、开放端口与绑定告警。
- **新设备 Webhook 通知**：配置 `notify_webhook_url` 后，进程生命周期内每个首次出现的设备会异步 POST 一条 JSON（`{"event":"new_device","ip","mac","ts"}`，5 秒超时），适合接入 IM 机器人；重启后已入库设备作为基线不重复通知。
- **空状态引导**：未配置扫描网段时主页显示三步引导卡，并列出本机网卡网段供一键复制；配置后自动隐藏。
- **证书监测**：顶栏「证书监测」抽屉可添加特定域名或 IP（可含端口，如 `example.com`、`10.0.0.5:8443`、`[::1]:9443`），完成 TLS 握手并解析证书：剩余有效期、subject / 签发者、SAN、SHA256 指纹、生效 / 到期时间。剩余天数按阈值分色——正常绿色、将到期（默认 ≤30 天）黄色徽标、紧急（默认 ≤7 天）与过期整行橙红/红色闪烁、检查失败灰色并给出原因；顶栏按钮徽标显示紧急+过期+失败计数。**参数与频率**：抽屉内可直接修改将到期 / 紧急阈值与自动复检间隔（分钟，即 `cert_check_interval_secs`）；启动即检查一轮，之后按间隔自动复检，保存目标或点「立即检查全部」即时触发。**导入导出**：目标列表可导出为 JSON（`{"targets":[...]}`）并支持导入同格式文件或每行一个目标的文本。**数据可靠性**：单目标「检查」按钮为同步探测（期间显示「检查中…」，完成 toast 给出剩余天数），返回的即本次实时握手结果并以新 `checked_at` 落库；自动复检为后台异步轮次，完成后自动刷新列表；所有检查结果都带检查时间戳，可通过时间戳判断新旧。
- **域名有效期与 DNS 服务商**：对域名目标同步查询 ICANN RDAP 权威注册数据（`rdap.org` 引导 → 注册局），给出**注册到期日 / 剩余天数**（独立分色：与证书同一 warn/critical 阈值）、注册商、域名状态、权威 NS 列表；按 NS 主机名后缀识别 **DNS 服务商**（Cloudflare / Route 53 / DNSPod / 阿里云 / Azure / 华为云等常见平台，未收录的后缀显示原始 NS 而不猜测）；RDAP 未返回 NS 时以实时 NS 查询（1.1.1.1 / 8.8.8.8）补充。**数据真实性保障**：到期时间必须落在 1990~2100 年，否则判为无效数据；注册局未提供到期（部分 ccTLD）显式标注「不支持」；响应体上限 1 MiB；**任何一次查询失败都不会覆盖上一次成功写入的真实数据**——只追加 `last_error` 与连续失败计数并在 UI 标注，成功后自动恢复覆盖。IP 目标显式标注「无注册概念，不适用」。
- **IP 使用区间 / MAC 历史**：每个 IP 的一段连续在线记为一条使用区间，记录 MAC、开始/结束时间与最近探测时间。长期在线只更新 `last_seen` 不重复写行，离线或 MAC 变化时闭合旧段并开新段；详情弹窗可查看该 IP 的全部使用区间。
- **接入类型标注（LAN / 疑似 WiFi）**：按同一 MAC 合并重叠在线区间后，在所选滚动窗口（默认最近 24 小时，可切换 30 分钟 / 1 小时 / 24 小时 / 7 天）内统计在线率、上线次数与短会话次数。在线率 ≥90% 标注「LAN 接入」；未达 LAN 阈值且上线 ≥3 次或短会话（单次 <10 分钟）≥3 次标注「疑似 WiFi 接入」；其余标注「样本不足」。看板独立卡片、网格悬浮、设备清单与详情弹窗都会显示标注及判定依据（含窗口口径）。
- **运行时调参**：Web 界面「参数设置」直接修改网段、排除 IP、超时、扫描间隔、并发、端口、离线阈值、历史保留天数等，即时生效并原地写回 `config.toml`（保留原有注释和示例）。修改「历史保留天数」会**立即触发一次清理**，无需等下一轮。
- **长稳运行与自维护**：默认只保留最近 90 天数据；启动即清理一次，之后按时间最多每 10 分钟清理过期事件、过期使用区间和长期失联设备，并截断 WAL 回收空间。页脚实时显示事件数、使用段数、库大小、保留天数与上次清理结果。WebSocket 断线自动重连 + 轮询兜底。
- **首次安装登录引导**：首次打开 Web 创建管理员账号与密码（Argon2id 哈希），之后每次新登录都需要账号密码；同一浏览器会话有效期内不再重复验证，退出登录或会话过期后需重新登录。连续登录失败 5 次按账号锁定 1 分钟，防止在线暴力破解。定期清理过期会话，但**不清除任何监控记录、设备信息或配置**。
- **写入与配置校验**：配置启动时校验 CIDR / 排除 IP 合法性，Web 修改先校验数组数量上限再写回；配置落盘先做 TOML 解析校验、规范化重复键，再以临时文件原子替换（替换失败绝不回退原地直写，原配置保持不变，杜绝网段丢失或半截配置），且只写校验后的实际生效值、保留注释，并跳过命令行 `--no-icmp` / `--no-tcp` 等临时覆盖字段。探测延迟写入前做有限值/范围校验，状态变更在单个事务内提交。

## 构建与运行

```powershell
cargo build --release
.\target\release\lan-watch.exe --config config.toml
```

打开 `http://localhost:8787`。首次启动若配置文件不存在会自动生成一份默认配置；默认不会自动扫描网卡网段，请先在「参数设置」或 `config.toml` 中填写要监控的 CIDR。

**默认只允许本机访问**：`listen` 默认 `127.0.0.1`，Web 看板和管理接口不会暴露到局域网。仅当确实需要其他机器查看时，才显式开放（改配置或加命令行参数，二选一）：

```powershell
# 方式一：修改 config.toml 的 listen = "0.0.0.0" 后重启
# 方式二：命令行临时覆盖
.\target\release\lan-watch.exe --listen 0.0.0.0
```

**首次访问会进入创建管理员账号引导**，设置用户名与密码（至少 8 位）后自动登录；之后新的浏览器/无有效会话访问都需要输入账号密码，同一浏览器在会话有效期内无需重复登录。密码以 Argon2id 哈希保存在独立认证库 `lan-watch-auth.db`，会话令牌仅存 SHA-256 哈希并通过 `HttpOnly; SameSite=Lax` Cookie 传递，过期会话与超出单账号上限的旧会话会被定期清理；登录认证**不会清除任何监控历史、设备记录或配置**。**当 `listen` 为 `0.0.0.0` 或 `::` 时，首次安装额外要求一次性引导令牌**：启动时在日志中打印并写入数据目录 `lan-watch-auth.setup.token`（Unix 0600），创建管理员后令牌立即失效并删除，防止同网段他人抢注唯一管理员。对外监听前仍建议使用强密码并用防火墙限制来源 IP；启动日志会打印安全提醒。

命令行参数：

```text
-c, --config <FILE>     配置文件路径（省略时使用 exe 同目录的 config.toml；不存在自动生成）
-p, --port <PORT>       覆盖 Web 监听端口
    --listen <ADDR>     覆盖 Web 监听地址（默认 127.0.0.1；0.0.0.0 开放局域网）
-d, --data-dir <DIR>    覆盖数据目录（config.toml 中相对 data_dir 以配置文件所在目录为基准）
    --no-icmp           仅用 TCP/ARP 探测
    --no-tcp            仅用 ICMP/ARP 探测
```

> 便携性：不带 `--config` 启动时，配置与数据目录始终锚定在 **exe 所在目录**，
> 从任何工作目录 / 双击 / 计划任务启动都读到同一份配置，不会出现「扫描网段丢失」；
> 每次配置写回前还会生成 `config.toml.bak` 备份（上一次写入前快照），损坏可手工回滚。

> `rusqlite` 使用 bundled SQLite，GNU 工具链下需要 MinGW-w64 的 `gcc`/`ar`。若不在 PATH 中，可临时设置：
> ```powershell
> $bin = "C:\Users\lin\scoop\apps\mingw\16.1.0-rt_v14-rev1\bin"
> $env:PATH = "$bin;$env:PATH"
> $env:CC = "$bin\gcc.exe"; $env:AR = "$bin\ar.exe"
> cargo build --release
> ```
> MSVC 工具链下需要 Visual Studio C++ Build Tools。

## 飞牛 NAS（fnOS）FPK 安装包

成品：`01-fnos-packaging/fpk/lan-watch-0.2.7-x86_64.fpk`（由官方 `fnpack 1.0.4` 打包，原生运行非 Docker）。

**安装与入口**

- 飞牛应用中心 →「手动安装」选择 `.fpk`，或在 NAS 上执行 `appcenter-cli install-fpk lan-watch-0.2.7-x86_64.fpk`。
- 桌面入口「LAN Watch 局域网在线监控」仅管理员可见（`allUsers = false`），以 `type=url` + 端口 `8787` 打开 `http://<NAS的IP>:8787`；图标为 64×64 / 256×256 PNG，入口图标随 NAS 的 HTTP/HTTPS 自适应。
- 服务默认监听 `0.0.0.0:8787` 以便从 NAS 局域网访问；首次打开 Web 会引导创建管理员账号和密码（不清除既有监控数据），并需要一次性引导令牌（见应用日志 `lan-watch.log` 中的「首次安装引导令牌」或数据目录 `lan-watch-auth.setup.token`），之后新登录需验证，请设置强密码并在必要时用 NAS 防火墙限制来源 IP。如需本机独占，把配置目录的 `config.toml` 中 `listen` 改为 `127.0.0.1` 后重启。数据目录与 `config.toml` 权限被收紧为 `0700` / `0600`，日志超过 10MB 自动轮转。
- 登录后在右上角「参数设置」填写要监控的 CIDR 网段，默认不扫描 NAS 网卡上的全部 IP。
- 卸载向导提供「保留数据（默认）」与「删除数据」；删除仅清理本应用的数据目录、配置与日志，默认保留以便重装或升级排障。

**数据与程序分离**

| 环境变量 | 安装后内容 | 升级行为 |
| --- | --- | --- |
| `TRIM_APPDEST` | `lan-watch-x86_64`（前端资源编译进二进制）+ `config.toml` 默认模板 | 整体替换为新版程序 |
| `TRIM_PKGETC` | `config.toml`（安装时从模板生成并改写 `listen` / `port` / `data_dir`；Web「参数设置」原地写回并保留注释） | 保留 |
| `TRIM_PKGVAR` | `data/lan-watch.db`、`data/lan-watch-auth.db`、首装临时 `lan-watch-auth.setup.token`（建号后自动删除）、`lan-watch.log`（超 10MB 自动轮转）、`lan-watch.pid` | 保留 |
| `TRIM_PKGTMP` | 临时目录 | 由系统管理 |

`cmd/main` 显式传入 `--config "$TRIM_PKGETC/config.toml" --data-dir "$TRIM_PKGVAR/data" --port "$TRIM_SERVICE_PORT"`，运行期间不向 `TRIM_APPDEST` 写入任何数据；`start` 幂等并做 HTTP 就绪探测，`stop` 先 TERM 再 KILL 以让 SQLite WAL 正常收尾，`status` 运行返回 0 / 未运行返回 3，并用 `/proc/<pid>/cmdline` 防止陈旧 PID 误判。`config/privilege` 采用 `run-as = root`，与本机其它原生 FPK 一致，确保 Linux 下 ICMP socket 与 `arp -a` MAC 补全可用（若系统允许非特权 ICMP datagram socket，后续可改为专用包用户）。`config/resource` 为 `{}`，不申请额外共享目录。

**重新构建 FPK**

```powershell
# 0. 前置：安装官方 fnpack 1.0.4，将 fnpack.exe 放到 01-fnos-packaging/fnpack/fnpack.exe
#    （该目录被 .gitignore 忽略，不会随仓库分发；也可用环境变量 FNPACK 指定路径）
# 1. 交叉编译 Linux x86_64 发布版（cargo-zigbuild）
cargo zigbuild --release --target x86_64-unknown-linux-gnu
# 2. 用官方 fnpack 打包，自动校验 Cargo.toml 与 manifest 版本一致
python .\01-fnos-packaging\build_fpk.py
```

**多平台静态构建**（musl 全静态，无 glibc 版本依赖，NAS / 容器通用）：

```powershell
cargo zigbuild --release --target x86_64-unknown-linux-musl
# 产物：target/x86_64-unknown-linux-musl/release/lan-watch（全静态，任意 Linux 可直接运行）
```

- 运行：`./lan-watch --config ./config.toml --data-dir ./data`，浏览器打开对应端口；无需安装任何依赖。
- Docker：`--network host` + `cap_add: NET_RAW`（主动 ARP 与非特权 ICMP 需要）；否则自动降级为纯 TCP 探测。
- 主动 ARP 仅 Linux 可用（AF_PACKET raw socket，需 root 或 `NET_RAW` capability）；Windows/macOS 自动降级为 ICMP/TCP，无需额外配置。
- aarch64（树莓派 / ARM NAS）：rustc 会注入 `--fix-cortex-a53-843419` 链接参数，zig 不支持，需在 Linux 宿主或 CI 上用 `rust-lld` 构建：`cargo build --release --target aarch64-unknown-linux-musl`（`rustup target add aarch64-unknown-linux-musl` 后默认即用 rust-lld，产物全静态）。

打包源在 `01-fnos-packaging/fnos-app/lan-watch/`（`manifest` / `health.json` / `cmd` / `config` / `wizard` / `app` / `ICON.PNG` / `ICON_256.PNG`）；`fnpack 1.0.4` 会生成 `checksum` 并打包除 `health.json` 外的全部规范项，`health.json` 预留给新版 `fnpack` 的健康检查。

## 配置说明

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `127.0.0.1` | 仅本机访问；显式设 `0.0.0.0` / `::` 才对局域网开放（需重启） |
| `port` | `8787` | Web 端口（需重启；飞牛 FPK 下由 `TRIM_SERVICE_PORT` 固定，改 `config.toml` 不生效） |
| `data_dir` | `data` | 数据库目录（需重启；飞牛 FPK 下由 `TRIM_PKGVAR/data` 固定，改 `config.toml` 不生效） |
| `subnets` | `[]` | 待扫描 CIDR，首次需手动填写；留空不扫描 |
| `exclude_ips` | `[]` | 排除 IP |
| `scan_interval_secs` | `10` | 扫描间隔（秒） |
| `tcp_timeout_ms` | `350` | 单端口 TCP 连接超时 |
| `icmp_timeout_ms` | `700` | 单次 ICMP 回显超时 |
| `concurrency` | `128` | 并发探测 IP 数 |
| `ports` | `80,443,445,22,8080,3389` | TCP 探测端口 |
| `offline_threshold` | `2` | 连续失败多少轮判定离线 |
| `enable_icmp` / `enable_tcp` / `enable_arp` | `true` | 探测方式开关 |
| `enable_arp_probe` / `arp_probe_timeout_ms` | `true` / `350` | Linux 同网段主动 ARP 探测及等待回复超时（需 root raw socket，无权限自动降级） |
| `arp_probe_mark_online` | `false` | 是否允许「仅 ARP 有回复」单独判在线；默认关闭，避免代理 ARP / 虚拟交换机代答造成假在线 |
| `fast_offline_confirm` / `offline_check_secs` | `true` / `2` | 在线设备失联立即短超时复核，并按秒级看门狗巡检在线 IP，与完整扫描间隔解耦 |
| `enable_service_probe` | `true` | 上线后异步补充 HTTP 指纹、mDNS / NetBIOS 主机名与开放端口明细 |
| `access_window_minutes` | `1440` | 接入类型判定滚动窗口（分钟）：30 / 60 / 1440=最近 24 小时 / 10080=最近 7 天 |
| `lan_online_rate_min` | `0.90` | LAN 接入：所选窗口内在线率下限 |
| `wifi_min_online_events` | `3` | 疑似 WiFi：所选窗口内上线次数下限 |
| `short_session_secs` | `600` | 短会话阈值（秒）：单次在线短于该值 |
| `wifi_min_short_sessions` | `3` | 疑似 WiFi：所选窗口内短会话次数下限 |
| `history_retention_days` | `90` | 历史保留天数；Web 修改后立即清理 |
| `trend_hours` | `72` | 趋势图展示时长 |
| `arp_refresh_every` | `3` | 被动 ARP 缓存与主动 ARP 探测的刷新周期（轮），主动探测按此门控并逐帧限速 |
| `notify_webhook_url` | `""`（关闭） | 新设备接入通知 Webhook；http/https 地址，长度 ≤ 512，Web「参数设置」可改 |
| `cert_warn_days` / `cert_critical_days` | `30` / `7` | 证书监测将到期 / 紧急阈值（天）；`warn < critical` 时自动拉齐，Web「证书监测」抽屉可改并即时生效 |
| `cert_check_interval_secs` | `21600` | 证书自动复检间隔（秒），300~604800；启动后立即检查一轮 |
| `log_level` | `info` | 日志级别 trace/debug/info/warn/error；可用环境变量 `RUST_LOG` 覆盖 |

扫描目标上限为 65,536 个 IP，避免误配 `/8` 之类超大网段拖垮进程。各参数在启动时还会做范围钳制。Web「参数设置」写回时的数组上限：`subnets` ≤ 128 个网段、`exclude_ips` ≤ 4096 个 IP、`ports` ≤ 32 个端口，单项长度 ≤ 64 字符。`config.toml` 本身带有逐项注释和多网段、排除 IP、端口列表示例，Web 端保存配置只替换对应行，不会抹掉注释。

### 阈值时间基准一览

所有带阈值的判定均明确计算尺度，不存在模糊的「默认按天/按小时」：

| 时间基准 | 涉及阈值 / 判定 |
| --- | --- |
| 毫秒 / 秒（实时单次） | `tcp_timeout_ms`、`icmp_timeout_ms`、`arp_probe_timeout_ms`、`offline_check_secs`（看门狗巡检间隔）、失联即时复核超时、`short_session_secs`（单次在线会话长度） |
| 按扫描轮次（每轮 = `scan_interval_secs` 秒） | `offline_threshold`（连续失败 N 轮判离线）、`arp_refresh_every`（每 N 轮刷新被动/主动 ARP 缓存） |
| 30 分钟滚动窗口 | IP 网格近期条「刚离线 30 分钟内」（自判定离线时刻起算） |
| 48 小时滚动窗口 | IP 网格近期条「MAC / 设备变化」 |
| 坐席占用图所选时段（30 分钟 ~ 7 天，桶粒度 5 / 15 / 30 / 60 分钟） | 四象 80% 在线率分界、长期在线 / 完全在线 / 异常掉线筛选与汇总 |
| `trend_hours` 所选小时数 | 在线数量趋势折线图 |
| `access_window_minutes` 所选滚动窗口（默认最近 24 小时） | `lan_online_rate_min`、`wifi_min_online_events`、`wifi_min_short_sessions`、上线次数与短会话次数 |
| 天（默认 90 天） | `history_retention_days` 数据自清理（启动即清理，之后按时间最多每 10 分钟一次） |

## 探测原理与适用边界

- ICMP 使用 `surge-ping` 的非特权 datagram socket，通常无需管理员权限；若系统禁止创建该 socket，会自动降级为 TCP + ARP，日志中会有提示。
- TCP 探测能发现开放了常见端口的设备；部分设备只响应 ICMP 但无开放端口，此时依赖 ICMP 通道。
- 被动 ARP 缓存（`arp -a` / `/proc/net/arp`）只反映近期通信过的设备，作为 MAC 补全手段，不作为在线判据，且每轮整体替换避免跨轮残留旧 MAC；Linux 主动 ARP 向同二层网段发 ARP Request 获取真实 MAC 并过滤默认网关/虚拟交换机地址（网关 MAC 记忆跨轮生效，不依赖单轮被动缓存），按 `arp_refresh_every` 门控并逐帧限速发送，默认也不单独判在线（若确无代理 ARP 可开启 `arp_probe_mark_online = true`）。主动 ARP 需要 AF_PACKET raw socket（飞牛 FPK 以 root 运行满足），无权限时自动降级为 ICMP/TCP；读取 `arp -a` 与主动探测均带超时兜底，外部命令挂起不会拖停扫描循环。
- HTTP 指纹与 mDNS / NetBIOS 主机名属于辅助探查，失败不影响在线状态判定；结果可在网格悬浮与 IP 详情中查看。mDNS / NBNS 应答均校验 txid 与源地址，mDNS 名称解析带压缩指针深度上限与长度上限，畸形/恶意报文不会导致崩溃。
- 防火墙可能过滤 ICMP 或部分端口；若某些设备长期显示离线但确实在线，可在「参数设置」里调整端口列表或增大超时。**「配置后全红」自诊断**：本轮在线为 0 时，主页顶栏会出现诊断条，展示 ICMP 可用性、本轮 TCP/ICMP 命中数与 ARP 表条目数；TCP 与 ICMP 全部未命中时给出建议（Windows 下以管理员运行可启用 ICMP；把 445/80/3389 等常见服务端口加入探测；确认本机防火墙放行对外的 TCP 连接）。ICMP 说明：Windows 非管理员进程默认无 ICMP raw socket 权限，会自动降级为纯 TCP 探测（日志有提示），这与 Linux 的非特权 ICMP 不同。

## HTTP 接口

除 `/api/auth/me`、`/api/setup`、`/api/login` 外，所有 `/api/*` 与 `/ws` 均需有效登录会话；写接口与 `/api/scan` 额外做同源 CSRF 校验。`/api/login` 连续失败 5 次后按账号锁定 1 分钟（仅内存计数，不落库，随机用户名洪泛不会挤掉合法管理员），Argon2 校验放入 blocking 池并以非阻塞并发门闩快速拒绝过载请求（429）；对外监听时 `/api/setup` 需一次性引导令牌。请求体上限 64 KiB，`/api/config` 数组元素数受上限约束；`/ws` 限制帧/消息大小与并发连接数，连接建立后每 2 秒复核一次会话，过期或在别处注销会自动断开。响应附带严格 CSP（`default-src 'self'`、`script-src 'self'`、`frame-ancestors 'none'` 等）。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/auth/me` | 查询是否需要初始化及当前登录态 |
| POST | `/api/setup` | 首次创建管理员账号与密码并签发会话 Cookie（对外监听时需带 `setup_token`） |
| POST | `/api/login` | 账号密码登录并签发会话 Cookie |
| POST | `/api/logout` | 注销当前会话并清除 Cookie |
| GET | `/api/snapshot` | 完整快照（统计/设备/趋势/事件/配置/扫描信息） |
| GET | `/api/devices` | 设备清单 |
| GET | `/api/events?limit=200&hours=24` | 状态变更事件 |
| GET | `/api/devices/{ip}/history?limit=500` | 单 IP 状态变更历史 |
| GET | `/api/devices/{ip}/usage?limit=200` | 单 IP 的 MAC / 使用时间区间 |
| GET | `/api/audit` | 规划与实测差异审计（含六类差异明细与汇总） |
| GET | `/api/certs` | 证书监测状态：`targets` / `statuses`（含 `severity` 与 `days_left`）/ `domains`（RDAP 注册到期、注册商、NS 与 DNS 服务商）/ `summary` / `thresholds` |
| PUT | `/api/certs` | 全量替换监测目标，body：`{"targets":["example.com","10.0.0.5:8443"]}`，≤256 条，保存后立即检查 |
| POST | `/api/certs/check` | 立即检查：body `{"host","port"?}` 为单目标并返回最新状态；`{}` 触发全量检查 |
| GET | `/api/export/devices?format=csv|json` | 导出设备清单（CSV 带 BOM 与转义；JSON 为 DeviceDto 数组，含 vendor / plan_status） |
| GET | `/api/export/audit?format=csv|json` | 导出审计差异整改清单 |
| GET | `/api/labels` | 全部 IP 规划（含状态、备注、实测 MAC 与告警） |
| PUT | `/api/labels` | 写入单条规划，body：`{"ip","mac?","note?","status?"}`，`status` ∈ `assigned` / `reserved` / `disabled`，省略时保留原值（新建默认 `assigned`） |
| DELETE | `/api/labels/{ip}` | 删除该 IP 的规划与备注 |
| POST | `/api/labels/batch` | 批量处理差异，body：`{"action","ips":[..],"status?","note?"}`，`action` ∈ `adopt_mac`（按实测 MAC 修正绑定）/ `adopt_online`（在线 IP 纳入规划）/ `set_status` / `delete`；`ips` 数量 1~1024，返回 `{"ok","affected","message"}` |
| PUT | `/api/config` | 运行时修改阈值（body 为部分字段，仅提交的字段生效并写回 config.toml） |
| GET | `/api/scan` | 立即触发一轮扫描 |
| GET | `/api/occupancy?subnet=192.168.1.0/24&minutes=1440&bucket=1800` | 坐席占用点阵四象图数据与汇总（`minutes` 优先，兼容旧 `hours`，范围 5 分钟 ~ 7 天） |
| GET | `/api/access?minutes=1440&subnet=192.168.1.0/24` | 接入类型分类（30 分钟 ~ 7 天，默认按 `access_window_minutes`，可按域网段过滤，返回窗口、阈值、按 MAC 的在线率/上线次数/短会话与判定依据） |
| WS | `/ws` | 实时推送 JSON 帧：`{"type":"snapshot","data":{…完整快照}}` 与 `{"type":"events","data":[状态变更事件]}`；落后时服务端补发最新快照，每 2 秒复核会话，过期/注销自动断开 |

页面路由：`/` 主看板、`/wall` 波动大屏；静态资源 `/app.js`、`/wall.js`、`/labels.js`、`/audit.js` 及对应 CSS 由内置服务直接提供，无外网依赖。

`snapshot.access` 与 `/api/access` 返回 `window_label`、`thresholds`、`by_mac`、`lan_count`、`wifi_count`，每条 `by_mac` 含 `kind`（`lan` / `wifi` / `unknown`）、合并后的 `online_ms`、`online_rate`、`online_events`、`short_sessions` 与带窗口口径的 `reason`。分类先判 LAN（在线率 ≥90%），再判疑似 WiFi（多次上线或多次短会话），避免频繁重启的有线设备被误标为 WiFi。

`snapshot.domains` 返回每个域的独立统计、趋势与设备清单；`occupancy` 中 `cells` 的值为 `0=未采集 / 1=在线 / 2=离线`，`full_online` 表示所选时段每个时间桶都在线，`long_online` 表示在线桶占全部时间桶的比例 ≥ 80%。`rows` 每项还返回 `online_buckets` / `known_buckets` / `current_online` / `total_online_ms`，供前端计算在线率并划入四象（在线率 = `online_buckets / known_buckets`，80% 为长期/偶发分界，上排当前在线、下排当前离线）。占用数据由状态变更事件还原，因此时间精度受 `offline_threshold` 与历史保留天数影响。

## 数据

监控数据写入 `data/lan-watch.db`（WAL 模式），登录认证独立存放在 `data/lan-watch-auth.db`（用户与会话；会话令牌仅存 SHA-256 哈希，密码为 Argon2id 哈希），两者互不干扰。`events` 表只保存状态变更（不是每轮探测都写），`devices` 表保存当前状态与累计指标，`ip_usage` 表保存 IP/MAC 使用时间区间（长期在线只更新最近探测时间，不重复插行），`ip_labels` 表保存静态规划（MAC / 备注 / 规划状态 `assigned` / `reserved` / `disabled`），不参与在线判定、只做审计对照。对外监听首次启动时会在数据目录生成一次性引导令牌 `lan-watch-auth.setup.token`（Unix 权限 0600，创建管理员后立即失效并删除）。启动即清理一次，之后按时间最多每 10 分钟按 `history_retention_days` 清理过期事件/区间/失联设备并截断 WAL，同时清理过期登录会话；Web 修改保留天数会立即清理监控数据。

一致性与长稳保障：所有事件与会话时间戳经单调时钟处理，系统 NTP 回拨不会颠倒事件顺序或提前过期会话，大幅前跳按真实流逝速率限幅；事件/使用区间/设备表均有硬行数上限，超限时优先淘汰已关闭区间与离线设备、不破坏在线段；进程退出、重启与网段变更都会把遗留在线会话结算到最后一次成功探测时刻，停机时间不计入在线账；复核探测成功会清零连续失败计数，避免偶发丢包误判离线。清理时会为长期在线设备补保留期边界的 online 锚点并同步清除孤儿 `ip_usage`，`VACUUM` 仅在锁空闲时机会执行，不阻塞实时读写；快照推送节流、统计由清理周期刷新，确认失败并发复核。趋势、占用图与接入分类的查询窗口均被限制在保留期内；事件窗口超上限时保留最新事件并前移窗口/重算基线，不会丢失最新状态。前端表格与 IP 网格按 key 复用 DOM、图表增量 merge 更新、同帧渲染合并与 resize 防抖，详情历史独立缓存不被快照降级覆盖。

## 开发检查

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
python tests/run_all.py            # 全量网络探测与可靠性测试（254/510/1022 IP、400天+420天滚动、UI、安全防黑）
python tests/run_all.py --quick    # 快速回归
```

测试方案、评估指标、预期结果与实测数据见 `tests/RELIABILITY_TEST_PLAN.md` 和 `tests/RESULTS.md`。

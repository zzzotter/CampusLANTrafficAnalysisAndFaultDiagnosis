# 实时监控模式说明（README2）

本文只讲**实时模式**：被动嗅探 + 主动探测 + Web 页面。离线 PCAP 分析的安装、参数、导出与错误处理见 [README.md](./README.md)。

> 本文档已在 2026-12-02 按实际代码逐条核对，文中命令、参数、端口、配置文件字段、页面区块和示例输出都来自真实运行。早期草稿里“`main.py` 加 `--live/--web` 参数启动网页、ECharts 大屏、健康分、每秒刷新”等描述与代码不符，已删除；扩展项的实现状态见文末「与 11/27 分工的对照」。

## 1. 定位与架构

在离线分析的基础上增加一条实时链路，回答“现在网络怎么样、问题出在哪一段”：

```text
网卡抓包（A：sniffer.py）
   → 有界队列 queue.Queue（默认 5000，满了丢新包并计数）
   → 分析消费线程（B：live_state.py，每秒发布一次快照）
   → 只读快照 /api/state（C：web/app.py）
   → 浏览器页面每 2 秒轮询渲染
同时：定时探测线程（B：prober.py）每 10 秒探测网关 / DNS / 外网，结果并入同一份快照
```

线程与职责边界（与 11/27 分工一致）：A 只生产、B 是队列的唯一消费者并维护状态、C 只读快照，不直接改分析器内部状态。

## 2. 环境要求

- Python 3.10 或更高（实测 3.13.7）
- 依赖：`scapy>=2.5,<3.0`、`flask>=3.0,<4.0`（见 `requirements.txt`；`pyproject.toml` 同步声明）
- Windows：需安装 **Npcap**（实测 Npcap 1.90）；能否在非管理员下抓包取决于安装 Npcap 时是否勾选“Restrict Npcap driver's access to Administrators only”。本机实测未以管理员运行也能抓到包。
- macOS / Linux：`sudo` 或授予 `CAP_NET_RAW`。

安装：

```bash
pip install -r requirements.txt
```

## 3. 启动方式

统一入口是 **`run_live.py`**（`main.py` 只负责离线分析，没有 `--live/--web` 参数）。

```bash
python run_live.py                          # 自动选择网卡，Web 默认 8000
python run_live.py --iface "WLAN"           # 指定网卡（可写描述名或 NPF 全名）
python run_live.py --list                   # 只列网卡后退出
python run_live.py --port 8001              # 换端口
python run_live.py --queue-max 10000        # 改队列容量
python run_live.py --no-sniff               # 只跑探测 + 页面（无抓包权限时）
python run_live.py --replay samples/dns_fail.pcap   # 回放 pcap 演示
```

参数一览：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--iface` | 自动 | 网卡名或描述，如 `WLAN` / `以太网` |
| `--port` | `8000` | Web 端口 |
| `--host` | `127.0.0.1` | 监听地址 |
| `--no-sniff` | 关 | 不启动实时抓包，仅 Web + 探测 |
| `--replay` | 无 | 用 pcap 文件代替网卡，回放给同一条分析链路 |
| `--queue-max` | `5000` | 有界队列容量 |
| `--list` | — | 列出网卡后退出 |

启动成功（真实输出的抓包模式）：

```text
[网卡] Intel(R) Wi-Fi 6E AX211 160MHz（来源：自动选择）
════════════════════════════════════════════════════
  局域网实时监控与故障诊断系统
  Web 地址：http://127.0.0.1:8011
  抓包网卡：Intel(R) Wi-Fi 6E AX211 160MHz（来源：自动选择）
  队列容量：5000
  按 Ctrl+C 停止
════════════════════════════════════════════════════
```

浏览器打开 `http://127.0.0.1:8000` 即可。按 `Ctrl+C` 停止，程序会打印采集汇总，例如：

```text
正在停止…
采集汇总：网卡 Intel(R) Wi-Fi 6E AX211 160MHz｜运行 6.54 秒｜捕获 101｜转换成功 101｜跳过 0｜入队 101｜丢弃 0
已停止。
```

## 4. 页面区块

页面为单页，深色仪表盘，共 6 个面板 + 顶部状态条，每 2 秒轮询 `/api/state`：

| 区块 | 内容 | 数据来源 |
| --- | --- | --- |
| 顶部状态条 | 数据来源角标（样例/实时/等待）、最近更新时间、导出 JSON 按钮 | 快照 `source` / `updated_at` |
| 流量趋势 | 最近 60 秒、每秒一个桶的双折线（包数 + 字节数），手写 Canvas 绘制 | 快照 `trend` |
| 节点状态 | 网关 / DNS / 外网的探测结果：通断、耗时、最近探测时间、错误原因 | 快照 `probes` |
| 流量统计 | 时间窗、包数、字节数；命中内存上限时显示“数据已截断” | 快照 `window` |
| 异常告警 | 规则名、设备、观测窗口、实际值/阈值、触发依据、起止时间 | 快照 `alerts` |
| 采集队列 / 抓包信息 | 网卡、抓包状态、运行时长、捕获/转换/跳过、入队/队列长度/容量、丢弃、采集错误 | 快照 `queue` |
| 最近抓包记录 | 最新 20 条：时间、协议、源→目的、长度 | 快照 `recent_packets` |

横幅提示：接口异常（红）、等待首批数据（黄）、固定样例数据（蓝）、无数据（灰）。

## 5. 接口

| 路由 | 方法 | 说明 |
| --- | --- | --- |
| `/` | GET | 渲染页面 |
| `/api/state` | GET | 只读状态快照（JSON） |
| `/api/health` | GET | 健康检查，返回 `{"ok": true}` |
| `/api/export` | GET | 把当前快照导出为 JSON 附件下载 |

`/api/state` 的主要字段：

```text
source            数据来源：live / sample
updated_at        最近一次快照时间（Unix 秒），未就绪时为 null
ready             是否已有有效数据
probes[]          target / type / status(ok|fail) / latency_ms / elapsed_ms / last_probe_at / error
window            seconds / packets / bytes / truncated
alerts[]          type / device_ip / start_time / end_time / 观测窗口 / 实际值 / 阈值 / reason
trend[]           start_time / packet_count / bytes
queue             length / capacity / dropped / capture_errors / consumer_errors / last_error
                  / iface / running / elapsed_s / captured / converted / skipped / enqueued
recent_packets[]  timestamp / src_ip / dst_ip / src_port / dst_port / protocol / length
```

本机实测（回放 `dns_fail.pcap`，启动 4 秒后）：

```text
source=live ready=True window.packets=18 window.bytes=1433 alerts=1 trend_points=1 recent=18
告警：DNS 失败 · 192.168.1.35 · 60 秒内收到 8 次 DNS 失败响应，阈值为 5 次
```

## 6. 配置（config.py）

实时相关配置全部集中在 `config.py`：

```python
# 告警阈值
DNS_FAILURE_WINDOW_SECONDS = 60
DNS_FAILURE_THRESHOLD = 5
TCP_RESET_WINDOW_SECONDS = 60
TCP_RESET_RATE_THRESHOLD = 0.50
TCP_RESET_MIN_PACKETS = 4

# 实时统计与页面快照
LIVE_WINDOW_SECONDS = 60          # 页面“最近时间窗”
LIVE_REFRESH_SECONDS = 1.0        # 快照发布间隔（页面轮询是 2 秒，与它无关）
LIVE_MAX_PACKET_RECORDS = 20_000  # 内存中最多保留的包记录
LIVE_MAX_ALERTS = 100             # 快照里最多返回的告警条数
LIVE_TREND_BUCKET_SECONDS = 1
LIVE_MAX_TREND_POINTS = 61

# 主动探测
PROBE_TIMEOUT_SECONDS = 2.0
PROBE_INTERVAL_SECONDS = 10.0
PROBE_TARGETS = (
    {"name": "网关", "type": "icmp", "target": "192.168.1.1"},
    {"name": "DNS", "type": "dns", "target": "114.114.114.114", "query": "example.com"},
    {"name": "外网", "type": "tcp", "target": "1.1.1.1", "port": 443},
)
```

> **演示前请改 `PROBE_TARGETS` 的网关地址**：默认 `192.168.1.1` 是占位值。本机实测所在网络是 `10.19.27.x`，网关探测会显示红灯（这是“目标不对”，不是网络坏了）。用 `ipconfig` 查到默认网关后改这一项即可。DNS 与 TCP 目标同理，按现场网络填写。
>
> 网卡还可以用 `config.json` 或环境变量 `SNIFFER_IFACE` 指定，优先级：命令行参数 > 环境变量 > `config.json` > 自动选择。`sniffer.py --save-config --iface "WLAN"` 可写入 `config.json`（该文件是机器本地配置，已在 `.gitignore` 中忽略）。

## 7. 回放模式（无抓包权限时的保底演示）

```bash
python run_live.py --replay samples/dns_fail.pcap
```

回放会把样例包送进和实时抓包完全相同的“转换 → 入队 → 消费 → 快照”链路。样例里的时间戳是构造日期（2026-11-24），而快照按“最近 60 秒”过滤，因此程序会把整批记录的时间戳**平移到当前时刻**（保持包间隔不变），否则页面会显示 0 包 0 字节。

注意：回放是一次性灌入，数据大约在启动后的 60 秒窗口内可见，之后窗口自然清空。演示时先启动程序、再打开页面即可。

## 8. 排错

| 现象 | 原因与处理 |
| --- | --- |
| 页面一直显示“样例数据” | 直接打开了 `web/app.py` 的单机样例模式，或连到了旧进程。请用 `python run_live.py` 启动，并确认端口没被占用 |
| `[失败] 端口 8000 已被占用` | 旧实例还在。`netstat -ano \| findstr :8000` 找 PID 后 `taskkill /PID <PID> /F`，或 `--port 8001` |
| `[失败] 缺少 libpcap/Npcap 驱动` | 安装 Npcap 后重启；离线分析不受影响 |
| `[失败] 没有抓包权限` | 以管理员运行，或检查 Npcap 安装选项 |
| `[失败] 网卡「xxx」不存在` | 用 `python run_live.py --list` 看可用网卡，优先标「推荐」的那块 |
| 网关节点红灯但能上网 | `PROBE_TARGETS` 里的网关地址不是本机默认网关，见第 6 节 |
| 外网节点红灯 | 目标被防火墙/网络策略拦截，或本机确实不通；换成本机可达的目标 |
| 页面提示“状态快照读取失败” | 后端异常，看启动终端日志 |
| `python sniffer.py --duration 3` 退出码 3 | 这段时间一个包都没抓到（网络空闲或选错网卡）。这是脚本约定：抓到包返回 0、一个没抓到返回 3，不是崩溃。加长 `--duration` 或换网卡再试 |

## 9. 与 11/27 分工的对照（扩展项）

11/27 分工文档把下列内容列为**扩展项**，不作为主流程验收前置条件。当前实现状态：

| 扩展项 | 状态 |
| --- | --- |
| 设备实时排行 | **未实现**（离线报告有设备排行；实时快照不含 `device_ranking`，页面无该面板） |
| 实时协议分布 | **未实现** |
| 健康度综合评分 | **未实现**（页面只有节点红绿灯与告警，没有加权分数） |
| 流量突增规则 | **未实现** |
| 实时 CSV 导出 | **未实现**（实时只有 `/api/export` 的 JSON；离线有 JSON + 3 个 CSV） |
| 实时数据持久化 | **未实现**（无历史库，关掉页面与进程后实时数据不保留） |

## 10. 已知限制

- 被动嗅探只能看到本机网卡能收到的流量；没有交换机镜像时，局域网内其他设备的流量看不到。
- 队列满时丢**新**包并累加 `dropped`，只是防止内存无限增长，不等于解决高负载丢包。
- TCP 重传/重置率是近似判断；抓包点、丢包和采集范围都会影响结果，告警只作为“排查线索”。
- 重置率规则在样本很小时也可能触发（最少 4 个 TCP 包）。本机实测就出现过 4 包中 2 个 RST、恰好 50% 达到阈值而告警的情况，演示时应说明这是小样本。
- 实时流式解析比离线占用更多 CPU；极端大流量下可能有解析延迟。
- 探测线程串行执行三个目标，最坏情况一轮约 `目标数 × 超时`（默认 2 秒 × 3）。

## 11. 验证记录

- 实时链路自检：`python scripts/check_realtime.py`，本机 9/9 通过（含真实网卡启停）。
- 全量单元测试：`pytest`，本机 38 项通过（含 3 项回放回归测试）。
- 实测记录与证据（启动输出、接口返回、页面渲染 DOM、截图）见 [12月2日_最终核查与验收实测记录.md](./docs/report/12月2日_最终核查与验收实测记录.md)。
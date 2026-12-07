# 局域网实时流量监控与故障诊断系统

一个面向校园网与小型局域网排查场景的网络课程项目。系统以**实时监控为主、离线分析为辅**，采用“被动嗅探 + 主动探测”双引擎架构：通过 Scapy 实时监听网卡流量，按固定周期主动探测网关、DNS 与外网节点，经线程安全队列送入分析模块，并通过 Web 仪表盘展示节点状态、流量趋势与可解释的异常告警；同时保留离线 PCAP 分析能力，支持对历史抓包文件进行协议解析与统计。项目覆盖底层网络嗅探、多线程并发、Socket 网络探测与 Flask Web 开发等技术点。

## 系统架构

```text
+-------------------------------------------+
|              Web UI（Flask）               |
|      节点状态 / 流量趋势 / 采集队列 / 告警      |
+---------------------^---------------------+
                      | HTTP 轮询读取只读状态快照
+---------------------+---------------------+
|            LiveState（状态中心）            |
|        队列消费 + 定时探测 + 快照维护         |
+-----------^---------------------^---------+
            | 调用分析规则          | 调用主动探测
+-----------+---------+   +-------+-------+
|   analyzer（分析）   |   | prober（探测） |
| DNS 失败/TCP 重置检测 |   | ICMP/DNS/TCP  |
+-----------^---------+   +---------------+
            | 消费统一格式记录
+-----------+---------+
|  有界队列 queue.Queue |
+-----------^---------+
            | 生产统一记录
+-----------+---------+
|  sniffer（被动嗅探）  |
+-----------^---------+
            | Scapy / Npcap
+-----------+---------+
|        网卡实时流量     |
+---------------------+
```

## 环境要求

- Python 3.10 及以上版本
- 操作系统：Windows / macOS / Linux
- Windows 实时抓包需安装 Npcap；建议以管理员身份运行 PowerShell
- macOS / Linux 抓包需使用 root 权限（sudo）
- 依赖库详见 `requirements.txt`，主要包括：
  - `scapy`：实时抓包与协议解析
  - `flask`：Web 服务与 API 接口

## 快速开始

### 实时监控

1. 查看可用网卡，确认标有 `[推荐]` 的网卡描述名：

```powershell
python run_live.py --list
```

2. 启动实时监控：

```powershell
python run_live.py --iface "网卡描述名" --port 8000
```

其他启动方式：

```powershell
python run_live.py                         # 自动选择推荐网卡
python run_live.py --no-sniff              # 仅 Web 与探测，无抓包权限时使用
python run_live.py --replay samples/normal.pcap  # 回放 PCAP 演示
```

3. 浏览器访问 `http://127.0.0.1:8000`，打开实时监控仪表盘。

### 离线分析

对已保存的 PCAP 文件进行离线解析，输出 JSON 报告与 CSV 统计文件：

```powershell
python main.py --input <pcap文件路径> --output <输出目录> --top 20
```

## 功能与诊断逻辑

### 节点状态（主动探测）

系统每 10 秒执行一轮探测，分别检测网关 ICMP 可达性、DNS 解析能力与外网 TCP 连通性，并记录每项目标的状态与时延。例如网关可达而 DNS 探测持续失败时，可结合告警判断为 DNS 解析环节异常，提示检查 DNS 配置或解析器状态。

### 流量统计与趋势

仪表盘基于 60 秒滑动窗口展示当前包数、字节数与每秒流量趋势，流量窗口每秒更新一个统计桶，用于观察流量波动与突发情况。

### 异常告警

分析模块按可配置规则生成告警，当前覆盖两类场景：

- **DNS 失败告警**：滑动窗口内 DNS 失败次数达到阈值时触发
- **TCP 重置率告警**：窗口内 TCP RST 包占比达到阈值、且样本数满足最小包数要求时触发

协议分布与设备流量排行通过离线分析报告输出，实时页面不提供这两项统计。

## 配置说明

探测目标与检测阈值集中在 `config.py` 中管理。探测目标以元组形式配置：

```python
PROBE_TARGETS = (
    {"name": "网关", "type": "icmp", "target": "192.168.1.1"},
    {"name": "DNS", "type": "dns", "target": "114.114.114.114", "query": "example.com"},
    {"name": "外网", "type": "tcp", "target": "1.1.1.1", "port": 443},
)
```

主要检测参数：

```python
PROBE_INTERVAL_SECONDS = 10.0      # 主动探测周期
PROBE_TIMEOUT_SECONDS = 2.0        # 单次探测超时
DNS_FAILURE_WINDOW_SECONDS = 60    # DNS 失败统计窗口
DNS_FAILURE_THRESHOLD = 5          # 窗口内失败次数阈值
TCP_RESET_WINDOW_SECONDS = 60      # TCP 重置统计窗口
TCP_RESET_RATE_THRESHOLD = 0.50    # RST 占比阈值
TCP_RESET_MIN_PACKETS = 4          # 触发所需最小 TCP 包数
```

更换测量区域时，需重新获取本机网关与 DNS 地址并更新配置，避免沿用旧参数导致探测结果失真。

## 项目结构

```text
.
├── run_live.py        # 实时监控入口（参数解析、启动嗅探与 Web 服务）
├── main.py            # 离线分析入口（PCAP 解析、统计与报告导出）
├── sniffer.py         # 被动嗅探模块（Scapy 抓包，记录写入有界队列）
├── parser.py          # 离线协议解析模块（PCAP 转统一字段记录）
├── prober.py          # 主动探测模块（ICMP/DNS/TCP 测量）
├── analyzer.py        # 分析规则（DNS 失败、TCP 重置率检测、趋势统计）
├── live_state.py      # 状态中心（队列消费、定时探测、只读快照维护）
├── reporter.py        # 报告导出模块（JSON/CSV 导出）
├── config.py          # 探测目标与检测阈值配置
├── web/
│   ├── app.py         # Flask 后端与 API
│   └── templates/
│       └── index.html # 仪表盘前端页面
├── docs/              # 字段规范、操作指南与工作报告
├── tests/             # 测试代码
├── conftest.py        # pytest 配置（将仓库根目录加入 sys.path）
├── pyproject.toml     # 项目与测试配置
└── requirements.txt   # 依赖列表
```

## 测试与验收

- 测试基于 pytest 运行，完整测试集应全部通过：

```powershell
python -m pytest -p no:cacheprovider
```

- Windows 下通过 Npcap 驱动抓包，Linux/macOS 下使用系统原生套接字。
- 多网卡环境（如启用 VPN 或存在虚拟网卡）下，应通过 `--iface` 显式指定监听网卡，避免抓错流量。
- ICMP 探测通过 subprocess 调用系统自带 ping 命令实现，以兼容不同操作系统的权限差异。

## 已知局限

1. 被动嗅探受网卡权限与网络接入方式限制，在未配置交换机镜像端口的情况下，只能监控本机所在网段及本机收发的流量。
2. 实时流式解析的 CPU 开销高于离线解析，在极端大流量场景下可能出现处理延迟；队列满时按既定策略丢弃新包并记录丢弃数。
3. 小样本窗口下的告警示意意义有限，需结合多个时间窗口与主动探测结果综合判断。

## 团队分工

- **成员 A（采集与解析）**：负责 `parser.py` 与 `sniffer.py`，实现离线 PCAP 解析、Scapy 实时抓包、Socket 原始 ICMP/DNS 探测与有界队列对接。
- **成员 B（探测与分析）**：负责 `prober.py`、`analyzer.py` 与 `config.py`，实现流量、DNS/TCP 的异常检测规则，设计健康度评分算法，制定阈值。
- **成员 C（Web 与集成）**：负责 `web/`、`main.py`、`live_state.py` 与 `reporter.py`，搭建 Flask 后端、仪表盘前端、状态快照维护、数据导出与系统集成联调。





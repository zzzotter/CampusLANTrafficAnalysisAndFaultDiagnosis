# 演示机操作说明（成员 A：网卡选择 / 权限错误 / 停止运行）

> 对应 11/27—11/30 分工里 A 的最后一项：“准备网卡选择、权限错误和停止运行的操作说明”。
> 本文命令与输出均在演示机（Windows 11、Python 3.13.7、scapy 2.8.0、Npcap 1.90）上真实执行过，
> 执行日期 2026-12-02，用于最终验收现场照做。

## 一、演示前的三条准备

1. 确认 Npcap 已安装：`C:\Windows\System32\Npcap\wpcap.dll` 存在即可。
2. 确认终端能运行 Python：`python --version` → `Python 3.13.7`。
3. 进入项目根目录（含 `main.py`、`run_live.py` 的那一层）。

## 二、网卡选择

先列网卡：

```powershell
python run_live.py --list
```

本机真实输出：

```text
可用网卡：
  1. [推荐] Intel(R) Wi-Fi 6E AX211 160MHz  (10.19.27.225)
  2. [虚拟] Hyper-V Virtual Ethernet Adapter  (172.28.128.1)
  3. [虚拟] Microsoft Wi-Fi Direct Virtual Adapter  (169.254.109.42)
  4. [虚拟] Microsoft Wi-Fi Direct Virtual Adapter #2  (169.254.72.75)
  5. [虚拟] Software Loopback Interface 1  (127.0.0.1)
  6. [虚拟] VirtualBox Host-Only Ethernet Adapter  (192.168.56.1)
  7. [虚拟] WAN Miniport (IP)  (无 IP)
  8. [虚拟] WAN Miniport (IPv6)  (无 IP)
  9. [虚拟] WAN Miniport (Network Monitor)  (无 IP)
```

选择规则：

- 演示一律选标 **`[推荐]`** 的那块（有真实 IP、非环回、非虚拟）。
- `169.254.x.x` 是“网线/关联没准备好”的自动地址，不要选。
- `WAN Miniport`、`Wi-Fi Direct`、`Hyper-V`、`VirtualBox` 都是抓不到真实流量的虚拟接口。

三种指定方式（优先级从高到低）：

```powershell
python run_live.py --iface "Intel(R) Wi-Fi 6E AX211 160MHz"   # 1. 命令行参数（描述名或 \Device\NPF_{GUID} 全名都行）
$env:SNIFFER_IFACE="WLAN"; python run_live.py                 # 2. 环境变量
python sniffer.py --save-config --iface "WLAN"                # 3. 写入 config.json（本机配置，不入库）
```

不指定时自动选第一个“推荐”网卡。启动后会打印来源，便于确认没有选错：

```text
[网卡] Intel(R) Wi-Fi 6E AX211 160MHz（来源：自动选择）
```

## 三、权限与驱动错误

程序在真正开抓包之前会先做一次“打开即关闭”的预检（`sniffer.py` 的 `preflight_capture`），
把权限/驱动问题提前暴露，不会出现“显示在抓包、实际 0 个包”。三类常见错误的中文提示：

| 场景 | 触发方式 | 实际提示 |
| --- | --- | --- |
| 没装 Npcap | 卸载 Npcap 后启动 | `[失败] 缺少 libpcap/Npcap 驱动，无法实时抓包；请安装 Npcap 后重启程序（离线分析不受影响）。` |
| 没有抓包权限 | 受限账户运行 | `[失败] 没有抓包权限。Windows 请以管理员身份运行并确认已安装 Npcap；Linux 请用 root 或授予 CAP_NET_RAW 能力。` |
| 网卡名写错 | `--iface "不存在的网卡"` | `[失败] 网卡「不存在的网卡」不存在。可用网卡：Intel(R) Wi-Fi 6E AX211 160MHz、…` |

> 证据等级：第三条“网卡名写错”在本机实测触发（`scripts/check_realtime.py` 第 4a 项，输出见下）；
> 前两条的中文文案来自 `sniffer.py` 的 `explain_capture_error()`（静态审查），
> 本次未卸载 Npcap、也没有受限账户，因此**未实测**这两条提示，现场以实际终端输出为准。

本次实测环境提示 Npcap 可用（`python sniffer.py --duration 3`）：

```text
sniffer v1.3｜scapy 2.8.0｜网卡 9 个｜libpcap/Npcap 可用
采集 3.56s｜原始 14 包｜转换成功 14｜跳过 0｜失败 0｜入队 14｜丢弃 0｜队列剩 0/5000
```

> 说明：Npcap 安装时若勾选“Restrict Npcap driver's access to Administrators only”，
> 非管理员会拿到“没有抓包权限”。本机未勾选，所以非管理员也能抓包；
> 验收机如果报权限错误，用管理员 PowerShell 重跑同一条命令即可。

## 四、启动、观察、停止

启动（默认 8000 端口；下面示例为了避开占用中的 8000，实际用的是 8011）：

```powershell
python run_live.py            # 默认 8000
python run_live.py --port 8011
```

看到下面这段就可以打开浏览器 `http://127.0.0.1:8000`：

```text
════════════════════════════════════════════════════
  局域网实时监控与故障诊断系统
  Web 地址：http://127.0.0.1:8011
  抓包网卡：Intel(R) Wi-Fi 6E AX211 160MHz（来源：自动选择）
  队列容量：5000
  按 Ctrl+C 停止
════════════════════════════════════════════════════
```

停止：在终端按 **Ctrl+C**，程序会停探测线程、停抓包线程并打印采集汇总：

```text
正在停止…
采集汇总：网卡 Intel(R) Wi-Fi 6E AX211 160MHz｜运行 6.54 秒｜捕获 101｜转换成功 101｜跳过 0｜入队 101｜丢弃 0
已停止。
```

要点：

- 停止是幂等的，重复按 Ctrl+C 不会报错。
- 正常停止后端口会释放，可以立即再次启动。
- 若终端被强制关闭（直接点 ×），端口可能被残留进程占着，见下一节。

## 五、端口被占用

启动时会先做绑定检查，被占用会直接给出处理办法，不会出现“抓包正常、浏览器连到旧实例”：

```text
[失败] 端口 8000 已被占用，无法启动 Web 服务。
  常见原因：之前启动的 web/app.py 或 run_live.py 还在运行。
  ...
    netstat -ano | findstr :8000      # 找到占用进程的 PID
    taskkill /PID <PID> /F            # 结束旧进程
    或换端口：python run_live.py --port 8001
```

## 六、没有抓包权限时的两种保底演示

```powershell
python run_live.py --no-sniff                      # 只演示页面 + 主动探测
python run_live.py --replay samples/dns_fail.pcap  # 用样例回放整条实时链路（含 DNS 告警）
```

回放模式会把样例时间戳平移到当前时刻，所以页面上能立刻看到 18 包、1.4 KB 和 1 条 DNS 告警；
数据在启动后约 60 秒内可见，演示时先启动程序再打开页面。

## 七、现场 30 秒检查清单

- [ ] `python run_live.py --list` 能看到 `[推荐]` 网卡。
- [ ] 启动后终端出现“抓包网卡：…（来源：…）”，不是“已跳过”。
- [ ] 页面顶部角标是“实时数据”，不是“样例数据”。
- [ ] 采集队列面板里“抓包状态=运行中”，“捕获/入队”在涨，“丢弃”保持 0。
- [ ] 按 Ctrl+C 后打印采集汇总，无异常栈。
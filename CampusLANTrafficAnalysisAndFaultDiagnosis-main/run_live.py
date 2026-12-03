"""统一启动入口：实时监控 Web 服务（成员 C，11/28 交付）

启动方式：
    python run_live.py                              # 自动选择网卡
    python run_live.py --iface "以太网"              # 指定网卡
    python run_live.py --no-sniff                   # 仅 Web + 探测（无抓包权限时）
    python run_live.py --replay samples/normal.pcap # 回放 pcap 演示

职责：把 A 的 sniffer、B 的 live_state、C 的 Flask 串成一条完整链路：
    网卡抓包 → 有界队列 → 分析消费 → 状态快照 → Web 页面
"""

from __future__ import annotations

import argparse
import socket
import time
from queue import Queue

from live_state import LiveState
from sniffer import (
    CaptureError,
    PacketSniffer,
    check_capture_env,
    list_ifaces,
    replay as sniffer_replay,
)
from web.app import app, set_snapshot_provider


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="run_live.py",
        description="实时监控 Web 服务：抓包 → 分析 → 页面",
    )
    p.add_argument("--iface", default=None, help="网卡名或描述，如 以太网 / WLAN")
    p.add_argument("--port", type=int, default=8000, help="Web 端口（默认 8000）")
    p.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    p.add_argument("--no-sniff", action="store_true",
                   help="不启动实时抓包（仅 Web + 探测）")
    p.add_argument("--replay", default=None, help="回放 pcap 文件代替实时抓包")
    p.add_argument("--queue-max", type=int, default=5000, help="队列容量")
    p.add_argument("--list", action="store_true", help="列出可用网卡后退出")
    return p


def port_is_free(host: str, port: int) -> bool:
    """检查端口能否绑定。

    Windows 下 Flask 默认开 SO_REUSEADDR，多个进程可以同时监听同一端口，
    浏览器可能连到旧实例。这里故意不开 SO_REUSEADDR 做一次真实绑定检查。
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
        except OSError:
            return False
    return True


def print_port_busy(port: int) -> None:
    print(f"[失败] 端口 {port} 已被占用，无法启动 Web 服务。")
    print("  常见原因：之前启动的 web/app.py 或 run_live.py 还在运行。")
    print("  Windows 下多个实例能同时监听同一端口，浏览器可能连到旧实例，")
    print("  表现就是页面一直停在「样例数据」。")
    print("  处理办法：")
    print(f"    netstat -ano | findstr :{port}      # 找到占用进程的 PID")
    print("    taskkill /PID <PID> /F              # 结束旧进程")
    print(f"    或换端口：python run_live.py --port {port + 1}")


def print_startup_info(
    sniffer: PacketSniffer | None,
    host: str,
    port: int,
    iface_label: str | None = None,
) -> None:
    """打印启动摘要，方便确认链路状态。"""
    print("═" * 52)
    print("  局域网实时监控与故障诊断系统")
    print(f"  Web 地址：http://{host}:{port}")
    if sniffer is not None:
        label = iface_label or sniffer.iface
        print(f"  抓包网卡：{label}（来源：{sniffer.iface_source}）")
        print(f"  队列容量：{sniffer.queue_maxsize}")
    else:
        print("  实时抓包：已跳过（--no-sniff 或回放模式）")
    print("  按 Ctrl+C 停止")
    print("═" * 52)


def shift_records_to_now(records: list[dict], now: float | None = None) -> list[dict]:
    """把回放记录的时间戳整体平移到当前时刻。

    样例 pcap 里的时间戳是构造日期（如 2026-11-24），而实时快照按"最近 60 秒"
    过滤；不平移的话回放数据全部落在窗口之外，页面会显示 0 包 0 字节。
    平移只改时间，不改包之间的相对间隔，包数/字节数/告警依据因此保持一致。
    """
    if not records:
        return []
    now = time.time() if now is None else now
    offset = now - max(float(record["timestamp"]) for record in records)
    shifted = []
    for record in records:
        item = dict(record)
        item["timestamp"] = float(record["timestamp"]) + offset
        if "capture_time" in item:
            item["capture_time"] = item["timestamp"]
        shifted.append(item)
    return shifted


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list:
        print("可用网卡：")
        for i, iface in enumerate(list_ifaces(), 1):
            mark = ("推荐" if iface["recommended"]
                    else "虚拟" if iface["is_virtual"]
                    else "环回" if iface["is_loopback"] else "")
            print(f"  {i}. [{mark}] {iface['description']}  "
                  f"({', '.join(iface['ips']) or '无 IP'})")
        return 0

    # ---- 1. 环境检查 ----
    env = check_capture_env()
    if not env["libpcap_provider"] and not args.no_sniff and not args.replay:
        print("[提示] 当前没有可用的 libpcap/Npcap 提供者。")
        print("  离线分析不受影响；实时抓包请安装 Npcap 并以管理员身份运行。")
        print("  将自动降级为 --no-sniff 模式（仅 Web 页面 + 探测）。\n")
        args.no_sniff = True

    # ---- 1.5 端口预检（避免抓包正常、Web 却被旧实例占着）----
    if not port_is_free(args.host, args.port):
        print_port_busy(args.port)
        return 2

    # ---- 2. 初始化采集（A）----
    sniffer: PacketSniffer | None = None
    iface_label: str | None = None
    if args.replay:
        print(f"[回放模式] 从 {args.replay} 读取数据…")
        records, _stats = sniffer_replay(args.replay, queue_maxsize=args.queue_max)
        # 样例包是 11/24 的时间戳，平移到当前时刻后才会落进"最近 60 秒"窗口
        records = shift_records_to_now(records)
        # 回放模式：用普通队列装这批记录，交给 B 消费
        replay_queue: "Queue[dict]" = Queue(maxsize=args.queue_max)
        for rec in records:
            replay_queue.put_nowait(rec)
        # 构造一个假的 stats 回调
        def _replay_stats() -> dict:
            return {"dropped": 0, "capture_errors": 0, "convert_failed": 0,
                    "last_error": None}
        state = LiveState(replay_queue, _replay_stats)
        print(f"  回放了 {len(records)} 条记录，时间戳已平移到当前时间并完成入队。\n")
    elif args.no_sniff:
        # 无抓包：用一个空队列（消费者不会收到包，只跑探测）
        empty_queue: "Queue[dict]" = Queue(maxsize=args.queue_max)
        def _noop_stats() -> dict:
            return {"dropped": 0, "capture_errors": 0, "convert_failed": 0,
                    "last_error": None}
        state = LiveState(empty_queue, _noop_stats)
    else:
        try:
            sniffer = PacketSniffer(
                iface=args.iface,
                queue_maxsize=args.queue_max,
            )
            sniffer.start()
        except CaptureError as exc:
            print(f"[失败] {exc}")
            return 2
        # 把 NPF 设备路径换成人类可读的网卡描述，页面上显示更直观
        iface_label = next(
            (i["description"] for i in list_ifaces() if i["name"] == sniffer.iface),
            sniffer.iface,
        )

        def _stats_with_label() -> dict:
            data = sniffer.stats()
            data["iface"] = iface_label
            data["iface_source"] = sniffer.iface_source
            return data

        state = LiveState(sniffer.pkt_queue, _stats_with_label)
        print(f"[网卡] {iface_label}（来源：{sniffer.iface_source}）")

    # ---- 3. 启动分析（B）并接入 Flask（C）----
    state.start()
    set_snapshot_provider(state.get_snapshot)

    # ---- 4. 启动 Web ----
    print_startup_info(sniffer, args.host, args.port, iface_label)

    exit_code = 0
    try:
        app.run(host=args.host, port=args.port, debug=False, use_reloader=False)
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        print(f"\n[失败] Web 服务启动失败：{exc}")
        print("  端口可能被旧进程占用，请换端口重试：python run_live.py --port 8001")
        print_port_busy(args.port)
        exit_code = 2
    finally:
        print("\n正在停止…")
        state.stop(timeout=3.0)
        if sniffer is not None:
            sniffer.stop(timeout=2.0)
            st = sniffer.stats()
            print(
                f"采集汇总：网卡 {iface_label or st.get('iface')}｜运行 {st.get('elapsed_s', 0)} 秒｜"
                f"捕获 {st.get('captured', 0)}｜转换成功 {st.get('converted', 0)}｜"
                f"跳过 {st.get('skipped', 0)}｜入队 {st.get('enqueued', 0)}｜"
                f"丢弃 {st.get('dropped', 0)}"
            )
        print("已停止。")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
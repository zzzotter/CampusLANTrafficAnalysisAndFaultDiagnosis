"""成员 C：Flask Web 骨架、状态接口与导出（11/29 交付）。

职责：
- /api/state   返回只读状态快照（JSON），结构即与 B 的契约；
- /api/export  导出当前快照为 JSON 文件（供下载）；
- /api/health  健康检查；
- /            渲染前端页面。

11/27：B 的真实快照还没就绪，`get_snapshot()` 返回固定格式的样例状态，
       用于打通「页面 → 接口 → 展示」链路。
11/28：通过 `set_snapshot_provider(live_state.get_snapshot)` 接入 B 的
       真实快照；页面增加"尚无数据"提示与接口异常兜底。
11/29：新增 /api/export JSON 导出端点；趋势图升级为 Canvas 折线图；
       告警列表展示阈值与观测窗口。

启动方式：
    单独启动（样例模式）：python web/app.py
    统一启动（真实数据）：python run_live.py --iface "以太网"
"""

from __future__ import annotations

import io
import json
import time
from datetime import datetime, timezone
from typing import Callable, Optional

from flask import Flask, Response, jsonify, render_template

app = Flask(__name__)

# ---------------------------------------------------------------------------
# 状态快照契约（与 B 约定，B 的真实快照必须包含这些字段）
#
#   source        str    数据来源：sample=样例，live=真实快照（页面据此显示角标）
#   updated_at    float|null  最近一次状态更新时间（Unix 秒）；
#                             真实快照启动后第一轮探测/分析完成前为 None
#   ready         bool   是否已有有效数据（updated_at 非 None）
#   probes        list   主动探测结果：target/type/status/latency_ms/elapsed_ms/
#                        last_probe_at/error
#   window        dict   最近时间窗内的包数/字节数：
#                        seconds/packets/bytes/truncated
#   alerts        list   告警及依据：type/device_ip/start_time/end_time/reason
#   trend         list   流量趋势点：start_time/packet_count/bytes
#   queue         dict   队列状态：length/capacity/dropped/capture_errors/
#                        last_error/consumer_errors
# ---------------------------------------------------------------------------

SAMPLE_STATE: dict = {
    "updated_at": None,
    "source": "sample",  # sample=样例数据，live=真实快照（页面据此显示角标）
    "ready": True,
    "probes": [
        {
            "target": "网关 192.168.1.1",
            "type": "icmp",
            "status": "ok",           # ok / fail
            "latency_ms": 3.2,
            "elapsed_ms": 3.5,
            "last_probe_at": None,
            "error": None,
        },
        {
            "target": "DNS 114.114.114.114",
            "type": "dns",
            "status": "fail",
            "latency_ms": None,
            "elapsed_ms": 2001.0,
            "last_probe_at": None,
            "error": "解析超时（2 秒）",
        },
        {
            "target": "外网 www.baidu.com:443",
            "type": "tcp",
            "status": "ok",
            "latency_ms": 21.5,
            "elapsed_ms": 22.0,
            "last_probe_at": None,
            "error": None,
        },
    ],
    "window": {
        "seconds": 60,
        "packets": 1234,
        "bytes": 456789,
    },
    "alerts": [
        {
            "type": "DNS 失败",
            "device_ip": "192.168.1.35",
            "start_time": None,
            "end_time": None,
            "reason": "60 秒内收到 8 次 DNS 失败响应，阈值为 5 次",
        },
    ],
    "trend": [],
    "queue": {
        "length": 0,
        "capacity": 5000,
        "dropped": 0,
        "capture_errors": 0,
        "last_error": None,
    },
}

# 真实快照来源。B 的消费者线程就绪后，C 调用 set_snapshot_provider 接入；
# 在此之前保持 None，接口返回样例状态。
_snapshot_provider: Optional[Callable[[], dict]] = None


def set_snapshot_provider(provider: Callable[[], dict]) -> None:
    """接入 B 的真实只读快照：set_snapshot_provider(live_state.get_snapshot)。"""
    global _snapshot_provider
    _snapshot_provider = provider


def get_snapshot() -> dict:
    """返回当前状态快照。

    未接真实数据前返回固定样例（source=sample）；
    接入真实快照后透传 B 的结果。B 首次 _publish 完成之前
    updated_at 为 None，页面据此显示"等待数据"提示。
    """
    if _snapshot_provider is not None:
        try:
            snapshot = _snapshot_provider()
        except Exception:
            # B 的快照读取异常（锁竞争、字段缺失等）不崩溃，
            # 返回错误标记让页面显示"状态读取失败"
            return {
                "source": "live",
                "updated_at": time.time(),
                "ready": False,
                "error": "状态快照读取失败，请查看后端日志。",
                "probes": [],
                "window": {"seconds": 60, "packets": 0, "bytes": 0},
                "alerts": [],
                "trend": [],
                "queue": {"length": 0, "capacity": 0, "dropped": 0,
                          "capture_errors": 0, "last_error": "快照异常"},
            }
        # B 的快照不含 ready 字段时由页面根据 updated_at 自行判断
        if "ready" not in snapshot:
            snapshot["ready"] = snapshot.get("updated_at") is not None
        return snapshot

    # 样例模式：更新时间用当前时刻，其余字段保持固定示例值
    snapshot = dict(SAMPLE_STATE)
    snapshot["updated_at"] = time.time()
    snapshot["ready"] = True
    if snapshot["probes"]:
        for p in snapshot["probes"]:
            p["last_probe_at"] = time.time()
    return snapshot


@app.get("/api/state")
def api_state():
    """只读状态快照。接入真实数据后结构不变，页面无需改动。"""
    return jsonify(get_snapshot())


@app.get("/api/health")
def api_health():
    return jsonify({"ok": True})


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/export")
def api_export():
    """导出当前快照为 JSON 文件。

    点击页面"导出 JSON"按钮触发下载；文件名含时间戳避免覆盖。
    导出内容与 /api/state 返回的完全一致（只读快照副本）。
    """
    snapshot = get_snapshot()
    json_bytes = json.dumps(snapshot, ensure_ascii=False, indent=2).encode("utf-8")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"live_snapshot_{stamp}.json"
    return Response(
        io.BytesIO(json_bytes),
        mimetype="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(json_bytes)),
        },
    )


if __name__ == "__main__":
    # 骨架自测入口；正式启动由 run_live.py 统一完成（python run_live.py --iface "以太网"）。
    # debug=False：课程演示不要开启调试模式，避免意外代码执行。
    app.run(host="127.0.0.1", port=8000, debug=False)

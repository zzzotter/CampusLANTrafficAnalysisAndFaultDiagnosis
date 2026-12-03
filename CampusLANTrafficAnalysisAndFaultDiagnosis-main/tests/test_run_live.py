"""回放演示链路：样例时间戳必须平移到当前时刻，否则实时窗口过滤后为 0。"""

import time
from pathlib import Path
from queue import Queue

from live_state import LiveState
from run_live import shift_records_to_now
from sniffer import replay

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def test_shift_moves_records_into_now_and_keeps_spacing():
    records = [
        {"timestamp": 1000.0, "length": 10},
        {"timestamp": 1002.5, "length": 20},
        {"timestamp": 1005.0, "length": 30},
    ]
    now = 2_000_000.0
    shifted = shift_records_to_now(records, now=now)

    assert [item["timestamp"] for item in shifted] == [now - 5.0, now - 2.5, now]
    # 间距不变，包数/字节数不受影响
    assert shifted[1]["timestamp"] - shifted[0]["timestamp"] == 2.5
    assert [item["length"] for item in shifted] == [10, 20, 30]
    # 原列表不能被就地修改
    assert records[0]["timestamp"] == 1000.0


def test_shift_keeps_capture_time_in_sync_and_handles_empty():
    assert shift_records_to_now([]) == []
    shifted = shift_records_to_now(
        [{"timestamp": 10.0, "capture_time": 10.0}], now=50.0
    )
    assert shifted[0]["timestamp"] == shifted[0]["capture_time"] == 50.0


def test_shifted_replay_actually_reaches_the_live_window():
    records, stats = replay(str(SAMPLES / "dns_fail.pcap"))
    packets = Queue(maxsize=64)
    state = LiveState(packets, stats.as_dict, probe_targets=(), refresh_seconds=0.01)
    for record in shift_records_to_now(records):
        packets.put_nowait(record)

    state.start()
    try:
        deadline = time.monotonic() + 2.0
        snapshot = state.get_snapshot()
        while time.monotonic() < deadline:
            snapshot = state.get_snapshot()
            if snapshot["window"]["packets"] == len(records):
                break
            time.sleep(0.01)
        assert snapshot["window"]["packets"] == len(records)
        assert snapshot["window"]["bytes"] == 1433
        assert [alert["type"] for alert in snapshot["alerts"]] == ["DNS 失败"]
    finally:
        assert state.stop()
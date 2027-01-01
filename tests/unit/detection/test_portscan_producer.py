from __future__ import annotations

from api.detection.portscan_tail import KernelLogTailer, PortScanDetector
from api.detection.tier1 import FastPreFilter

MAC_FIELD = "MAC=00:11:22:33:44:55:de:ad:be:ef:00:01:08:00"


def _line(src: str, dst: str, dport: int, proto: str = "TCP") -> str:
    return (
        f"Sep 30 12:00:00 gadnet kern.warn kernel: [123.4] GADNET_PSCAN:IN=br-lan "
        f"OUT=br-lan {MAC_FIELD} SRC={src} DST={dst} LEN=60 TOS=0x00 PREC=0x00 "
        f"TTL=64 ID=1 DF PROTO={proto} SPT=40000 DPT={dport} WINDOW=64240 SYN URGP=0"
    )


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _detector(clock=None, **kw):
    return PortScanDetector(
        threshold=kw.pop("threshold", 20),
        window_seconds=kw.pop("window", 60),
        cooldown_seconds=kw.pop("cooldown", 600),
        clock=clock or _Clock(),
        **kw,
    )


def test_vertical_scan_raises_one_event_with_the_source_mac():
    det = _detector()
    events = [
        det.observe(_line("192.168.1.50", "192.168.1.20", p)) for p in range(1, 25)
    ]
    raised = [e for e in events if e]
    assert len(raised) == 1
    event = raised[0]
    assert event["event_type"] == "port_scan_attempt"
    assert event["source_ip"] == "192.168.1.50"
    assert event["unique_ports"] == 20
    assert event["source_mac"] == "de:ad:be:ef:00:01"
    assert event["reason"] == "vertical"


def test_horizontal_sweep_counts_hosts_too():
    det = _detector()
    raised = [
        det.observe(_line("192.168.1.50", f"192.168.1.{h}", 445)) for h in range(2, 30)
    ]
    event = next(e for e in raised if e)
    assert event["distinct_hosts"] == 20 and event["reason"] == "horizontal"


def test_cooldown_makes_one_scan_one_alert():
    clock = _Clock()
    det = _detector(clock)
    for p in range(1, 21):
        det.observe(_line("192.168.1.50", "192.168.1.20", p))
    clock.now += 60
    assert not any(
        det.observe(_line("192.168.1.50", "192.168.1.21", p)) for p in range(1, 30)
    )
    clock.now += 600
    assert any(
        det.observe(_line("192.168.1.50", "192.168.1.22", p)) for p in range(1, 30)
    )


def test_slow_trickle_outside_the_window_is_not_a_scan():
    clock = _Clock()
    det = _detector(clock)
    for p in range(1, 40):
        clock.now += 10
        assert det.observe(_line("192.168.1.50", "192.168.1.20", p)) is None


def test_ignored_sources_and_foreign_lines_never_count():
    det = _detector(ignore_sources={"192.168.1.1"})
    assert not any(
        det.observe(_line("192.168.1.1", "192.168.1.20", p)) for p in range(1, 40)
    )
    assert (
        det.observe("kernel: IPT-FORWARD-DROP: SRC=1.2.3.4 DST=5.6.7.8 DPT=1") is None
    )


def test_the_event_fires_the_real_tier1_port_scan_rule():
    det = _detector(threshold=20)
    event = next(
        e
        for e in (
            det.observe(_line("192.168.1.50", "192.168.1.20", p)) for p in range(1, 25)
        )
        if e
    )
    level, evidence = FastPreFilter(unique_ports_threshold=20).classify(event)
    assert level == "critical"
    assert evidence is not None and evidence.rule == "port_scan"


def test_tailer_starts_at_the_end_and_follows_rotation(tmp_path):
    log = tmp_path / "messages"
    log.write_text(_line("192.168.1.9", "192.168.1.20", 1) + "\n", encoding="utf-8")
    tail = KernelLogTailer(str(log))
    assert tail.read_new_lines() == []
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("first\nsecond\npartial")
    assert tail.read_new_lines() == ["first", "second"]
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(" line\n")
    assert tail.read_new_lines() == ["partial line"]
    log.unlink()
    log.write_text("after rotation\n", encoding="utf-8")
    assert tail.read_new_lines() == ["after rotation"]

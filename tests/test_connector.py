"""Tests for the SOCRadar -> NetWitness connector. Run: python -m pytest tests -q"""
from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import socradar_netwitness_connector as c  # noqa: E402


@pytest.fixture
def cfg(monkeypatch, tmp_path):
    for k in list(__import__("os").environ):
        if k.startswith(("SOCRADAR_", "NETWITNESS_", "CEF_", "SYSLOG_", "CONNECTOR_")):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SOCRADAR_API_KEY", "k")
    monkeypatch.setenv("SOCRADAR_COMPANY_ID", "1001")
    monkeypatch.setenv("NETWITNESS_SYSLOG_HOST", "127.0.0.1")
    monkeypatch.setenv("CONNECTOR_STATE_FILE", str(tmp_path / "state.json"))
    return c.Config()


def alarm(alarm_id=1, **kw):
    a = {
        "alarm_id": alarm_id, "alarm_type_id": 1326, "alarm_risk_level": "HIGH", "status": "OPEN",
        "date": "2026-12-11 06:42:29", "title": "Leak | found", "alarm_asset": "login.example.com",
        "tags": ["dark web", "leak"],
        "alarm_text": "<p>user=admin</p><br>path C:\\temp\nline two",
        "alarm_type_details": {"alarm_main_type": "Deep&Dark Web Monitoring",
                               "alarm_sub_type": "Dark Web Suspicious Content",
                               "alarm_generic_title": "Company Related Information Detected"},
    }
    a.update(kw)
    return a


def unescape_ext(v: str) -> str:
    out, i = [], 0
    while i < len(v):
        if v[i] == "\\" and i + 1 < len(v):
            out.append({"n": "\n", "r": "\r"}.get(v[i + 1], v[i + 1]))
            i += 2
        else:
            out.append(v[i])
            i += 1
    return "".join(out)


# ------------------------------------------------------------------ escaping
def test_header_escape():
    assert c.cef_header_escape("a|b\\c\nd=e") == "a/b/c d:e"


def test_extension_escape():
    assert c.cef_ext_escape("a=b\\c\r\nd|e") == "a\\=b\\\\c\\nd|e"


def test_plain_text_strips_html():
    assert c.plain_text("<p>a &amp; b</p><br/><b>c</b>   d") == "a & b\nc d"


# ------------------------------------------------------------------ CEF
def test_build_cef_fields(cfg):
    line = c.build_cef(alarm(), cfg)
    assert line.startswith("CEF:0|SOCRadar|XTI|" + c.__version__ + "|1326|Leak / found|8|")
    assert "externalId=1 " in line
    assert "dhost=login.example.com" in line
    assert "cs2=https://platform.socradar.com/app/company/1001/alarm-management?tab\\=approved" in line
    assert "msg=user\\=admin\\npath C:\\\\temp\\nline two" in line
    assert "\n" not in line and "\r" not in line


def test_build_cef_ipv4_asset_and_other(cfg):
    assert "dst=203.0.113.7" in c.build_cef(alarm(alarm_asset="203.0.113.7"), cfg)
    line = c.build_cef(alarm(alarm_asset="ExampleBrand"), cfg)
    assert "dhost=" not in line and "dst=" not in line and "cs4=ExampleBrand" in line


def test_severity_map(cfg):
    for level, sev in (("CRITICAL", 10), ("HIGH", 8), ("MEDIUM", 5), ("LOW", 3), ("INFO", 1)):
        assert c.build_cef(alarm(alarm_risk_level=level, title="t"), cfg).split("|")[6] == str(sev)


def test_rt_is_utc_epoch_ms(cfg):
    assert "rt=1796971349000" in c.build_cef(alarm(date="2026-12-11 06:42:29"), cfg)


def test_huge_text_fits_event_limit(cfg):
    text = ("ğüşİ x=y|z " * 40000)  # ~440 KB, multi-byte characters
    cfg.msg_max_chars = 1_000_000
    line = c.syslog_line(c.build_cef(alarm(alarm_text=text), cfg), cfg, "HIGH")
    assert len(line.encode("utf-8")) <= cfg.max_event_bytes
    assert line.endswith("[truncated]")
    assert not line.endswith("\\ [truncated]")


def test_default_msg_cap(cfg):
    line = c.build_cef(alarm(alarm_text="a" * 10000), cfg)
    msg = line.split(" msg=", 1)[1]
    assert len(msg) <= cfg.msg_max_chars


def test_independent_parser_round_trip(cfg):
    pycef = pytest.importorskip("pycef")
    a = alarm(title="T|1 = x", alarm_text="k=v | pipe \\ back\nslash ğ")
    parsed = pycef.parse(c.build_cef(a, cfg))
    assert parsed["DeviceVendor"] == "SOCRadar" and parsed["DeviceProduct"] == "XTI"
    assert parsed["DeviceEventClassID"] == "1326"
    assert parsed["Name"] == "T/1 : x"
    assert parsed["Severity"] == "8"
    assert parsed["externalId"] == "1"
    assert parsed["Alarm Status"] == "OPEN"
    assert unescape_ext(parsed["msg"]) == "k=v | pipe \\ back\nslash ğ"
    assert unescape_ext(parsed["Alarm Link"]) == c.alarm_link(cfg, 1)


# ------------------------------------------------------------------ syslog
def test_syslog_header(cfg):
    now = datetime(2026, 12, 1, 9, 3, 56, tzinfo=timezone.utc)
    cfg.syslog_hostname = "socradar"
    line = c.syslog_line("CEF:0|x", cfg, "HIGH", now)
    assert line == "<11>Dec  1 09:03:56 socradar CEF:0|x"  # user (1) * 8 + err (3)


class Listener:
    def __init__(self, kind):
        self.kind, self.received = kind, []
        family_type = socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM
        self.sock = socket.socket(socket.AF_INET, family_type)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        if kind == "tcp":
            self.sock.listen()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        if self.kind == "udp":
            while True:
                data, _ = self.sock.recvfrom(65535)
                self.received.append(data)
        conn, _ = self.sock.accept()
        buf = b""
        while chunk := conn.recv(65535):
            buf += chunk
        self.received = buf.split(b"\n")


@pytest.mark.parametrize("kind", ["udp", "tcp"])
def test_sender_one_event_per_frame(cfg, kind):
    lst = Listener(kind)
    cfg.syslog_protocol, cfg.syslog_port = kind, lst.port
    sender = c.SyslogSender(cfg)
    lines = [c.syslog_line(c.build_cef(alarm(i), cfg), cfg, "HIGH") for i in (1, 2, 3)]
    for line in lines:
        sender.send(line)
    sender.close()
    lst.thread.join(timeout=2) if kind == "tcp" else __import__("time").sleep(0.3)
    frames = [f.decode("utf-8") for f in lst.received if f]
    assert frames == lines


def test_tcp_reconnects_after_listener_closed(cfg):
    """The listener closes the connection after the first event; the second event must still arrive."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    got = []

    def serve():
        for _ in range(2):
            conn, _ = srv.accept()
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = conn.recv(65535)
                if not chunk:
                    break
                buf += chunk
            got.append(buf)
            conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    cfg.syslog_protocol, cfg.syslog_port = "tcp", srv.getsockname()[1]
    sender = c.SyslogSender(cfg)
    sender.send("first")
    __import__("time").sleep(0.3)
    sender.send("second")
    t.join(timeout=2)
    sender.close()
    assert got == [b"first\n", b"second\n"]


class TLSListener:
    """TLS 1.3 syslog listener with a throwaway self-signed certificate. Counts connections."""

    def __init__(self, tmp_path, close_after_first=False):
        if not shutil.which("openssl"):
            pytest.skip("openssl not found")
        self.cert, self.key = tmp_path / "srv.pem", tmp_path / "srv.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-keyout", str(self.key), "-out", str(self.cert), "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_cert_chain(str(self.cert), str(self.key))
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]
        self.close_after_first = close_after_first
        self.connections, self.lines = 0, []
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            raw, _ = self.sock.accept()
            self.connections += 1
            conn = self.ctx.wrap_socket(raw, server_side=True)
            with conn.makefile("rb") as f:
                for line in f:
                    self.lines.append(line.rstrip(b"\n"))
                    if self.close_after_first:
                        break
            conn.close()


def _tls_cfg(cfg, lst):
    cfg.syslog_protocol, cfg.syslog_host, cfg.syslog_port = "tls", "localhost", lst.port
    cfg.tls_ca = str(lst.cert)
    return cfg


def test_tls_keeps_one_connection(cfg, tmp_path):
    """TLS 1.3 session tickets make the socket readable; that must not count as a closed connection."""
    lst = TLSListener(tmp_path)
    sender = c.SyslogSender(_tls_cfg(cfg, lst))
    for i in range(3):
        sender.send(f"event {i}")
        __import__("time").sleep(0.1)
    sender.close()
    __import__("time").sleep(0.3)
    assert lst.lines == [b"event 0", b"event 1", b"event 2"]
    assert lst.connections == 1


def test_tls_reconnects_after_listener_closed(cfg, tmp_path):
    lst = TLSListener(tmp_path, close_after_first=True)
    sender = c.SyslogSender(_tls_cfg(cfg, lst))
    sender.send("first")
    __import__("time").sleep(0.3)
    sender.send("second")
    sender.close()
    __import__("time").sleep(0.3)
    assert lst.lines == [b"first", b"second"]
    assert lst.connections == 2


# ------------------------------------------------------------------ polling
class FakeSOCRadar:
    def __init__(self, alarms):
        self.alarms = alarms
        self.calls = []

    def incidents(self, start=None, end=None, alarm_ids=None):
        self.calls.append((start, end))
        yield from self.alarms


class FakeSender:
    def __init__(self):
        self.lines = []

    def send(self, line):
        self.lines.append(line)


def test_first_run_starts_now(cfg):
    state, sr, snd = c.State(cfg.state_file), FakeSOCRadar([alarm(1), alarm(2)]), FakeSender()
    assert c.poll_once(cfg, state, sr, snd) == 0
    assert snd.lines == [] and state.seen(1) and state.seen(2) and state.data["last_poll"]
    sr.alarms = [alarm(1), alarm(2), alarm(3)]
    assert c.poll_once(cfg, state, sr, snd) == 1
    assert len(snd.lines) == 1 and "externalId=3 " in snd.lines[0]
    assert c.poll_once(cfg, c.State(cfg.state_file), sr, snd) == 0  # state survives a restart


def test_quiet_first_run_then_new_alarm_is_sent(cfg):
    """A first pass with no alarms must not make the next pass seed (and swallow) new alarms."""
    state, sr, snd = c.State(cfg.state_file), FakeSOCRadar([]), FakeSender()
    assert c.poll_once(cfg, state, sr, snd) == 0
    sr.alarms = [alarm(7)]
    assert c.poll_once(cfg, c.State(cfg.state_file), sr, snd) == 1
    assert "externalId=7 " in snd.lines[0]


def test_lookback_sends_backlog(cfg):
    cfg.lookback_days = 1
    state, snd = c.State(cfg.state_file), FakeSender()
    assert c.poll_once(cfg, state, FakeSOCRadar([alarm(1), alarm(2)]), snd) == 2


def test_limit_keeps_last_poll(cfg):
    cfg.lookback_days = 1
    state, snd = c.State(cfg.state_file), FakeSender()
    assert c.poll_once(cfg, state, FakeSOCRadar([alarm(1), alarm(2), alarm(3)]), snd, limit=2) == 2
    assert state.data["last_poll"] is None
    assert c.poll_once(cfg, state, FakeSOCRadar([alarm(1), alarm(2), alarm(3)]), snd) == 1


def test_send_failure_keeps_sent_alarms(cfg):
    cfg.lookback_days = 1

    class Flaky(FakeSender):
        def send(self, line):
            if "externalId=2 " in line:
                raise OSError("down")
            super().send(line)

    state = c.State(cfg.state_file)
    with pytest.raises(OSError):
        c.poll_once(cfg, state, FakeSOCRadar([alarm(1), alarm(2)]), Flaky())
    reloaded = c.State(cfg.state_file)
    assert reloaded.seen(1) and not reloaded.seen(2) and reloaded.data["last_poll"] is None


def test_dry_run_prints_and_keeps_no_state(cfg, capsys):
    state = c.State(cfg.state_file)
    assert c.poll_once(cfg, state, FakeSOCRadar([alarm(1)]), None) == 1
    assert "CEF:0|SOCRadar|XTI|" in capsys.readouterr().out
    assert not cfg.state_file.exists()


def test_prune(cfg):
    state = c.State(cfg.state_file)
    state.data["alarms"] = {"1": {"sent": True, "at": "2020-01-01T00:00:00+00:00"},
                            "2": {"sent": True, "at": c._now_iso()}}
    assert state.prune(45) == 1 and not state.seen(1) and state.seen(2)

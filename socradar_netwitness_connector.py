#!/usr/bin/env python3
"""SOCRadar -> NetWitness connector: SOCRadar alarms as CEF events over syslog.

Runs in your network, next to NetWitness. Each pass it reads the alarms approved in
SOCRadar since the last pass (Incident API v4) and sends each new alarm to a NetWitness
Log Decoder (or Virtual Log Collector) as one CEF event over syslog: TCP 514 by default,
UDP 514 or TLS 6514 on request. NetWitness parses the events with its Common Event
Format (CEF) parser; netwitness/cef-custom.xml maps them to the device "socradar".

Only outbound connections: to platform.socradar.com (HTTPS) and to the Log Decoder.

v1 sends new alarms only: no status updates, no write-back to SOCRadar.

Usage:
    python socradar_netwitness_connector.py --once --dry-run   # print events, send nothing
    python socradar_netwitness_connector.py --test-event       # send one test event and exit
    python socradar_netwitness_connector.py --once             # one pass, then exit
    python socradar_netwitness_connector.py                    # loop forever

Configuration comes from environment variables (see .env.example).

STATUS: the SOCRadar side and the syslog transport were checked (see README, "What was tested").
Not yet tested against a NetWitness Log Decoder.
"""
from __future__ import annotations

import argparse
import html
import ipaddress
import json
import logging
import os
import re
import select
import socket
import ssl
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

import requests

__version__ = "1.0.0-beta"

log = logging.getLogger("socradar-netwitness")

USER_AGENT = f"socradar-netwitness-connector/{__version__}"

# CEF header constants. cef-custom.xml maps exactly this vendor/product pair to the device
# "socradar": keep them identical in both places.
CEF_VENDOR = "SOCRadar"
CEF_PRODUCT = "XTI"

# SOCRadar alarm risk level (AlarmRiskLevel) -> CEF severity (0-10) and syslog severity.
CEF_SEVERITY = {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 3, "INFO": 1}
SYSLOG_SEVERITY = {"CRITICAL": 2, "HIGH": 3, "MEDIUM": 4, "LOW": 5, "INFO": 6}
SYSLOG_FACILITIES = {"kern": 0, "user": 1, "daemon": 3, "auth": 4, "syslog": 5, "authpriv": 10,
                     "local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20,
                     "local5": 21, "local6": 22, "local7": 23}

# NetWitness Log Decoders accept events up to 32 KB by default; stay below it.
DEFAULT_MAX_EVENT_BYTES = 30000
DEFAULT_MSG_MAX_CHARS = 4000


# --------------------------------------------------------------------------- config
class Config:
    def __init__(self) -> None:
        env = os.environ.get
        self.socradar_base = env("SOCRADAR_BASE_URL", "https://platform.socradar.com/api").rstrip("/")
        self.platform_url = env("SOCRADAR_PLATFORM_URL", "https://platform.socradar.com").rstrip("/")
        self.socradar_key = env("SOCRADAR_API_KEY", "")
        self.company_id = env("SOCRADAR_COMPANY_ID", "")
        self.statuses = [s.strip().upper() for s in env("SOCRADAR_STATUSES", "OPEN").split(",") if s.strip()]
        self.severities = [s.strip().upper() for s in env("SOCRADAR_SEVERITIES", "").split(",") if s.strip()]
        # 0 (default): the first run starts now and sends nothing older. Unlike a case or alert
        # tool, a SIEM cannot tell a resent event from a new one, so backfill is opt-in.
        self.lookback_days = int(env("SOCRADAR_LOOKBACK_DAYS", "0"))
        self.overlap_minutes = int(env("SOCRADAR_OVERLAP_MINUTES", "60"))

        self.syslog_host = env("NETWITNESS_SYSLOG_HOST", "").strip()
        self.syslog_protocol = env("NETWITNESS_SYSLOG_PROTOCOL", "tcp").strip().lower()
        default_port = "6514" if self.syslog_protocol == "tls" else "514"
        self.syslog_port = int(env("NETWITNESS_SYSLOG_PORT", default_port))
        self.facility = env("SYSLOG_FACILITY", "user").strip().lower()
        # The host name in the syslog header. NetWitness also records the sender's IP address.
        self.syslog_hostname = env("SYSLOG_HOSTNAME", "socradar").strip() or "socradar"
        self.tls_ca = env("NETWITNESS_TLS_CA_FILE", "").strip()
        self.tls_verify = env("NETWITNESS_TLS_VERIFY", "true").lower() == "true"
        self.tls_cert = env("NETWITNESS_TLS_CERT_FILE", "").strip()
        self.tls_key = env("NETWITNESS_TLS_KEY_FILE", "").strip()

        self.msg_max_chars = int(env("CEF_MSG_MAX_CHARS", str(DEFAULT_MSG_MAX_CHARS)))
        self.max_event_bytes = int(env("CEF_MAX_EVENT_BYTES", str(DEFAULT_MAX_EVENT_BYTES)))
        self.include_response = env("CEF_INCLUDE_RESPONSE", "false").lower() == "true"

        self.state_file = Path(env("CONNECTOR_STATE_FILE", "state/socradar_netwitness_state.json"))
        self.state_retention_days = int(env("CONNECTOR_STATE_RETENTION_DAYS", "45"))
        self.poll_seconds = int(env("CONNECTOR_POLL_SECONDS", "300"))

    def validate(self, dry_run: bool, need_socradar: bool = True) -> None:
        missing = []
        if need_socradar:
            missing += [n for n, v in (("SOCRADAR_API_KEY", self.socradar_key),
                                       ("SOCRADAR_COMPANY_ID", self.company_id)) if not v]
        if not dry_run and not self.syslog_host:
            missing.append("NETWITNESS_SYSLOG_HOST")
        if missing:
            sys.exit(f"Missing environment variables: {', '.join(missing)}")
        if self.syslog_protocol not in ("tcp", "udp", "tls"):
            sys.exit("NETWITNESS_SYSLOG_PROTOCOL must be tcp, udp or tls")
        if self.facility not in SYSLOG_FACILITIES:
            sys.exit(f"SYSLOG_FACILITY must be one of {', '.join(SYSLOG_FACILITIES)}")
        unknown = [s for s in self.severities if s not in CEF_SEVERITY]
        if unknown:
            sys.exit(f"Unknown SOCRADAR_SEVERITIES: {', '.join(unknown)} (use {', '.join(CEF_SEVERITY)})")
        if self.max_event_bytes < 2000:
            sys.exit("CEF_MAX_EVENT_BYTES must be at least 2000")


# --------------------------------------------------------------------------- state
class State:
    """alarm_id -> when it was sent. Keeps the connector from sending an alarm twice."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data: dict[str, Any] = {"alarms": {}, "last_poll": None}
        if path.exists():
            self.data = json.loads(path.read_text())

    @property
    def empty(self) -> bool:
        return not self.data.get("last_poll") and not self.data["alarms"]

    def seen(self, alarm_id: int) -> bool:
        return str(alarm_id) in self.data["alarms"]

    def mark(self, alarm_id: int, sent: bool) -> None:
        self.data["alarms"][str(alarm_id)] = {"sent": sent, "at": _now_iso()}

    def prune(self, retention_days: int) -> int:
        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        old = [k for k, v in self.data["alarms"].items() if datetime.fromisoformat(v["at"]) < cutoff]
        for k in old:
            del self.data["alarms"][k]
        return len(old)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2))
        tmp.replace(self.path)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- SOCRadar
class SOCRadarClient:
    """SOCRadar Incident API v4 (the same calls as the DFIRe and incident.io connectors)."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.session = requests.Session()
        self.session.headers.update({"API-Key": cfg.socradar_key, "Accept": "application/json",
                                     "User-Agent": USER_AGENT})

    def incidents(self, start: datetime | None = None, end: datetime | None = None,
                  alarm_ids: list[int] | None = None) -> Iterator[dict[str, Any]]:
        url = f"{self.cfg.socradar_base}/company/{self.cfg.company_id}/incidents/v4"
        page = 1
        while True:
            params: list[tuple[str, Any]] = [("page", page), ("limit", 100), ("include_alarm_details", "true"),
                                             ("include_total_records", "true")]
            if alarm_ids:
                params += [("alarm_ids", i) for i in alarm_ids]
            else:
                # The API accepts at most a 30-day approval window.
                start = max(start, end - timedelta(days=30) + timedelta(minutes=1))
                params += [("approved_at_start", _iso_z(start)), ("approved_at_end", _iso_z(end))]
                params += [("status", s) for s in self.cfg.statuses]
                if len(self.cfg.severities) == 1:
                    params.append(("severities", self.cfg.severities[0]))
            resp = self.session.get(url, params=params, timeout=60)
            resp.raise_for_status()
            body = resp.json()
            if not body.get("is_success", True) or body.get("response_code", 200) != 200:
                raise RuntimeError(f"SOCRadar error: {body.get('message')}")
            data = body.get("data") or []
            rows = data.get("alarms") or [] if isinstance(data, dict) else data
            total_pages = data.get("total_pages") if isinstance(data, dict) else None
            for row in rows:
                if not alarm_ids and len(self.cfg.severities) > 1 \
                        and str(row.get("alarm_risk_level") or "").upper() not in self.cfg.severities:
                    continue
                yield row
            if not rows or (page >= total_pages if total_pages is not None else len(rows) < 100):
                return
            page += 1


# --------------------------------------------------------------------------- CEF
_KEY_RE = re.compile(r"^[A-Za-z0-9]+$")
_TAG_RE = re.compile(r"<[^>]+>")
_BLOCK_TAG_RE = re.compile(r"<\s*(br|/p|/div|/li|/tr|/h[1-6])\b[^>]*>", re.I)
_SPACES_RE = re.compile(r"[ \t\f\v]+")
_NEWLINES_RE = re.compile(r"\s*\n\s*")


def cef_header_escape(value: Any) -> str:
    """CEF header fields carry no pipe, backslash, equals sign or line break.

    The CEF standard allows escaped pipes and backslashes in the header, but simple parsers
    (pycef, for one) break on them and on "=". None of 500 real alarm titles contained any of
    these characters, so they are replaced instead of escaped: | and \\ become /, = becomes :."""
    text = re.sub(r"[\r\n]+", " ", str(value if value is not None else ""))
    return text.replace("\\", "/").replace("|", "/").replace("=", ":")


def cef_ext_escape(value: Any) -> str:
    """CEF extension values: escape backslash and equals sign, encode line breaks."""
    text = str(value if value is not None else "")
    text = text.replace("\\", "\\\\").replace("=", "\\=")
    return text.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\r")


def plain_text(value: str | None) -> str:
    """Alarm text can be HTML. Keep the words and line breaks, drop the tags."""
    if not value:
        return ""
    text = _BLOCK_TAG_RE.sub("\n", value)
    text = html.unescape(_TAG_RE.sub("", text))
    text = _SPACES_RE.sub(" ", text)
    return _NEWLINES_RE.sub("\n", text).strip()


def truncate(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    return text[:max(0, limit - 13)].rstrip() + " [truncated]"


def alarm_link(cfg: Config, alarm_id: Any) -> str:
    return (f"{cfg.platform_url}/app/company/{cfg.company_id}/alarm-management"
            f"?tab=approved&field=alarmId&operator=equals&value={alarm_id}")


def _epoch_ms(date: str | None) -> int | None:
    """SOCRadar alarm dates look like '2026-12-11 06:42:29' (UTC)."""
    if not date:
        return None
    try:
        dt = datetime.strptime(str(date)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(dt.timestamp() * 1000)


def _asset_target(asset: str) -> tuple[str, str] | None:
    """An alarm asset that is an IPv4 address goes to dst, a host name to dhost; others only to cs4."""
    value = asset.strip()
    try:
        ip = ipaddress.ip_address(value)
        return ("dst", value) if ip.version == 4 else None
    except ValueError:
        pass
    if re.fullmatch(r"(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}", value):
        return ("dhost", value.lower())
    return None


def cef_extensions(alarm: dict[str, Any], cfg: Config) -> list[tuple[str, str]]:
    details = alarm.get("alarm_type_details") or {}
    alarm_id = alarm.get("alarm_id")
    asset = str(alarm.get("alarm_asset") or "")
    tags = alarm.get("tags") or []
    ext: list[tuple[str, str]] = []
    rt = _epoch_ms(alarm.get("date"))
    if rt is not None:
        ext.append(("rt", str(rt)))
    ext += [
        ("externalId", str(alarm_id)),
        ("cat", details.get("alarm_main_type") or ""),
        ("cs1Label", "Alarm Sub Type"), ("cs1", details.get("alarm_sub_type") or ""),
        ("cs2Label", "Alarm Link"), ("cs2", alarm_link(cfg, alarm_id)),
        ("cs3Label", "Alarm Status"), ("cs3", alarm.get("status") or ""),
        ("cs4Label", "Asset"), ("cs4", asset),
        ("cs5Label", "Tags"), ("cs5", ", ".join(str(t) for t in tags) if isinstance(tags, list) else str(tags)),
        ("cs6Label", "Company ID"), ("cs6", str(cfg.company_id)),
        ("cn1Label", "Alarm Type ID"), ("cn1", str(alarm.get("alarm_type_id") or "")),
    ]
    target = _asset_target(asset)
    if target:
        ext.append(target)
    if details.get("alarm_generic_title"):
        ext.append(("reason", details["alarm_generic_title"]))
    return [(k, v) for k, v in ext if v not in ("", None)]


def build_cef(alarm: dict[str, Any], cfg: Config) -> str:
    """One SOCRadar alarm as a CEF:0 line (without the syslog header), at most max_event_bytes."""
    details = alarm.get("alarm_type_details") or {}
    level = str(alarm.get("alarm_risk_level") or "").upper()
    name = alarm.get("title") or details.get("alarm_generic_title") or "SOCRadar alarm"
    header = "|".join([
        "CEF:0",
        cef_header_escape(CEF_VENDOR),
        cef_header_escape(CEF_PRODUCT),
        cef_header_escape(__version__),
        cef_header_escape(alarm.get("alarm_type_id") or "alarm"),
        cef_header_escape(name[:512]),
        str(CEF_SEVERITY.get(level, 5)),
    ]) + "|"
    fixed = " ".join(f"{k}={cef_ext_escape(v)}" for k, v in cef_extensions(alarm, cfg))
    text = plain_text(alarm.get("alarm_text"))
    if cfg.include_response and alarm.get("alarm_response"):
        text = f"{text}\n\nRecommended response:\n{plain_text(alarm['alarm_response'])}".strip()
    # The message goes last, so a cut never splits another field. Shrink it until the event fits.
    budget = cfg.msg_max_chars
    while True:
        msg = truncate(text, budget)
        line = header + fixed + (f" msg={cef_ext_escape(msg)}" if msg else "")
        # Leave room for the syslog header (under 100 bytes).
        if len(line.encode("utf-8")) <= cfg.max_event_bytes - 100 or not msg:
            return line
        budget = int(budget * 0.8) if budget > 50 else 0


# --------------------------------------------------------------------------- syslog
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def syslog_line(cef: str, cfg: Config, level: str = "", now: datetime | None = None) -> str:
    """RFC 3164 (BSD) header, as ArcSight-style CEF senders use: <PRI>Mmm dd HH:MM:SS host CEF:0|..."""
    now = now or datetime.now(timezone.utc)
    pri = SYSLOG_FACILITIES[cfg.facility] * 8 + SYSLOG_SEVERITY.get(level.upper(), 6)
    stamp = f"{_MONTHS[now.month - 1]} {now.day:>2} {now:%H:%M:%S}"
    host = re.sub(r"\s+", "-", cfg.syslog_hostname) or "socradar"
    return f"<{pri}>{stamp} {host} {cef}"


class SyslogSender:
    """Sends one event per UDP datagram, or one event per line over TCP / TLS."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.sock: socket.socket | None = None

    def _connect(self) -> socket.socket:
        cfg = self.cfg
        if cfg.syslog_protocol == "udp":
            info = socket.getaddrinfo(cfg.syslog_host, cfg.syslog_port, type=socket.SOCK_DGRAM)[0]
            sock = socket.socket(info[0], socket.SOCK_DGRAM)
            sock.connect(info[4])
            return sock
        sock = socket.create_connection((cfg.syslog_host, cfg.syslog_port), timeout=30)
        if cfg.syslog_protocol == "tls":
            ctx = ssl.create_default_context(cafile=cfg.tls_ca or None)
            if not cfg.tls_verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            if cfg.tls_cert:
                ctx.load_cert_chain(cfg.tls_cert, cfg.tls_key or None)
            sock = ctx.wrap_socket(sock, server_hostname=cfg.syslog_host)
        return sock

    def _peer_closed(self) -> bool:
        """True when the listener has closed the connection. Writing to such a socket can still
        succeed once and lose the event, so send() reconnects first.

        A syslog listener sends no data. Over plain TCP a readable socket therefore means the
        connection was closed. Over TLS 1.3 the server also sends session tickets after the
        handshake, so the TLS records are read here: a ticket leaves the connection open, a
        close_notify, an EOF or an error means it is closed. Reading them also keeps close()
        from leaving unread bytes behind, which would reset the connection instead of closing it."""
        if self.sock is None or self.cfg.syslog_protocol == "udp":
            return False
        try:
            readable, _, _ = select.select([self.sock], [], [], 0)
        except (OSError, ValueError):
            return True
        if not readable:
            return False
        if not isinstance(self.sock, ssl.SSLSocket):
            return True
        timeout = self.sock.gettimeout()
        self.sock.setblocking(False)
        try:
            while True:
                if not self.sock.recv(4096):
                    return True
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
            return False
        except OSError:
            return True
        finally:
            try:
                self.sock.settimeout(timeout)
            except OSError:
                pass

    def send(self, line: str) -> None:
        data = line.encode("utf-8")
        if self.cfg.syslog_protocol != "udp":
            data += b"\n"
        if self._peer_closed():
            self.close()
        for attempt in (1, 2):
            try:
                if self.sock is None:
                    self.sock = self._connect()
                self.sock.sendall(data)
                return
            except OSError:
                self.close()
                if attempt == 2:
                    raise

    def close(self) -> None:
        if self.sock is not None:
            try:
                self._peer_closed()  # TLS: read pending session tickets so the close is clean
                self.sock.close()
            finally:
                self.sock = None


# --------------------------------------------------------------------------- passes
def emit(alarm: dict[str, Any], cfg: Config, sender: SyslogSender | None) -> None:
    line = syslog_line(build_cef(alarm, cfg), cfg, str(alarm.get("alarm_risk_level") or ""))
    if sender is None:
        print(line)
    else:
        sender.send(line)


def poll_once(cfg: Config, state: State, socradar: SOCRadarClient, sender: SyslogSender | None,
              limit: int | None = None) -> int:
    """New SOCRadar alarms -> CEF events. sender None = dry run (print, keep no state)."""
    end = datetime.now(timezone.utc)
    last = state.data.get("last_poll")
    first_run = state.empty
    if last:
        start = datetime.fromisoformat(last) - timedelta(minutes=cfg.overlap_minutes)
    elif cfg.lookback_days > 0:
        start = end - timedelta(days=cfg.lookback_days)
    else:
        start = end - timedelta(minutes=cfg.overlap_minutes)
    sent = 0
    try:
        for alarm in socradar.incidents(start, end):
            alarm_id = alarm.get("alarm_id")
            if alarm_id is None or state.seen(alarm_id):
                continue
            if first_run and cfg.lookback_days <= 0 and sender is not None:
                # Start "now": remember what is already there, send only what comes later.
                # (A dry run still prints these, to show what the events look like.)
                state.mark(alarm_id, sent=False)
                continue
            if limit is not None and sent >= limit:
                return sent  # last_poll stays, so the rest comes next time
            emit(alarm, cfg, sender)
            sent += 1
            if sender is not None:
                state.mark(alarm_id, sent=True)
                state.save()
                log.info("alarm %s -> NetWitness", alarm_id)
        if sender is not None:
            state.data["last_poll"] = end.isoformat()
            pruned = state.prune(cfg.state_retention_days)
            if pruned:
                log.debug("pruned %d old state entries", pruned)
    finally:
        if sender is not None:
            state.save()
    return sent


def test_alarm(cfg: Config) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {
        "alarm_id": 0,
        "alarm_type_id": 0,
        "alarm_risk_level": "INFO",
        "status": "OPEN",
        "date": now.strftime("%Y-%m-%d %H:%M:%S"),
        "title": "SOCRadar connector test event",
        "alarm_asset": "example.com",
        "tags": ["test"],
        "alarm_text": "Test event from the SOCRadar NetWitness connector. Special characters: a=b, x|y, C:\\temp.",
        "alarm_type_details": {"alarm_main_type": "Connector Test", "alarm_sub_type": "Test Event",
                               "alarm_generic_title": "SOCRadar connector test event"},
    }


# --------------------------------------------------------------------------- main
def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--once", action="store_true", help="one pass, then exit")
    parser.add_argument("--dry-run", action="store_true", help="print the syslog lines, send nothing, keep no state")
    parser.add_argument("--limit", type=int, help="send at most N new alarms per pass (for testing)")
    parser.add_argument("--alarm-ids", help="send these alarms (comma-separated IDs) and exit, even if sent before")
    parser.add_argument("--test-event", action="store_true", help="send one synthetic test event and exit")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    cfg = Config()
    cfg.validate(args.dry_run, need_socradar=not args.test_event)
    sender = None if args.dry_run else SyslogSender(cfg)
    target = f"{cfg.syslog_protocol}://{cfg.syslog_host}:{cfg.syslog_port}"

    if args.test_event or args.alarm_ids:
        try:
            if args.test_event:
                emit(test_alarm(cfg), cfg, sender)
                n = 1
            else:
                ids = [int(x) for x in args.alarm_ids.split(",") if x.strip()]
                n = 0
                for alarm in SOCRadarClient(cfg).incidents(alarm_ids=ids):
                    emit(alarm, cfg, sender)
                    n += 1
        except (requests.RequestException, RuntimeError, OSError) as exc:
            log.error("failed: %s", exc)
            sys.exit(1)
        finally:
            if sender:
                sender.close()
        if sender:
            log.info("%d event(s) sent to %s", n, target)
        return

    socradar = SOCRadarClient(cfg)

    state = State(cfg.state_file)
    if not args.dry_run:
        log.info("sending SOCRadar alarms of company %s to %s", cfg.company_id, target)
    while True:
        try:
            n = poll_once(cfg, state, socradar, sender, args.limit)
            log.info("pass done, %d alarm(s) %s", n, "printed" if sender is None else "sent")
        except (requests.RequestException, RuntimeError, OSError) as exc:
            log.error("pass failed: %s", exc)
            if args.once:
                if sender:
                    sender.close()
                sys.exit(1)
        # Close after every pass: an idle connection may be dropped by the Log Decoder or a
        # firewall between passes, and the next pass connects again.
        if sender:
            sender.close()
        if args.once:
            return
        time.sleep(cfg.poll_seconds)


if __name__ == "__main__":
    main()

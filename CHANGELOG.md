# Changelog

## 1.0.0 - 2026-12-17

- Version label without the beta suffix. No code change.

## 1.0.0-beta - 2026-12-11

- SOCRadar alarm → one CEF event over syslog to a NetWitness Log Decoder or Virtual Log Collector: TCP (default), UDP or TLS.
- `netwitness/cef-custom.xml` maps the events to the device type `socradar`.
- Polls by approval time with overlap. A state file keeps an alarm from being sent twice. On first start the connector sends only alarms approved after that, unless `SOCRADAR_LOOKBACK_DAYS` is set.
- Events stay below the Log Decoder's 32 KB limit: the alarm text is shortened if needed.
- The TCP or TLS connection is closed after each pass, and a connection closed by the Log Decoder is detected before each event.
- `--test-event`, `--alarm-ids`, `--dry-run`, `--once`, `--limit`.
- Docker image (non-root), Docker Compose file.
- Not yet tested against NetWitness.

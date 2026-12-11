# SOCRadar connector for RSA NetWitness (beta)

Sends every new SOCRadar XTI alarm to NetWitness Platform as a CEF event over syslog.

```
SOCRadar Incident API v4 ──HTTPS poll──▶ connector ──syslog TCP 514 / UDP 514 / TLS 6514──▶ Log Decoder or VLC
(alarms of your company)                 (state file)                                         CEF parser, device type "socradar"
```

The connector runs on your side, next to NetWitness (Docker or Python). It makes only outbound connections. Nothing has to be installed in SOCRadar. NetWitness needs its standard CEF parser and one small parser file from this repository.

> **Beta.** Version 1.0.0-beta has not yet been tested against a NetWitness Log Decoder. The SOCRadar side and the syslog transport were tested (see [What was tested](#what-was-tested)). Please report what you see on your NetWitness system, especially the points in [Open points](#open-points).

## Setup, step by step

### 1. SOCRadar: API key and company ID

1. In the SOCRadar platform, open **Settings → API & Integrations → API Options**.
2. Copy the **company API key**. Your license must include the **Incident API**.
3. Note your **company ID**: the number in the platform URL, `/app/company/<id>/...`.

### 2. NetWitness: syslog and the CEF parser

1. **Syslog listener.** The Log Decoder (or Virtual Log Collector) listens for syslog on UDP 514, TCP 514 and TLS 6514 by default. Make sure the connector host can reach the port you choose. Use TCP or TLS: UDP can lose events without any error, and only TLS encrypts the alarm content.
2. **CEF content.** In **Configure > Live Content**, search for `Envision Config File` and deploy it to the Log Decoder. Then search for `Common Event Format` and deploy that too.
3. **Enable the CEF parser.** Go to **Admin > Services**, select the Log Decoder, then **View > Config**. Under **Service Parsers Configuration**, enable `cef` and apply.
4. **Device type `socradar`.** Copy [`netwitness/cef-custom.xml`](netwitness/cef-custom.xml) to `/etc/netwitness/ng/envision/etc/devices/cef/cef-custom.xml` on the Log Decoder. If that file already exists, do not replace it: add only the `Vendor2Device` line to its `VendorProducts` section.
5. **Reload the parsers.** You can do this in either of two ways:
   - In the UI: **Admin > Services**, select the Log Decoder, then **View > Explore**. Right-click `decoder` > `parsers` > **Properties** and run `reload`.
   - Over REST: `http://<log-decoder>:50102/decoder/parsers?msg=reload`.
6. **TLS only.** Have the CA that signed the Log Decoder's syslog certificate ready, as a PEM file.

### 3. Run the connector

With Docker:

```bash
git clone https://github.com/Radargoger/socradar-netwitness-connector.git
cd socradar-netwitness-connector
cp .env.example .env && chmod 600 .env
# fill in SOCRADAR_API_KEY, SOCRADAR_COMPANY_ID and NETWITNESS_SYSLOG_HOST
docker compose run --rm socradar-netwitness --test-event
docker compose up -d
```

The state file is kept in the `state` volume. For TLS, set `NETWITNESS_SYSLOG_PROTOCOL=tls` and `NETWITNESS_TLS_CA_FILE`, and mount the CA as shown in `docker-compose.yml`.

Or with Python 3.10 or later:

```bash
pip install -r requirements.txt
set -a; . ./.env; set +a
python socradar_netwitness_connector.py --test-event
python socradar_netwitness_connector.py                 # runs until stopped
```

### 4. Check in NetWitness

`--test-event` sends one event with the title `SOCRadar connector test event`, risk level INFO and alarm ID 0.

1. Find it in **Investigate > Events** with `device.type = 'socradar'`. If `cef-custom.xml` is not installed, search for the connector host's IP address instead.
2. To raise NetWitness alerts, write an ESA or application rule on `device.type = 'socradar'`, for example for the HIGH and CRITICAL risk levels.

## Options

| Option | Effect |
|---|---|
| `--once` | Run one pass, then exit. Exits with 1 when the pass fails. |
| `--dry-run` | Print the syslog lines, send nothing and keep no state |
| `--test-event` | Send one synthetic event and exit |
| `--alarm-ids 1,2` | Send these alarms and exit, even if they were sent before. The state is not changed. |
| `--limit N` | Send at most N new alarms per pass, for testing. The rest follow in later passes. |

## The event

An example. The values in angle brackets are placeholders; the rest is made up:

```
<11>Dec 11 06:45:03 socradar CEF:0|SOCRadar|XTI|1.0.0-beta|1326|Employee credentials of example.com found in a stealer log|8|rt=1796971349000 externalId=<alarm-id> cat=Deep&Dark Web Monitoring cs1Label=Alarm Sub Type cs1=Stealer Logs cs2Label=Alarm Link cs2=https://platform.socradar.com/app/company/<company-id>/alarm-management?tab\=approved&field\=alarmId&operator\=equals&value\=<alarm-id> cs3Label=Alarm Status cs3=OPEN cs4Label=Asset cs4=example.com cs5Label=Tags cs5=stealer log cs6Label=Company ID cs6=<company-id> cn1Label=Alarm Type ID cn1=1326 dhost=example.com reason=Company Credentials Detected msg=A stealer log contains credentials for login.example.com.
```

### Header and syslog fields

| Field | Value |
|---|---|
| Syslog priority | Facility `user` (`SYSLOG_FACILITY`) with a severity based on the alarm's risk level: CRITICAL → 2, HIGH → 3, MEDIUM → 4, LOW → 5, INFO → 6 |
| Syslog timestamp | Send time in UTC, RFC 3164 (`Mmm dd HH:MM:SS`) |
| Syslog host | `socradar` (`SYSLOG_HOSTNAME`) |
| Device Vendor / Product / Version | `SOCRadar` / `XTI` / connector version |
| Signature ID | Alarm type ID |
| Name | Alarm title. Each pipe or backslash becomes `/`, each `=` becomes `:`, and line breaks become spaces, because some CEF parsers break on these characters even when they are escaped. |
| Severity | Risk level: CRITICAL → 10, HIGH → 8, MEDIUM → 5, LOW → 3, INFO → 1 |

### Extension fields

| CEF key | Value |
|---|---|
| `rt` | Alarm time (UTC), in epoch milliseconds |
| `externalId` | Alarm ID |
| `cat` | Alarm main type, e.g. `Deep&Dark Web Monitoring` |
| `cs1` (label `Alarm Sub Type`) | Alarm sub type |
| `cs2` (label `Alarm Link`) | Link to the alarm on the SOCRadar platform |
| `cs3` (label `Alarm Status`) | Status when the alarm was sent, e.g. `OPEN` |
| `cs4` (label `Asset`) | Alarm asset as SOCRadar shows it |
| `cs5` (label `Tags`) | Alarm tags, comma-separated |
| `cs6` (label `Company ID`) | SOCRadar company ID |
| `cn1` (label `Alarm Type ID`) | Alarm type ID |
| `dst` or `dhost` | The asset again, as `dst` when it is an IPv4 address and as `dhost` when it is a host name. Other assets (IPv6, e-mail, brand names) are not repeated. |
| `reason` | Generic title of the alarm type |
| `msg` | Alarm text as plain text: HTML removed, at most 4,000 characters (`CEF_MSG_MAX_CHARS`). It also includes the recommended response when `CEF_INCLUDE_RESPONSE=true`. |

Fields with no value are left out. Extension values escape `\` and `=`, and line breaks are sent as `\n`.

Each event fits in 30,000 bytes (`CEF_MAX_EVENT_BYTES`), below the Log Decoder's default 32 KB event limit. When an event would be larger, `msg` is cut and ends with `[truncated]`. Some alarm texts are several hundred KB.

## Which alarms are sent

- **Selection.** The connector sends alarms approved in SOCRadar with status `OPEN` (`SOCRADAR_STATUSES`). You can limit them to risk levels in `SOCRADAR_SEVERITIES`.
- **First start.** With `SOCRADAR_LOOKBACK_DAYS=0` (the default), the first pass sends nothing: it marks the alarms approved in the last hour as seen. Only alarms approved after that are sent. Set `SOCRADAR_LOOKBACK_DAYS=N` to also send the last N days once.
- **Overlap.** Each pass reads from 60 minutes (`SOCRADAR_OVERLAP_MINUTES`) before the end of the last pass, so a late alarm is not missed. The state file stores the alarm IDs already sent for 45 days, so no alarm is sent twice.
- **Failures.** If sending fails, the alarms sent so far stay recorded, the pass time is not moved, and the next pass tries the rest again.
- **Connection.** The TCP or TLS connection is closed after each pass and opened again on the next one. Before each event, the connector checks whether the Log Decoder has closed the connection and reconnects if it has, so an event is not lost on a dropped connection.

Version 1.0 sends new alarms only. A later status change in SOCRadar is not sent, and nothing is written back to SOCRadar.

## Configuration

All settings are environment variables. [`.env.example`](.env.example) lists them with their defaults.

| Variable | Default | |
|---|---|---|
| `SOCRADAR_API_KEY`, `SOCRADAR_COMPANY_ID` | (required) | Company API key and ID |
| `NETWITNESS_SYSLOG_HOST` | (required) | Log Decoder or VLC |
| `NETWITNESS_SYSLOG_PROTOCOL` | `tcp` | `tcp`, `udp` or `tls` |
| `NETWITNESS_SYSLOG_PORT` | `514` (`6514` for tls) | |
| `NETWITNESS_TLS_CA_FILE` | system CAs | CA of the Log Decoder certificate |
| `NETWITNESS_TLS_VERIFY` | `true` | `false` turns off certificate and host-name checks. Use it only for testing. |
| `NETWITNESS_TLS_CERT_FILE`, `NETWITNESS_TLS_KEY_FILE` | | Client certificate, only if the listener requires one |
| `SOCRADAR_STATUSES` | `OPEN` | |
| `SOCRADAR_SEVERITIES` | all | e.g. `CRITICAL,HIGH` |
| `SOCRADAR_LOOKBACK_DAYS` | `0` | |
| `CONNECTOR_POLL_SECONDS` | `300` | |
| `CEF_MSG_MAX_CHARS` | `4000` | `0` sends no alarm text |
| `CEF_INCLUDE_RESPONSE` | `false` | |

See [SECURITY.md](SECURITY.md) for what the connector sends and keeps.

## What was tested

These checks ran without a NetWitness system.

- **SOCRadar side.** The connector read the alarms of a SOCRadar test company from Incident API v4.
  - It made events of 0.9 to 4.7 KB, including one from an alarm whose text was close to 300 KB.
  - Field values were checked against 500 alarms: risk levels, statuses, text lengths, and special characters in titles and texts.
- **Transport.** The connector was run end to end against local syslog listeners: `--test-event`, `--alarm-ids`, and `--once` both on a first start and with a lookback.
  - TCP, UDP and TLS each delivered exactly one event per line or datagram, with no line breaks inside an event.
  - Each run used a single TCP or TLS connection for all of its events.
  - TLS refused an unknown certificate with a clear error and exit code 1. It worked with `NETWITNESS_TLS_CA_FILE` set, and with `NETWITNESS_TLS_VERIFY=false`.
- **Format.** Every received event was parsed by an independent CEF parser (`pycef`) with the expected fields.
- **Tests.** Run `pip install -r requirements-dev.txt` and then `python -m pytest -q`. The TLS tests need `openssl` to make a throwaway certificate. CI runs the tests on Python 3.10, 3.12 and 3.13 and builds the Docker image.

## Open points

These need a NetWitness 12.x Log Decoder to confirm:

1. **Device type.** Do the events appear with `device.type = 'socradar'` once `cef-custom.xml` is installed? Without it, does the CEF parser keep events from an unknown vendor and product, and under which device type?
2. **Meta keys.** Which meta key does each extension field land in? If the custom fields (`cs1`–`cs6`, `cn1`) all land in one generic key, they can be mapped with `device2meta` entries in `cef-custom.xml` and, for new keys, `table-map-custom.xml`.
3. **Event time.** Does NetWitness use `rt` or the collection time as the event time?
4. **Characters.** Is UTF-8 kept in `msg`?
5. **TLS.** Does the 6514 listener ask for a client certificate?
6. **Size.** Does a 30,000-byte event arrive whole on the Log Decoder or VLC?

## License

[MIT](LICENSE).

RSA and NetWitness are trademarks of their respective owners. This project is not affiliated with or endorsed by them.

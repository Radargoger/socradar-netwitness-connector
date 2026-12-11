# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub: **Security → Report a vulnerability** on
this repository. Do not open a public issue. We answer within five working days.

## What the connector sends and keeps

- **To NetWitness**, one CEF event per alarm with:
  - the alarm ID, title, type, risk level, status, asset and tags;
  - a link to the alarm on the SOCRadar platform;
  - the SOCRadar company ID;
  - the alarm text as plain text, up to `CEF_MSG_MAX_CHARS` characters.
- **Alarm text.** The connector does not redact the alarm text: it sends the text as the SOCRadar API returns it. Alarm texts can contain leaked data, such as credentials found in a leak. Set `CEF_MSG_MAX_CHARS=0` to send no alarm text at all.
- **The SOCRadar API key** (`SOCRADAR_API_KEY`) comes from the environment only. It is sent only as a request header to the configured SOCRadar URL and is never logged. Keep `.env` at mode `600` and out of version control.
- **State file:** alarm IDs and the time each was sent, plus the time of the last pass. It holds no alarm content and no keys.
- **Transport.** Syslog over TCP or UDP is not encrypted, so alarm content crosses the network in clear text. Use `NETWITNESS_SYSLOG_PROTOCOL=tls` when the connector and the Log Decoder are not on a trusted network. TLS checks the certificate and host name. `NETWITNESS_TLS_VERIFY=false` turns these checks off and should be used only for tests.
- **Network.** The connector makes only outbound connections: HTTPS to SOCRadar, and syslog to the Log Decoder you configure. It opens no listening port.

## Access

Anyone who can read the NetWitness events, or the connector host's `.env`, sees what is listed above. Give access to the connector host and to the `socradar` events accordingly.

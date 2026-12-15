# Interfaces — ioBroker.fritzwireguard

> Last updated: 2026-12-15 | Adapter version: 0.2.38

German supplement: [Schnittstellen.md](./Schnittstellen.md)

## Overview

```
ioBroker host (Linux)
  ├─ WireGuard (wg-quick / wg via sudo)
  │     └─ VPN tunnel → remote network (e.g. 192.168.178.0/24)
  ├─ TR-064 SOAP (HTTP over VPN, optional)
  │     └─ Remote FritzBox :49000
  ├─ TCP tunnel manager (net.createServer)
  │     └─ 127.0.0.1:<port> → remote host:port
  ├─ Built-in Web-UI + REST API (HTTP :webPort, default 8094)
  └─ ioBroker states under fritzwireguard.0.*
```

## WireGuard

| Command | When |
|---------|------|
| `wg-quick up <cfg>` | Adapter start / API connect |
| `wg-quick down <cfg>` | Stop (if enabled) / API disconnect |
| `wg show fritzwg` | Each poll cycle |

Config is sanitized (no DNS override, no full-tunnel `0.0.0.0/0`) and written to a temp file with mode `600`.

## TR-064 (optional)

SOAP to the **remote** FritzBox for WAN IP, device info, and host list. Skipped automatically when routing would hit the **local** FritzBox on the same subnet.

## TCP tunnels

Forwards a local TCP port through WireGuard to a remote host. Default bind: `127.0.0.1` (for other ioBroker adapters). Optional LAN bind via **LAN access** in admin.

## REST API (built-in Web-UI)

| Path | Method | Purpose |
|------|--------|---------|
| `/api/status` | GET | WireGuard, FritzBox, devices, tunnels |
| `/api/connect` | POST | Bring up VPN |
| `/api/disconnect` | POST | Tear down VPN |
| `/api/poll` | POST | Force poll |
| `/api/tunnels` | GET | Tunnel status |
| `/api/logs` | GET | In-memory log ring buffer |

## ioBroker states (main)

| State | Role | Description |
|-------|------|-------------|
| `info.connection` | indicator.connected | VPN handshake OK |
| `wireguard.*` | text/value | WG status and counters |
| `fritzbox.*` | text/value | TR-064 data |
| `devices.<mac>.*` | info.* | Remote hosts |

Object export for review: see [docs/review/fritzwireguard.0.json](./docs/review/fritzwireguard.0.json).
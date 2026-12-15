# ioBroker.fritzwireguard

[![NPM version](https://img.shields.io/npm/v/iobroker.fritzwireguard.svg)](https://www.npmjs.com/package/iobroker.fritzwireguard)
[![Downloads](https://img.shields.io/npm/dm/iobroker.fritzwireguard.svg)](https://www.npmjs.com/package/iobroker.fritzwireguard)
![Test and Release](https://github.com/MPunktBPunkt/ioBroker.fritzwireguard/workflows/Test%20and%20Release/badge.svg)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](./LICENSE)

Connects ioBroker to a **remote FRITZ!Box** via **WireGuard VPN**. The adapter exposes network devices, WAN status and FritzBox info as ioBroker states and provides a **TCP tunnel manager** so selected adapters can reach devices in the remote network — without forcing a full-tunnel for all traffic.

**Platform:** This adapter requires a **Linux** ioBroker host (`wg-quick`, `wg`, `ip`). Windows and macOS are **not supported**.

> Device / manufacturer: [AVM FRITZ!Box](https://avm.de/produkte/fritzbox/) · WireGuard: [wireguard.com](https://www.wireguard.com/)

German documentation: [README.de.md](./README.de.md) · API / objects: [Interfaces.md](./Interfaces.md)

## Features

* WireGuard VPN via `wg-quick`, reload on config change
* Config sanitizer (DNS, full-tunnel, IPv6, `/24` address; narrows `AllowedIPs` to tunnel hosts)
* Optional TR-064 (WAN IP, uptime, model, firmware, host list)
* TCP tunnel manager: `127.0.0.1:<port>` → remote host:port over VPN
* Web-UI (data, nodes, tunnels, logs, system)
* Admin quick-start with live status and connection test
* Auto-reconnect when handshake is lost (re-resolves MyFRITZ/DynDNS endpoint first, then full reload)

## Requirements

### ioBroker host (Linux)

```bash
sudo apt update && sudo apt install -y wireguard

echo "iobroker ALL=(ALL) NOPASSWD: /usr/bin/wg-quick" \
  | sudo tee /etc/sudoers.d/iobroker-wireguard
echo "iobroker ALL=(ALL) NOPASSWD: /usr/bin/wg *" \
  | sudo tee -a /etc/sudoers.d/iobroker-wireguard
echo "iobroker ALL=(ALL) NOPASSWD: /usr/sbin/ip *" \
  | sudo tee -a /etc/sudoers.d/iobroker-wireguard
sudo chmod 440 /etc/sudoers.d/iobroker-wireguard
```

On some hosts (Node with file capabilities and `sudo-rs`) also:

```bash
sudo setcap cap_net_admin+ep /usr/bin/wg
```

Run ioBroker as the normal `iobroker` user — **do not** run the adapter or js-controller as root. The `sudoers` rules and optional `setcap` grant only the minimum privileges WireGuard needs.

### Remote FRITZ!Box

1. **WireGuard VPN:** Internet → Permit Access → VPN (WireGuard) → create client → export `.conf`
2. **TR-064 (optional):** Home Network → Network → Network Settings → “Allow access for applications”
3. User with “FRITZ!Box settings” permission for TR-064

## Installation

Install the adapter from the official ioBroker adapter list:

1. Open **ioBroker Admin** → **Adapters**
2. Search for **FritzWireguard**
3. Click **Install** and create an instance

From the command line on the ioBroker host (after the adapter is listed in the repository):

```bash
iobroker add fritzwireguard
iobroker start fritzwireguard
```

## Configuration

Configure in the ioBroker admin on a **desktop** browser (WireGuard config is multi-line).

1. **WireGuard tab:** Paste the full `.conf`. Enable Auto-Connect / Auto-Reconnect.
2. **Connection tab:** Optional TR-064 credentials of the *remote* FritzBox.
3. **Port tunnels:** e.g. local `8085` → `192.168.178.30:80` for an inverter.
4. Save and restart the adapter.
5. Use **Test connection** or open the Web-UI (`http://<ioBroker-IP>:<webPort>/`).

### Same subnet locally and remotely

If both sites use `192.168.178.0/24`, do **not** route the whole subnet via VPN. Use host routes only:

```text
AllowedIPs = 192.168.178.30/32, 192.168.178.31/32
```

Never put real `PrivateKey` / `PresharedKey` values into issues, commits or screenshots — only placeholders.

### Example (placeholders only)

```ini
[Interface]
PrivateKey = <your-private-key>
Address = 192.168.178.206/32

[Peer]
PublicKey = <fritzbox-public-key>
PresharedKey = <your-preshared-key>
AllowedIPs = 192.168.178.30/32, 192.168.178.31/32
Endpoint = <your-myfritz-host>:<port>
PersistentKeepalive = 25
```

## States

| State | Description |
|-------|-------------|
| `fritzwireguard.0.info.connection` | Adapter connected (handshake) |
| `fritzwireguard.0.wireguard.status` | `connected` / `disconnected` |
| `fritzwireguard.0.wireguard.handshake` | Last handshake text |
| `fritzwireguard.0.fritzbox.*` | TR-064 FritzBox data (optional) |
| `fritzwireguard.0.devices.*` | Remote hosts via TR-064 (optional) |

## Troubleshooting

| Symptom | Likely cause | Action |
|---------|--------------|--------|
| Admin shows “no handshake” but `wg show` is fine | Status read failed under Node capabilities | Update to ≥ 0.2.26 |
| Local SSH/ping to ioBroker lost | `AllowedIPs` too broad or `/24` address | Use `/32` tunnel hosts only |
| TR-064 without model / wrong box | Same subnet → local FritzBox answers | Optional; tunnels still work |
| Empty device list | Remote TR-064 not reachable | Expected with subnet conflict |
| Handshake dies after WAN IP change | WireGuard keeps old resolved IP | Use MyFRITZ hostname as `Endpoint`; enable Auto-Reconnect (≥ 0.2.37) |

## Changelog

### 0.2.37
* On stale handshake, re-resolve WireGuard `Endpoint` (MyFRITZ/DynDNS) before full reconnect; keep `/32` host routes on `fritzwg`; test Node.js 26; Admin quick-start line breaks (`<br/>`)

### 0.2.36
* Log less: per-connection tunnel traffic at debug (not info); tunnel start/errors unchanged

### 0.2.35
* Web-UI: skip misleading local FritzBox TR-064 data when `.1` is not routed via WireGuard (same subnet); Nodes falls back to tunnel targets; System shows tunnel vs TR-064 counters clearly

### 0.2.34
* **UI:** LAN tunnel address as link only (removed separate Open button for mobile layout)

### 0.2.33
* **UI:** Tunnel tab — clickable LAN URL + Öffnen button when LAN access is enabled
* **Repo:** npm provenance / trusted publishing; checker warning cleanup (tsconfig, prettier, compact, dependabot, CHANGELOG_OLD)

Older entries: [CHANGELOG_OLD.md](./CHANGELOG_OLD.md)

## License

MIT License

Copyright (c) 2024-2026 MPunktBPunkt <martin@bchmnn.de>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

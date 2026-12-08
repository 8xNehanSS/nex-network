# NexNetwork

[![CI](https://github.com/8xNehanSS/nex-network/actions/workflows/ci.yml/badge.svg)](https://github.com/8xNehanSS/nex-network/actions/workflows/ci.yml)

A desktop network traffic analyser for Windows, written in Go. It captures packets, identifies the protocols inside them, follows every connection, flags suspicious behaviour as it happens and shows live statistics.

- **Live statistics.** A throughput trace split into inbound, outbound and local traffic, plus packet and data counters, active connections, top talkers, applications, domains, destination ports and packet sizes.
- **Protocol identification.** Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, ICMP and IGMP are decoded. Payload signatures are checked before port numbers, so SSH on port 443 is still recognised as SSH. Application parsers cover DNS, TLS (SNI, ALPN, version, JA3), HTTP, QUIC, SSH, FTP, SMTP, POP3, IMAP, Telnet, SNMP, DHCP, NTP, STUN, WireGuard, TFTP, SMB, RDP and BitTorrent. Passwords seen in cleartext protocols are masked before they reach the UI.
- **Connection tracking.** Flows are tracked in both directions. Each one records client and server, TCP state, byte and packet counts, TLS details, the host name, and the owning Windows process where it can be found.
- **Threat detection.** 19 behavioural rules, mapped to MITRE ATT&CK, with tunable thresholds and a blocklist of IPs, networks and domains. Repeated hits merge into a single alert, so a spoofed flood produces one finding instead of thousands.
- **Packet inspection.** A filterable packet list with a decoded layer tree and a hex dump. Pointing at a layer highlights its bytes.
- **Exports.** Packets as pcap, connections as CSV, alerts as JSON.

## Requirements

- Windows 10 or 11, with the Microsoft Edge WebView2 runtime (already present on Windows 11).
- To capture live traffic, either:
  - [Npcap](https://npcap.com), which gives full Ethernet frames, promiscuous mode and capture filters; or
  - Administrator rights. Without Npcap, NexNetwork falls back to Windows raw sockets, which see IPv4 only and no Ethernet headers.
- Capture files and the demo network need neither.
- To build: Go 1.26 or later, and Node.js 20.19+ or 22.12+ for the interface. No C compiler is needed; the Go build is pure Go.

## Build and run

```powershell
.\build.ps1 -Test
```

```powershell
.\build\bin\NexNetwork.exe
```

`build.ps1` builds the interface into `frontend\dist` (running `npm ci` first when the dependencies are missing or `package-lock.json` has changed), checks gofmt and runs `go vet` and the tests when given `-Test`, then builds `build\bin\NexNetwork.exe`. The version shown in the app comes from `git describe`: the latest `v*` tag, or the commit before the first tag. `-Version 1.2.0` sets it instead, and `-Package` also writes the release files to `build\release`. The same build without the script:

```powershell
npm ci --prefix frontend
```

```powershell
npm run build --prefix frontend
```

```powershell
go build -tags desktop,production -trimpath -ldflags "-H windowsgui -s -w -X main.Version=1.2.0" -o build\bin\NexNetwork.exe .
```

The `desktop,production` tags are required by Wails. `go build` embeds whatever is in `frontend\dist`. That folder is build output and is not tracked, so a binary built without the interface shows a page saying how to build it. `go vet` and `go test` do not need the interface built.

## Using it

Pick a source from the button at the top right:

| Source | What you get |
|---|---|
| Npcap interface | Full frames on that adapter, optionally promiscuous, with an optional BPF capture filter such as `not port 3389` |
| Raw socket interface | IPv4 traffic to and from this computer. Needs Administrator; the banner and the source picker offer to restart elevated, and the restarted window starts capturing straight away |
| Capture file | Replays a `.pcap` or `.pcapng` file, as fast as possible or at its original pace |
| Demo network | A simulated home network with everyday traffic and a rotating set of attacks, useful for trying the detections |

The five views:

- **Overview**: the live trace (1, 2, 5 or 10 minutes) with a table view, stat tiles and ranked lists. Hovering a chart shows exact values.
- **Packets**: the packet list, its display filter, decoded layers and bytes. *Show this conversation* filters to the selected packet's connection.
- **Connections**: every tracked flow, sortable and searchable. Select one for details and its packets.
- **Alerts**: alerts by severity, with evidence, MITRE technique and recommended next steps.
- **Rules**: switch rules on or off, tune thresholds, edit the blocklist, and turn on Windows notifications for high and critical alerts.

Keyboard: `Ctrl+1` to `Ctrl+5` switch views. `Ctrl+F` focuses the filter or search box. Arrow keys move through the packet and connection lists.

### When live capture shows little or nothing

*Capture live traffic* picks the interface this computer uses to reach the internet, marked **Internet connection** in the source picker. Virtual adapters such as Mobile Hotspot (often named *Local Area Connection\* N*) carry nothing unless something is connected to them.

The overview tells you when a live capture looks wrong:

- **No packets yet**: nothing has arrived on the chosen interface for 5 seconds. Choose another interface.
- **Only outgoing traffic is visible**: Windows Firewall filters incoming packets before a raw socket receives them. Install Npcap to see both directions, or allow NexNetwork through Windows Firewall (Windows Security, Firewall & network protection, Allow an app through firewall).

### Display filters

```text
tcp and port 443
dns or (udp and not port 53)
host 192.168.1.10 && !arp
ip.addr == 10.0.0.0/8 and frame.len > 1000
src 192.168.1.23 and dport 22 and syn
tls.sni contains google
cred or malformed
"Client Hello"
```

| Term | Meaning |
|---|---|
| `and` `or` `not`, `&&` `\|\|` `!`, parentheses | Boolean logic. Two terms side by side mean *and* |
| `host`, `src`, `dst`, `ip.addr`, `ip.src`, `ip.dst` | An address, a CIDR network or a host name |
| `port`, `sport`, `dport`, `tcp.port`, `udp.port` | A port, a range such as `8000-8100`, or a service name such as `https` |
| `len`, `frame.len`, `ttl`, `ip.proto`, `vlan` | Compare with `==` `!=` `<` `>` `<=` `>=` |
| `syn` `ack` `fin` `rst` `psh` `urg` | TCP flags |
| `domain`, `tls.sni`, `http.host`, `dns.qry.name` | Host names; follow with `contains` or `==` |
| `tcp`, `udp`, `icmp`, `arp`, `dns`, `tls`, `http`, `quic`, `ssh` and more | Protocols. `ssl` and `https` mean `tls` |
| `cred`, `malformed` | Packets carrying credentials, or packets that failed to decode |
| `contains "text"` or plain words | Free-text search over the info line, addresses and host names |

### Detection rules

| Rule | Severity | Fires when |
|---|---|---|
| Port scan | Medium | One source probes many ports on one host |
| Host sweep | Medium | One source probes many hosts |
| Abnormal TCP flags | Medium | NULL, FIN, XMAS or other impossible flag combinations |
| SYN flood | High | A burst of SYNs to one service with few completed handshakes |
| ICMP flood | Medium | A high rate of echo requests to one host |
| Oversized ICMP payload | Low | Pings carrying large payloads, a sign of tunnelling |
| Brute-force login | High | Many connections to SSH, RDP, FTP, SMB or a database from one source |
| Cleartext credentials | High | A password or SNMP community crossed the network unencrypted |
| Insecure protocol | Low | Telnet, FTP, TFTP or rlogin in use |
| Suspicious port | Medium | Connections to ports used by backdoors, IRC botnets or Tor |
| DNS tunnelling | High | Long, high-entropy subdomains or bursts of TXT queries under one domain |
| Domain generation | Medium | Many NXDOMAIN answers for distinct names |
| Periodic beaconing | Medium | New connections to one destination at a very regular interval |
| Large outbound transfer | Medium | A host sends far more to an external host than it receives |
| ARP spoofing | High | An IP address moves to a new MAC, or one MAC claims several IPs |
| Blocklisted host | High | Traffic with an address, network or domain on your blocklist |
| Protocol on unexpected port | Medium | For example SSH on 443, or non-DNS data on port 53 |
| Deprecated TLS | Low | SSL 3.0, TLS 1.0 or TLS 1.1 |
| Inbound connection from internet | Low | A local service accepted a connection from the internet |

ARP spoofing needs Ethernet headers, so it works with Npcap and capture files but not with raw sockets.

### Settings and files

- Rule settings, the blocklist and the notification choice are saved in `%APPDATA%\NexNetwork\settings.json`.
- Exports are offered in `Documents\NexNetwork` by default.
- Turning on notifications registers NexNetwork with Windows notifications for the current user. Nothing is registered until you turn the switch on.
- When running as administrator, the window keeps its browser data in `%APPDATA%\NexNetwork\WebView2-admin`, apart from the standard-user window's, because WebView2 cannot share one folder between the two.

## Development

Run the interface in a browser instead of a window:

```powershell
.\build.ps1 -Console
```

```powershell
.\build\bin\NexNetwork.exe --web 127.0.0.1:8787
```

Browser mode listens on loopback only and requires a per-run token on every API call. File dialogs and notifications are not available there: capture files are opened by path, and exports go to the default folder.

The interface is React and TypeScript in `frontend/src`, styled with Tailwind and built by Vite. To work on it with hot reload, keep the browser-mode server above running and start Vite's dev server in another terminal:

```powershell
npm run dev --prefix frontend
```

Then open the address Vite prints. It proxies API calls to `127.0.0.1:8787` and takes that run's token from the page there, so reload the page after restarting the server. Set `NEX_BACKEND` to use another address. `npm run typecheck --prefix frontend` checks the types without building.

`frontend/src/api/backend.gen.ts` holds the TypeScript types of the bound methods and their results. It is generated from the Go types by `tools/tsgen`, and `go test` fails when it is out of date. Regenerate it after changing the API:

```powershell
go test -run TestFrontendTypes -update-ts .
```

Run the tests:

```powershell
go test ./...
```

`TestRawSocketCapture` captures live on the internet interface. It is skipped unless the tests run from an elevated prompt:

```powershell
go test -run TestRawSocketCapture -v ./internal/capture
```

The tests replay the demo network in virtual time and check that one attack cycle triggers every rule, that six minutes of normal traffic raise nothing of medium severity or above, and that no rule floods the alert list. They also cover the decoders (including corrupted frames), display filters, pcap and pcapng round trips, process attribution, the bound API and the browser-mode guards.

Regenerate the application icon:

```powershell
go run ./tools/genicon build/appicon.png
```

### Continuous integration and releases

GitHub Actions runs `.\build.ps1 -Test` on Windows for every push to `main` and every pull request (`.github/workflows/ci.yml`), and keeps the built exe as a download on the run for 14 days. GitHub's Windows runners are elevated, so `TestRawSocketCapture` runs there too.

To publish a release, tag a commit on `main` with its version and push the tag:

```powershell
git tag v1.2.0
```

```powershell
git push origin v1.2.0
```

`.github/workflows/release.yml` then tests and builds that commit with version 1.2.0. It creates a GitHub release with notes generated from the commits and pull requests since the previous tag. The release carries `NexNetwork-1.2.0-windows-amd64.zip` (the exe and this README), the exe on its own, and `SHA256SUMS.txt`. A tag with a suffix, such as `v1.2.0-rc.1`, is published as a pre-release. The exe is not code-signed, so Windows SmartScreen warns the first time it is run.

Build the same release files locally:

```powershell
.\build.ps1 -Test -Package -Version 1.2.0
```

### Layout

| Path | Contents |
|---|---|
| `main.go`, `app.go` | Wails shell and the API bound to the frontend |
| `notify.go` | Paced desktop notifications |
| `web.go` | Browser mode |
| `frontend/src` | The interface: React and TypeScript components, styled with Tailwind |
| `frontend/dist` | The built interface that `go build` embeds (not tracked) |
| `tools/tsgen` | Generates the interface's TypeScript types from the Go API |
| `tools/genicon` | Draws the application icon |
| `internal/capture` | Npcap, raw sockets, pcap/pcapng files and the simulator |
| `internal/decode` | Packet decoding, protocol identification and dissection |
| `internal/flow` | Connection tracking |
| `internal/detect` | Detection rules and the blocklist |
| `internal/stats` | Live statistics |
| `internal/filter` | The display filter language |
| `internal/procmap` | Mapping connections to Windows processes |
| `internal/engine` | Ties it together and serves snapshots to the UI |

## Limitations

- Raw-socket capture sees IPv4 only, and no Ethernet layer.
- The Npcap backend loads `wpcap.dll` at run time. It has not been tested against a live Npcap install in this repository's test suite.
- TLS payloads are not decrypted. Identification relies on handshakes, SNI and JA3.
- The packet list keeps the newest 100,000 packets. Statistics and alerts cover the whole capture.

# Terraria UDP reverse proxy

<p><strong style="color: red;">Work In Progress</strong></p>

[![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Build and publish Docker image](https://github.com/towa48/terraria-proxy/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/towa48/terraria-proxy/actions/workflows/docker-publish.yml)

This project is a work in progress. It accepts Terraria console traffic over
UDP and forwards the translated packets to a TCP upstream server.

The UDP-to-TCP bridge is experimental: it currently maps the first UDP byte to
the Terraria TCP message ID and wraps the remaining bytes in the standard TCP
length frame. Native 1.4.6 crossplay session headers and reliability state are
not decoded yet.

## Protocol details

The console capture used for this project contains gameplay traffic on UDP
port `7777`. The proxy therefore uses UDP `7777` for gameplay and UDP `8888`
for LAN discovery. The PC version does not need a LAN server-browser packet,
but the Switch/Xbox/PlayStation LAN mode expects Terraria's binary LAN beacon.

## UDP-to-TCP protocol adapter

The `upcoming` branch of
[Open-Terraria-API](https://github.com/SignatureBeef/Open-Terraria-API/tree/upcoming)
is used as the reference for the Terraria 3.3.18/1.4.6-era API work. The
protocol implementation is being recreated in Go under a separate file
without copying the C# namespace or runtime implementation.

The initial framing layer is in
[terraria_protocol.go](terraria_protocol.go). It contains the OTAPI-inspired
`PacketWriter`, Terraria TCP stream framing, and an opaque UDP datagram type.
The implementation decodes the observed `0x80` and `0x81` transport headers,
which share one sequence stream, preserves the connection ID and sequence
number, removes duplicate datagrams, and releases out-of-order datagrams
through a reorder buffer. The exact wire format of the `0x24`/`0x25` control
messages is not established by the available capture, so ACK generation and
retransmission remain disabled until that format is confirmed.

The adapter translates UDP datagrams into the Terraria TCP stream expected by
TShock. It keeps one TCP connection per UDP client and parses TCP stream
framing in the reverse direction. Native crossplay session state, sequencing,
reliability, and fragmentation are still pending; the current mapping is
intended for protocol investigation rather than production compatibility.

Current TShock compatibility is not guaranteed. TShock's existing TCP
compatibility work does not provide the UDP crossplay transport; this project
must reverse-engineer that transport from captures before it can connect a
console directly to a TCP-only TShock server.

## Terraria 1.4.6 crossplay sockets

Starting with Terraria 1.4.6, when crossplay is enabled, `Terraria.exe`
opens two gameplay sockets on port `7777`:

* **TCP `7777`** — for classic PC clients and local connections from the host
  itself, such as `127.0.0.1:7777`.
* **UDP `7777`** — for cross-platform clients, including Nintendo Switch,
  Xbox, PlayStation, iOS, and Android.

This proxy accepts the second path: cross-platform Terraria gameplay is
received on UDP `7777` and translated to the configured TCP upstream. The
TCP socket belongs to the classic PC-client path on the client side; the
upstream connection is opened separately for each UDP client.

For Switch/Xbox/PlayStation LAN mode, the proxy emits the Terraria 1.4.6
binary LAN beacon on UDP port `8888`. The beacon contains the advertised world
name and the UDP gameplay port. It is sent to the directed broadcast address
of every active IPv4 network interface, so a console on the same Wi-Fi network
can list the proxy as a local PC-hosted server. UDP broadcast can still be
blocked by Windows Firewall or Wi-Fi client isolation.

## Configuration and run

The proxy loads `.env` from the current working directory automatically. A
minimal configuration is:

```dotenv
TERRARIA_UPSTREAM=terraria.example.local:7777
TERRARIA_LISTEN=:7777
TERRARIA_NAME=My Terraria Server
```

`TERRARIA_UPSTREAM` may omit the port; `7777` is used in that case.

```powershell
go run .
```

Configuration can also be supplied through process environment variables:

```powershell
$env:TERRARIA_UPSTREAM = "127.0.0.1:7778"
$env:TERRARIA_NAME = "My Terraria server"
go run .
```

Command-line flags override both process environment variables and `.env`:

```powershell
go run . -upstream 127.0.0.1:7778 -name "My Terraria server"
```

Supported variables:

* `TERRARIA_UPSTREAM` — required upstream server address.
* `TERRARIA_LISTEN` — UDP listener, default `:7777`.
* `TERRARIA_NAME` — default `Terraria server`.
* `TERRARIA_ADVERTISE_IP` — advertised IPv4 address.
* `TERRARIA_DISCOVERY` — `true`/`false`, default `true`.
* `TERRARIA_DISCOVERY_PORT` — default `8888`.
* `TERRARIA_DISCOVERY_INTERVAL` — Go duration, default `1s`.
* `PCAP` — `true` enables packet capture.
* `PCAP_FILE` — optional output path; default
  `dump/terraria-YYYYMMDD-HHMMSS.pcap`.
* `TERRARIA_UDP_SESSION_TIMEOUT` — inactive UDP session timeout, default
  `30s`.

Run the TCP Terraria/TShock server on `127.0.0.1:7778`, then point Terraria
clients at the proxy machine's LAN address on UDP port `7777`.

Useful options:

* `-listen :7777` — UDP address exposed to clients.
* `-upstream host:port` — required TCP upstream server.
* `-advertise-ip 192.168.1.10` — address placed in the beacon; useful on
  machines with several network adapters.
* `-discovery=false` — disable the UDP beacon.
* `-discovery-port 8888` — Terraria console LAN discovery UDP port.
* `-discovery-interval 1s` — beacon period.
* `-udp-session-timeout 30s` — expire inactive UDP client sessions.
* `-pcap` — capture proxied UDP payloads and UDP discovery packets.
* `-pcap-file path.pcap` — set the capture output path.

## Packet capture

Enable capture with either a flag or an environment variable:

```powershell
go run . -pcap -pcap-file analysis.pcap
```

or:

```powershell
$env:PCAP = "true"
$env:PCAP_FILE = "analysis.pcap"
go run .
```

Without `PCAP_FILE`, dumps are saved in the `dump` directory. The directory is
created automatically.

The file is written in classic pcap format when the application stops. It
contains the UDP payloads observed by the proxy in both directions and the UDP
Terraria LAN discovery beacons. The UDP headers are reconstructed from the
proxy endpoints, so this is an application-level capture rather than a raw
NIC capture. Use Wireshark or `tcpdump -r` to inspect it.

PCAP and PCAPNG files are excluded from version control by `.gitignore`, since
captures can contain server traffic and connection data.

Build and test:

```powershell
make restore
make test
make build
```

Run the proxy using `.env`:

```powershell
make run
```

Clean Go build, test, and module caches:

```powershell
make clear
```

## Docker

The repository includes a multi-stage [Dockerfile](Dockerfile) that builds a
static Linux binary and runs it as an unprivileged user on Alpine Linux.
`docker-compose.yml` publishes the gameplay and discovery UDP ports:

* `7777/udp` — Terraria crossplay traffic;
* `8888/udp` — Terraria LAN discovery.

The Compose configuration requires a local `.env` file. Create it from the
tracked example and set the upstream server and the LAN address that consoles
can reach:

```powershell
# Edit upstream variable in compose file and then run
docker compose up -d --build
```

The image is published automatically to
[`ghcr.io/towa48/terraria-proxy`](https://github.com/towa48/terraria-proxy/pkgs/container/terraria-proxy)
by [`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml)
on pushes to `master` and version tags. Each release is published for both
`linux/amd64` and `linux/arm64`. To use the published image without a local
build:

```powershell
docker compose pull
docker compose up -d
```

On Docker Desktop for Windows or macOS, UDP broadcast may not cross the
container network to the physical LAN. If the console does not see the
server, run the proxy directly on the host or use a host-network configuration
supported by the target Docker environment.

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE).

The Makefile requires GNU Make and Go to be available in `PATH`. On Windows,
the same commands can be run directly with `go mod download`, `go test
./...`, `go build .`, and `go run .`.

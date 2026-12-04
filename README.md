# Terraria TCP reverse proxy

This is a transparent reverse proxy for a Terraria/TShock server. It accepts
Terraria's TCP connections on one address and forwards bytes unchanged to an
upstream server.

## Protocol details

Terraria gameplay uses TCP (normally port `7777`), and TShock's `Broadcast` is
an in-game message broadcast to connected players. The PC version does not
need a LAN server-browser packet, but the Switch/Xbox/PlayStation LAN mode
expects Terraria's binary LAN beacon.

For Switch/Xbox/PlayStation LAN mode, the proxy emits the Terraria 1.4.4
binary LAN beacon on UDP port `8888`. The beacon contains the advertised world
name and the TCP port. It is sent to the directed broadcast address of every
active IPv4 network interface, so a console on the same Wi-Fi network can list
the proxy as a local PC-hosted server. UDP broadcast can still be blocked by
Windows Firewall or Wi-Fi client isolation.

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
* `TERRARIA_LISTEN` — default `:7777`.
* `TERRARIA_NAME` — default `Terraria server`.
* `TERRARIA_ADVERTISE_IP` — advertised IPv4 address.
* `TERRARIA_DISCOVERY` — `true`/`false`, default `true`.
* `TERRARIA_DISCOVERY_PORT` — default `8888`.
* `TERRARIA_DISCOVERY_INTERVAL` — Go duration, default `1s`.
* `PCAP` — `true` enables packet capture.
* `PCAP_FILE` — optional output path; default
  `dump/terraria-YYYYMMDD-HHMMSS.pcap`.

Run the dedicated/TShock server on `127.0.0.1:7778`, then point Terraria
clients at the proxy machine's LAN address on port `7777`.

Useful options:

* `-listen :7777` — TCP address exposed to clients.
* `-upstream host:port` — required upstream server.
* `-advertise-ip 192.168.1.10` — address placed in the beacon; useful on
  machines with several network adapters.
* `-discovery=false` — disable the UDP beacon.
* `-discovery-port 8888` — Terraria console LAN discovery UDP port.
* `-discovery-interval 1s` — beacon period.
* `-pcap` — capture proxied TCP payloads and UDP discovery packets.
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
contains the TCP payloads observed by the proxy in both directions and the UDP
Terraria LAN discovery beacons. The TCP/UDP headers are reconstructed from the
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

The Makefile requires GNU Make and Go to be available in `PATH`. On Windows,
the same commands can be run directly with `go mod download`, `go test
./...`, `go build .`, and `go run .`.

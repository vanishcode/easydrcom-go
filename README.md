# EasyDrcom-Go

A Go implementation of the DrCOM campus network authentication client for Harbin Institute of Technology (Weihai). Rewritten from [EasyDrcom](https://github.com/coverxit/EasyDrcom) (C++).

Supports EAP/802.1X authentication and DrCOM U31/U62 keep-alive protocols.

## Prerequisites

- Go 1.26.1 or later (see `go.mod`)
- libpcap
  - **macOS**: included with Xcode Command Line Tools
  - **Debian/Ubuntu**: `sudo apt install libpcap-dev`
  - **RHEL/Fedora**: `sudo dnf install libpcap-devel`

## Build

```bash
go build -o easydrcom-go .
```

## Usage

Copy the tracked example to a Git-ignored file and edit the copy before running.

```bash
cp -n config.yaml config.local.yaml
chmod 600 config.local.yaml

# Mode 1 (U31 only)
./easydrcom-go -c config.local.yaml

# Modes 0 and 2 require permission to capture and send 802.1X frames
sudo ./easydrcom-go -c config.local.yaml
```

The default path is `./config.yaml`. All modes need libpcap at build time.
Mode 1 never opens a capture device.

### Interactive Commands

| Command   | Description              |
|-----------|--------------------------|
| `online`  | Connect to the network   |
| `offline` | Disconnect               |
| `quit`    | Disconnect and exit      |
| `help`    | Show available commands  |

With `general.auto_online: true`, the client connects on startup. It sends the first
heartbeat immediately and repeats it every 20 seconds. With
`general.auto_redial: true`, transient errors trigger a new attempt after 5 seconds. An
explicit EAP rejection or a U31 password, MAC or balance rejection stops redial.
Correct the issue and use `online` to retry, or restart after editing the config.

`offline` and `quit` also work during authentication and redial. Closing stdin,
Ctrl+C and SIGTERM follow the same shutdown path. U31 logout has a 5-second
deadline. A logout warning means the gateway did not confirm disconnection.

## Configuration

Use one YAML document with the keys below. The client rejects unknown keys.
Timeouts are positive milliseconds. Set the gateway's IPv4 address and port
(1–65535). Unicast EAP requires a six-byte `remote.mac`. U31 usernames can
occupy up to 36 bytes and EAP usernames up to 47 bytes.

The optional `fake` section in `config.yaml` applies only to DrCOM. EAP uses the
interface MAC and the credentials in `general`.

```yaml
general:
  # Authentication mode: 0 = EAP + U31 (dormitory), 1 = U31 only, 2 = EAP + U62
  mode: 0
  username: "150420201"
  password: "password"
  # Auto connect on startup
  auto_online: true
  # Auto reconnect on disconnect
  auto_redial: true

local:
  # Network interface name (e.g., en0 on macOS, eth0 on Linux)
  nic: en0
  hostname: "EasyDrcom for HITwh"
  kernel_version: "v0.9"
  # EAP pcap read timeout in milliseconds
  eap_timeout: 1000
  # UDP socket read timeout in milliseconds
  udp_timeout: 2000

remote:
  # DrCOM gateway IP
  ip: "172.25.8.4"
  # DrCOM gateway port
  port: 61440
  # Use broadcast MAC for EAP (true for most setups)
  use_broadcast: true
  # Gateway MAC (required only if use_broadcast is false)
  # mac: "00:1a:a9:c3:3a:59"
```

### Authentication Modes

| Mode | Protocol     | Use Case                             |
|------|--------------|--------------------------------------|
| 0    | EAP + U31    | Dormitory (802.1X + full DrCOM)      |
| 1    | U31 only     | No EAP required                      |
| 2    | EAP + U62    | Dormitory (802.1X + keep-alive only) |

## Verification

```bash
go build ./...
go vet ./...
go test -race ./...
go test -bench=U31Login -benchmem ./protocol/drcom
```

Tests use loopback UDP and simulated EAP frames. They require no campus
credentials or capture privileges.

## Project Structure

```shell
main.go                    CLI entry point, command loop
config/config.go           YAML config parsing
session/session.go         State machine, online/offline orchestration
protocol/
  eap/
    packet.go              EAP frame constants and builders
    eap.go                 802.1X EAP authentication (pcap-based)
  drcom/
    drcom.go               Common U31/U62 heartbeat exchange
    packet.go              Shared packet constants and parsers
    u31.go                 U31 full protocol (login + keep-alive)
    u62.go                 U62 keep-alive only
  udp/
    udp.go                 UDP transport with timeout and retry
util/
  md5.go                   MD5 convenience wrapper
  net.go                   NIC MAC/IP retrieval
  hex.go                   Hex dump for debug logging
  log.go                   Structured logger with section prefixes
```

## License

Based on [EasyDrcom](https://github.com/coverxit/EasyDrcom), licensed under the Apache License 2.0.

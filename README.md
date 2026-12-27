# EasyDrcom-Go

A Go implementation of the DrCOM campus network authentication client for Harbin Institute of Technology (Weihai). Rewritten from [EasyDrcom](https://github.com/coverxit/EasyDrcom) (C++).

Supports EAP/802.1X authentication and DrCOM U31/U62 keep-alive protocols.

## Build

Go 1.26.1 or later is sufficient. The client uses native frame I/O and builds
without a C compiler, a cross-toolchain or a packet capture library.

```bash
CGO_ENABLED=0 go build -o easydrcom-go .
```

### Cross-compile for Linux / OpenWrt

Choose the target that matches your router's CPU, byte order and floating-point
support. For example, to build a stripped, static ARM64 executable on macOS or Linux, run

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o easydrcom-go-arm64 .
```

| Target | Replace `GOARCH=arm64` with |
|--------|----------------------------|
| x86-64 | `GOARCH=amd64` |
| ARMv7 with hardware floating point | `GOARCH=arm GOARM=7` |
| 32-bit MIPS, little endian | `GOARCH=mipsle GOMIPS=softfloat` |
| 32-bit MIPS, big endian | `GOARCH=mips GOMIPS=softfloat` |

Adjust the output filename as well. Copy the executable and a private config
file to the router. Set `local.nic` to the Ethernet interface connected to the
campus network. It must already have an IPv4 address and a six-byte MAC.
The binary runs in the foreground and exits on stdin EOF, even with
`general.auto_online` enabled. Keep stdin open when using a service manager.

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

The default path is `./config.yaml`. Modes 0 and 2 use
[AF_PACKET](https://man7.org/linux/man-pages/man7/packet.7.html) on Linux/OpenWrt
and require `CAP_NET_RAW`. On macOS they require read/write access to a
`/dev/bpf*` device. Other platforms have no EAP backend. Mode 1 only uses
UDP and needs neither permission.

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
  # EAP response timeout in milliseconds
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
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./...
go vet ./...
go test -race ./...
go test -bench=U31Login -benchmem ./protocol/drcom
```

Tests use loopback UDP and simulated EAP frames. They require no campus
credentials or capture privileges.

### OpenWrt ARM64 memory check

The table shows process RSS in MiB during a five-minute run against an
isolated simulated gateway. Both executables were static builds with Go
1.26.1. Each mode used three processes per build, sampled every two seconds
from `/proc/1/smaps_rollup` after connecting.

| Online mode | Median at [e0b5237](https://github.com/vanishcode/easydrcom-go/commit/e0b52373a42febb68a066e18aa8fd7ef74f200d2) | AF_PACKET build median | AF_PACKET build sampled maximum |
|---|---:|---:|---:|
| 0 · EAP + U31 | 12.74 | 3.46 | 4.36 |
| 1 · U31 only | 10.53 | 3.40 | 4.36 |
| 2 · EAP + U62 | 12.22 | 2.85 | 4.36 |

The test used native ARM64 Docker with the OpenWrt 25.12.7 root filesystem
and the Docker host's Linux kernel. File-backed pages were reclaimed during
the run. Median anonymous PSS fell from 8.27–8.32 MiB to 1.37–1.43 MiB.
These figures cover the client process only. Allow headroom for other
router services and longer sessions.

## Project Structure

```shell
main.go                    CLI entry point, command loop
config/config.go           YAML config parsing
session/session.go         State machine, online/offline orchestration
protocol/
  eap/
    packet.go              EAP frame constants and builders
    eap.go                 802.1X EAP authentication
    handle_unix.go         Shared frame filter and nonblocking I/O
    handle_linux.go        Linux / OpenWrt AF_PACKET socket
    handle_darwin.go       macOS BPF device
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

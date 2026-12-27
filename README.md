# EasyDrcom-Go

A Go client for the DrCOM campus network at Harbin Institute of Technology (Weihai).
Supports 802.1X (EAP) authentication and DrCOM U31/U62 on Linux, OpenWrt and macOS.

## Quick start

Build with **Go 1.26.1+**. No C compiler or libpcap is required.

```sh
CGO_ENABLED=0 go build -o easydrcom-go .
cp -n config.yaml config.local.yaml
chmod 600 config.local.yaml
```

Edit `config.local.yaml`, your private copy of [config.yaml](config.yaml).

- Set `general.username` and `general.password`. Choose `general.mode` from the [connection flow](#connection-flow).
- Set `local.nic` to an interface with an IPv4 address and a six-byte MAC.
- Check `remote.ip` and `remote.port`. For unicast EAP, set `remote.use_broadcast: false` and supply `remote.mac`.

Mode **1** uses UDP only. Modes **0** and **2** require `CAP_NET_RAW` on Linux/OpenWrt
or read/write access to `/dev/bpf*` on macOS. Use `sudo` if your account lacks access.

```sh
./easydrcom-go -c config.local.yaml
```

## Connection flow

The client connects at startup by default. If `general.auto_online` is off, type `online`.

```mermaid
flowchart TD
    A["Mode 0<br/>EAP → U31 login"] -->|U31| H[Send heartbeat]
    B["Mode 1<br/>U31 login"] -->|U31| H
    C["Mode 2<br/>EAP"] -->|U62| H
    H -->|Success| O([Online])
    O -->|After 20 s| H
    O -->|offline or quit| D([Log out])
```

With `general.auto_redial` enabled, the client retries transient failures after 5 seconds.
It stops retrying if EAP rejects the login or U31 reports invalid credentials, a MAC
mismatch or insufficient balance.

Type `offline` to disconnect, `quit` to log out and exit, or `help` to list commands.
Ctrl+C, SIGTERM and stdin EOF also trigger logout.

## OpenWrt

Cross-compile for ARM64, then copy `bin/easydrcom-go` and `config.local.yaml` to the
router. Keep stdin open when running under a service manager.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags="-s -w" \
  -o bin/easydrcom-go .
```

| Other targets | Replace `GOARCH=arm64` with |
|---|---|
| x86-64 | `GOARCH=amd64` |
| ARMv7 with FPU | `GOARCH=arm GOARM=7` |
| MIPS 32-bit, big-endian | `GOARCH=mips GOMIPS=softfloat` |
| MIPS 32-bit, little-endian | `GOARCH=mipsle GOMIPS=softfloat` |

### ARM64 memory use

We measured online client RSS (MiB) before and after switching to `AF_PACKET`.
The test used an OpenWrt 25.12.7 root filesystem in native ARM64 Docker and a simulated
gateway. We sampled three clients per mode and build every 2 seconds for 5 minutes.

| Mode | [Old median](https://github.com/vanishcode/easydrcom-go/commit/e0b52373a42febb68a066e18aa8fd7ef74f200d2) | [New median](https://github.com/vanishcode/easydrcom-go/commit/ca8d165a795ce4969225e0c8de701ad3494606ed) | New max |
|---|---:|---:|---:|
| 0 · EAP + U31 | 12.74 | 3.46 | 4.36 |
| 1 · U31 | 10.53 | 3.40 | 4.36 |
| 2 · EAP + U62 | 12.22 | 2.85 | 4.36 |

## Tests

```sh
CGO_ENABLED=0 go test ./...
go vet ./...
go test -race ./...  # Requires cgo
```

## License

Based on [EasyDrcom](https://github.com/coverxit/EasyDrcom), licensed under [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0).

# nopeDPI

nopeDPI is a local anti-DPI tool for Windows 11 x64, written in C17. It
uses WinDivert to hide the site name in HTTPS handshakes from censoring
networks, for every program and site. It splits each TLS ClientHello inside
the hostname, sends a fake ClientHello first that the server never accepts,
and sends junk ahead of Discord voice and WebRTC calls. The real TLS bytes
stay the same. It runs locally with no VPN, server, or account and needs
administrator rights to open WinDivert.

## Build

nopeDPI builds only with clang. Install [LLVM](https://github.com/llvm/llvm-project/releases)
in its default folder, `C:\Program Files\LLVM`, plus CMake 3.21 or later and
Ninja. Clang uses the C runtime and Windows SDK libraries from Visual Studio
2022 or its Build Tools, so install the Desktop development with C++ workload
too. Download the x64-capable
[WinDivert 2.2.2-A release](https://github.com/basil00/WinDivert/releases/tag/v2.2.2)
and extract it to `.builds/dependencies/`. To use another folder, add
`-DWINDIVERT_ROOT=<folder>` to the first command.

```powershell
cmake --preset clang
```

```powershell
cmake --build --preset clang
```

```powershell
ctest --preset clang
```

The build output goes to `.builds/clang/`. It places WinDivert's DLL and
signed driver beside the executable.
WinDivert is a separate dependency. See its
[upstream license](https://github.com/basil00/WinDivert/blob/v2.2.2/LICENSE).

## Run

Open `.builds/clang/` in File Explorer and double-click
`nopeDPI.exe`. Accept the Windows UAC prompt to start filtering. Keep
`WinDivert.dll` and `WinDivert64.sys` next to the executable.
Only one copy can capture traffic in a Windows session.

You can also run it from an elevated terminal.

```powershell
.\.builds\clang\nopeDPI.exe run
```

Open a blocked site or Discord, in its app or a browser, and try a fresh
connection.
An unauthenticated browser check is to open
`https://discord.com/api/v10/gateway`. The console shows the process, remote
address, and hostname for each handshake and whether it was split. Use
Ctrl+C to stop and see how many handshakes were split and how many tracked
connections returned an inbound TLS ServerHello or TCP reset. Compare the
same check with the tool stopped and running on the affected connection.

By default nopeDPI handles every HTTPS connection. To limit it to Discord
hostnames from any program, plus every handshake from the installed
`Discord.exe`, start it with `--discord-only`.

```powershell
.\.builds\clang\nopeDPI.exe run --discord-only
```

Before each handshake it handles, nopeDPI sends a decoy: a ClientHello for
`www.microsoft.com` that the server never accepts. Censors that read it may
let the real handshake through. Choose how the decoy is kept from the
server with `--decoy=MODE`:

| Mode | The decoy | When to use |
| --- | --- | --- |
| `badseq` (default) | Has sequence numbers outside the TCP window | Safe on any network |
| `badsum` | Has a wrong TCP checksum | When `badseq` does not help |
| `ttl=N` | Expires after N network hops | Strongest, but N must be below the hop count to the server, or connections break |
| `off` | Is not sent | To split only |

When a call starts, nopeDPI sends six zeroed UDP datagrams ahead of the
first Discord voice packet (its IP discovery request) and, outside
`--discord-only`, ahead of the first STUN packet of WebRTC calls in
browsers and other apps. The servers ignore them. Add `--no-udp-decoys` to
turn this off. Run `nopeDPI --help` for all options.

While it runs, nopeDPI drops outbound QUIC (HTTP/3 over UDP port 443) for
all programs. Browsers then fall back to HTTPS over TCP, where the split
applies. Add `--allow-quic` to leave QUIC alone.

Inbound capture is read-only. It matches replies by IP addresses and ports
for 30 seconds after nopeDPI tracks a handshake. Windows delivers the
original packets normally. The counts are diagnostic. A reset alone cannot
tell you whether Discord or an intermediate device sent it.

nopeDPI handles outbound IPv4 and IPv6 TCP connections on port 443.
Current browsers send ClientHellos larger than one packet. When the
hostname lands in a later packet, nopeDPI follows the connection and splits
the packet that carries it. A hostname that already crosses a packet
boundary goes out as it is. IPv6 packets with extension headers are
forwarded unchanged. nopeDPI sees every outbound HTTPS packet that carries
data, so very fast uploads may slow slightly while it runs. DNS still uses
Windows settings, but at startup nopeDPI checks them: when discord.com
resolves outside Cloudflare, which serves all of Discord, the answer is
probably faked to point at a block page. nopeDPI then asks before switching
your connected network adapters to Cloudflare DNS (1.1.1.1) with DNS over
HTTPS. Run `nopeDPI --restore-dns` to go back to your network's DNS. It also
warns when a Discord site connects outside Cloudflare while it runs.
Encrypted ClientHello (ECH) hides the real hostname
already, so nopeDPI handles its public outer name like any other. The
proxy below connects over IPv4 only.

## Try the Discord HTTPS proxy

`nopeDPI-proxy.exe` is a separate C17 executable in the same build folder.
It listens on `127.0.0.1:18747` without elevation. It accepts HTTPS tunnels
for Discord domains, resolves them through Cloudflare DNS over HTTPS, and
relays the ClientHello as two TLS records. Discord still negotiates TLS
and verifies the server certificate. UDP voice is outside this mode.

Double-click `nopeDPI-proxy.exe` to start the proxy and launch the installed
stable Discord client through it. If Discord is already open, close it
completely, including its system tray icon, then press Enter in the proxy
console. Leave that console open during the test. The launch settings
apply to the new Discord process and its children.

The proxy logs destination hostnames and whether it sent two records.
A successful desktop test needs to pass the updater and load Discord.
Stop the proxy with Ctrl+C and start Discord normally to return to the
regular route. To run just the listener, pass `--proxy-only`.

## Diagnose an unreachable connection

Run `python _tools/check_discord_connection.py` to compare Windows and
encrypted DNS answers. It tests HTTPS with certificate verification and
compares one TLS ClientHello record with two for the encrypted DNS result.
The check uses public Discord endpoints with no account credentials. The
updater and gateway hosts can return an HTTP error to these probes after a
successful TLS handshake. Any HTTP status confirms that HTTPS responded.

See the [development overview](_dev_guide/overview.md) for workspace guidance.

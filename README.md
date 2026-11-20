# nopeDPI

nopeDPI is a local anti-DPI tool for Windows 11 x64, written in C17. This
MVP uses WinDivert to split eligible Discord TLS ClientHello packets into
two TCP segments. The TLS bytes stay the same. It runs locally with no
VPN, server, or account and needs administrator rights to open WinDivert.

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

Open Discord and try a fresh connection. An unauthenticated browser check
is to open `https://discord.com/api/v10/gateway`. The console shows the
remote address for each detected handshake owned by the installed
`Discord.exe` and whether the packet was split. Use Ctrl+C to stop and
see how many eligible packets were split and how many tracked connections
returned an inbound TLS ServerHello or TCP reset. Compare the same check
with the tool stopped and running on the affected connection.

Inbound capture is read-only. It matches replies by IP addresses and ports
for 30 seconds after nopeDPI tracks a handshake. Windows delivers the
original packets normally. The counts are diagnostic. A reset alone cannot
tell you whether Discord or an intermediate device sent it.

The MVP handles outbound IPv4 TCP connections on port 443 when a complete
TLS ClientHello with a visible hostname fits in one packet. It matches
connections owned by stable desktop Discord and keeps the Discord hostname
rules for browser checks. The destination is scoped to the individual
connection. DNS still uses Windows settings. IPv6, UDP voice, and encrypted
ClientHello are outside this version.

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

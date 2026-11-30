# nopeDPI

nopeDPI is a local anti-DPI tool for Windows 11 x64, written in C17. It
uses WinDivert to hide the site name in HTTPS handshakes from censoring
networks, for every program and site. It splits each TLS ClientHello inside
the hostname, notices when a site stays blocked and moves it to stronger
methods with decoy ClientHellos that the server never accepts or with the
ClientHello in two TLS records, and sends junk ahead of voice and WebRTC
calls. The TLS handshake bytes stay the same. It runs locally with no VPN, server, or account and needs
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

Open `.builds/clang/` in File Explorer and double-click `nopeDPI.exe`.
Accept the Windows UAC prompt. nopeDPI opens a window, filters with an icon
in the notification area, and shows no notifications or questions. Keep
`WinDivert.dll` and `WinDivert64.sys` next to the executable. Closing the
window keeps nopeDPI running; click the icon to open it again.

Open a blocked site, in its app or a browser, and try a fresh connection.
An unauthenticated browser check is to open
`https://discord.com/api/v10/gateway`. The window has four tabs:

- **Status**: whether nopeDPI is on, how many connections it helped and
  how many of them opened or were blocked, and a button to pause or resume.
  Below that, the DNS each connected network adapter uses (Quad9,
  Cloudflare, the network's or other servers) and whether it is encrypted
  with DNS over HTTPS, with buttons to switch to Quad9 or Cloudflare DNS
  over HTTPS or back to the network's DNS. The button for the DNS already in
  use is off. A last line says whether blocked sites get faked DNS answers,
  with **Check again** to check again. The program checks at startup and
  after each switch without changing DNS on its own. A table then shows,
  for each method since nopeDPI started, how many connections used it
  (**Used**), how many the site answered (**Opened**) or a censor blocked,
  the typical wait from ClientHello to ServerHello, and how much nopeDPI
  sent per connection beyond the program's own packets (**Extra data**).
  **Exit nopeDPI** stops filtering and closes the program.
- **Sites**: every site from `presets.txt` and `learned.txt`, and every
  other site seen since nopeDPI started, with its method, why it has that
  method (**Built-in**, **Learned** or **Default**), its connections, how
  many were blocked, the typical wait for a ServerHello, and whether it
  tried every method and started over. Select a site to give it another
  method, which is saved to `learned.txt`, or choose **Reset site** to
  remove a learned site and go back to its preset method or a split. Sites
  not listed get a split.
- **Settings**: **Make browsers use connections nopeDPI can help (block
  QUIC)**, **Help voice and video calls connect**, **Start with Windows**
  and **How to hide site names** (automatic per site, or one method for
  every site), the same as the console version's options. Changes apply at
  once and are kept in `HKCU\Software\nopeDPI`.
- **Log**: every message the console version prints, with times.

Hover a label, button, column title or row for a longer explanation. The
window names the methods **Split**, **Split + decoy**, **Split + all
decoys**, **Reversed + all decoys** and **Two records**; files and
command-line options use `split`, `ttl`, `fake`, `disorder` and `record`.

The icon is green while filtering, grey while paused, and red after an
error, and shows how many handshakes were blocked (N while none were, 99+
past 99). Right-click it for a menu with the same controls; toggles keep
the menu open, and **DNS** reads **DNS (your network fakes answers)** when
the check found faked answers.

**Start with Windows** creates or removes a Task Scheduler task named
`nopeDPI` that starts nopeDPI with administrator rights when you sign in,
without a UAC prompt or window. Run `nopeDPI.exe --background` yourself to
start it the same way.

### Console version

`nopeDPI-console.exe`, in the same folder, does the same filtering in a
console window. Run it from an elevated terminal:

```powershell
.\.builds\clang\nopeDPI-console.exe run
```

The console shows the process, remote address, hostname, and method for
each handshake. Use Ctrl+C to stop and see how many handshakes were split,
answered with a TLS ServerHello, or blocked, with the same counts, typical
times and extra traffic per method as the window.

Only one copy of either program can filter at a time. Starting
`nopeDPI.exe` again opens the running copy's window. While the console
version runs, the icon stays red; close the console version and choose
**Try again**.

### How nopeDPI picks a method

Every handshake is split inside its hostname. nopeDPI then watches for the
server's ServerHello. A TCP reset before it, or no answer within 4 seconds,
marks the handshake as blocked. A site blocked twice in a row with the same
method, with no ServerHello in between, moves to the next method. One
failure alone can be a slow or overloaded server, so it changes nothing:

| Method | What goes out |
| --- | --- |
| `split` | The ClientHello in two pieces |
| `ttl` | A decoy ClientHello for `www.microsoft.com` that expires one hop before the server, then the split. Without a hop count, the decoy gets a wrong TCP checksum instead |
| `fake` | Decoys with a short TTL, a wrong checksum, and sequence numbers outside the TCP window, then the split |
| `disorder` | Every decoy, then the second piece before the first |
| `record` | The ClientHello as two TLS records cut inside the hostname, for censors that put TCP pieces back together |

The `record` method adds a five-byte record header, so for the rest of that
connection nopeDPI moves outbound TCP sequence numbers up by five and the
server's acknowledgements back down. Each such connection gets its own
WinDivert handle and thread until it closes. It needs the start of the
ClientHello still held back, so a hostname that arrives two or more packets
after the start falls back to a split.

No method makes a connection wait. What each costs on the wire:

| Method | Extra per handshake |
| --- | --- |
| `split` | One packet's headers, about 40 bytes (60 over IPv6) |
| `ttl` | That, plus one decoy ClientHello of up to 1 KB |
| `fake`, `disorder` | That, plus up to three decoys |
| `record` | Five bytes, but every later packet of the connection passes through its own nopeDPI thread until it closes |

The typical time is the median of the latest 32 answers. It includes the
round trip to the server and the server's own delay, so compare methods for
the same site rather than across sites. An answer that came after the
4-second limit counts as blocked and is left out.

nopeDPI measures the hop count to each server from the TTL of its SYN-ACK,
so TTL decoys need no setup. Retry the site after a block message; the
next connection uses the stronger method.

When `record` fails twice too, the site starts over with `split` and the
next round through the methods begins, so a site never stays on a method
that does not work for it. Some servers reject methods that others accept,
such as a ClientHello in two records, and starting over lets those sites
settle on a lighter one.

A site is the name its owner registered, such as `example.com` for
`cdn.example.com`. `presets.txt` next to the executable lists sites known
to need more than a split, so they work on the first try. nopeDPI saves
what it learns to `learned.txt` in the same folder, which wins over the
presets. Both use `site method` lines. An entry covers the site and its
subdomains, and the longest match wins. Delete a line from `learned.txt` to
start that site over, or use **Reset site** on the Sites tab.

Add `--method=NAME` to use one method for every site without learning, and
`--ttl=N` to send TTL decoys that expire after N hops instead of measuring.

Censors also classify UDP sessions by their first packets. When an app
starts a session to an internet address with STUN, a DTLS ClientHello, or
an IP discovery request (as in WebRTC calls and Discord voice), nopeDPI
first sends six zeroed UDP datagrams to the same address and port. The
servers ignore them. Other UDP traffic, such as games and VPNs, never passes
through nopeDPI. Add `--no-udp-decoys` to turn this off. Run `nopeDPI-console --help` for all options.

While it runs, nopeDPI drops outbound QUIC (HTTP/3 over UDP port 443) for
all programs. Browsers then fall back to HTTPS over TCP, where the split
applies. Add `--allow-quic` to leave QUIC alone.

Inbound capture is read-only. It reads SYN-ACKs, resets and ServerHellos
from port 443 and matches them by IP addresses and ports for 30 seconds
after a handshake. Windows delivers the original packets normally. A reset
alone cannot tell whether the server or a censor sent it, so a site that
resets every handshake on its own also moves through the methods and
starts over after the last one.

nopeDPI handles outbound IPv4 and IPv6 TCP connections on port 443.
Current browsers send ClientHellos larger than one packet. When the
hostname lands in a later packet, nopeDPI follows the connection and splits
the packet that carries it. A hostname that already crosses a packet
boundary goes out as it is. IPv6 packets with extension headers are
forwarded unchanged. nopeDPI sees every outbound HTTPS packet that carries
data, so very fast uploads may slow slightly while it runs. DNS still uses
Windows settings, and no split helps when DNS sends a site to a block page.
At startup nopeDPI asks Windows DNS and Quad9 DNS over HTTPS for every site
in its lists. When Windows gives no answer, or only addresses outside every
network Quad9 names, the answer is probably faked. The window then says so
on its Status tab, and the console version asks before switching your
connected network adapters to Quad9 DNS (9.9.9.9) with DNS over HTTPS. A
site that fails with every method gets the same check, once, while nopeDPI
runs. Run `nopeDPI-console --fix-dns` to switch without being asked,
`nopeDPI-console --fix-dns=cloudflare` to switch to Cloudflare DNS (1.1.1.1)
with DNS over HTTPS instead, and `nopeDPI-console --restore-dns` to go back
to your network's DNS. A switch changes the adapters' Windows settings, so it stays
after nopeDPI exits and after a restart. Going back sets the adapters to the
DNS servers the network assigns, not to servers you had set by hand.
Encrypted ClientHello (ECH) hides the real hostname
already, so nopeDPI handles its public outer name like any other.

## Diagnose an unreachable connection

Run `python _tools/check_connection.py discord.com pastebin.com` with the
sites you want to test, or with no arguments for a few Discord hosts. For
each site it compares the Windows DNS answer with an encrypted DNS answer,
tests HTTPS with certificate verification, and compares one TLS
ClientHello record with two for the encrypted DNS result. Run it with
nopeDPI stopped to see what the network blocks. Some hosts return an HTTP
error to these probes after a successful TLS handshake. Any HTTP status
confirms that HTTPS responded.

See the [development overview](_dev_guide/overview.md) for workspace guidance.

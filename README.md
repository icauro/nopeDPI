# nopeDPI

nopeDPI opens sites that your network blocks, on Windows 11 (64-bit). It
works for every browser and app at once, with no VPN, proxy server or
account, and runs entirely on your computer.

Censoring networks read the site name that every HTTPS connection sends in
plain text when it starts. nopeDPI changes how that first message is sent so
the censor can no longer read the name, while the site still gets exactly
the same data.

## Get started

1. Download the zip from the [Releases page](https://github.com/icauro/nopeDPI/releases) and
   [check it](#check-your-download), or [build nopeDPI](#build-it-yourself).
   Extract it to a folder and keep its files together.
2. Double-click `nopeDPI.exe` and accept the Windows permission prompt.
   nopeDPI needs administrator rights to see network traffic.
3. Open a blocked site. If it was already open, reload it or restart the app.

A green icon near the clock means nopeDPI is on. Closing the window keeps
it working; click the icon to open the window again, or right-click it for
a quick menu.

## The window

Hover any label, button, column title or row for a longer explanation.

- **Status**: whether nopeDPI is on, how many connections it helped, and a
  **Pause** button. The **DNS** section shows whether your network fakes
  the addresses of blocked sites, with one-click buttons to switch to
  encrypted Quad9 or Cloudflare DNS. The table shows how each method is
  doing.
- **Sites**: the sites nopeDPI has seen and the method each one uses.
  Select a site to choose another method or to reset it.
- **Settings**: block QUIC, help voice and video calls connect, start with
  Windows, and choose between automatic per-site methods (recommended) or
  one method for every site. Changes apply right away.
- **Log**: what nopeDPI is doing, in detail.

The icon is green while on, grey while paused, and red after an error. Its
number counts blocked connections.

## How it picks a method

Every site starts with **Split**, the lightest method. If a site is blocked
twice in a row, nopeDPI moves it to the next, stronger method and remembers
that in `learned.txt`. If even the strongest fails, it starts over.

| Method | What it does |
| --- | --- |
| Split | Sends the first message in two pieces, cut inside the site name |
| Split + decoy | First sends a fake message that expires before reaching the site |
| Split + all decoys | First sends several fake messages the site ignores |
| Reversed + all decoys | Like Split + all decoys, but sends the second piece first |
| Two records | Repackages the first message for censors that reassemble pieces |

Sites known to need more than a split are listed in `presets.txt`, so they
work on the first try. No method makes a connection wait. Split adds about
40 bytes per connection, and the decoys a few kilobytes at most.

## If a site still does not open

- **Check DNS on the Status tab.** If it says your network fakes DNS,
  click **Use Quad9** or **Use Cloudflare**. No method can help while DNS
  sends a site to the wrong address. The switch changes a Windows setting,
  so it stays after nopeDPI exits; **Use the network's DNS** undoes it.
- **Retry once or twice.** nopeDPI moves a site to a stronger method after
  two blocked attempts.
- **Reset the site** on the Sites tab if it got stuck on a method.
- **Look at the Log tab** for what happened to each connection.
- **Test without nopeDPI**: pause it and run
  `python _tools/check_connection.py example.com` to see what your network
  blocks (DNS, the connection, or the site name).

## Good to know

- Only HTTPS connections and the start of voice and video calls are
  touched. Games, VPNs and other traffic pass through unchanged.
- Browsers are pushed from QUIC (HTTP/3) to regular HTTPS, which nopeDPI
  can help. Turn this off in Settings if a site misbehaves.
- Only one copy runs at a time. Starting `nopeDPI.exe` again shows the
  running copy's window.
- **Start with Windows** adds a Task Scheduler task named `nopeDPI`, so it
  starts in the background without the permission prompt.
- Settings are stored in `HKCU\Software\nopeDPI`. `learned.txt` and
  `presets.txt` sit next to the program and hold `site method` lines, such
  as `example.com ttl`. Delete a line from `learned.txt` to start that site
  over.

## Check your download

Releases are built and published only by this repository's GitHub Actions
workflow, from a tagged commit, and each zip carries signed build
provenance. With the [GitHub CLI](https://cli.github.com) installed, check
that a zip came from that workflow:

```powershell
gh attestation verify nopeDPI-v1.0.0-win64.zip --repo icauro/nopeDPI
```

Without it, compare the zip's hash with `SHA256SUMS.txt` on the release
page:

```powershell
Get-FileHash nopeDPI-v1.0.0-win64.zip
```

The build is reproducible: with the toolchain listed in the zip's
`toolchain.txt`, [building it yourself](#build-it-yourself) from the same
commit gives byte-identical `nopeDPI.exe` and `nopeDPI-console.exe`.
`WinDivert64.sys` is the driver signed by WinDivert's author, unchanged.

## Console version

`nopeDPI-console.exe` does the same in a terminal and prints every
connection. Run it from an administrator terminal:

```powershell
.\nopeDPI-console.exe run
```

Press Ctrl+C to stop and see a summary. Run `nopeDPI-console.exe --help` for
all options, including:

| Option | Effect |
| --- | --- |
| `--method=NAME` | Use one method for every site: `split`, `ttl`, `fake`, `disorder` or `record` |
| `--allow-quic` | Leave QUIC alone |
| `--no-udp-decoys` | Do not help voice and video calls |
| `--fix-dns`, `--fix-dns=cloudflare` | Switch to encrypted Quad9 or Cloudflare DNS |
| `--restore-dns` | Go back to the network's DNS |

## Build it yourself

You need:

- [LLVM](https://github.com/llvm/llvm-project/releases), installed in
  `C:\Program Files\LLVM`
- CMake 3.21 or later, and Ninja
- Visual Studio 2022 or its Build Tools, with the Desktop development with
  C++ workload
- [WinDivert 2.2.2-A](https://github.com/basil00/WinDivert/releases/tag/v2.2.2),
  extracted to `.builds/dependencies/` (or pass `-DWINDIVERT_ROOT=<folder>`
  to the first command). The zip's SHA-256 is
  `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`.

```powershell
cmake --preset clang
```

```powershell
cmake --build --preset clang
```

```powershell
ctest --preset clang
```

Everything lands in `.builds/clang/`, with WinDivert's files beside the
programs. WinDivert is a separate project under its
[own license](https://github.com/basil00/WinDivert/blob/v2.2.2/LICENSE).

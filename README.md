# LanDrop

*Version 1.1.1*

**AirDrop-style file transfer over your local WiFi / LAN** — between Windows, macOS and Linux, plus
iPhone / iPad / Android phones through their web browser.

- **Zero cloud.** Files go straight from one device to the other on your local network. Nothing is uploaded anywhere.
- **No file-size limits** (beyond your disk space) — files are streamed in chunks directly between devices.
- **Big folders are fine.** Thousands of small files (a phone camera roll, a source tree) go as one batch: one
  progress bar with count, bytes, speed and ETA, 3 files in flight at a time, automatic retries, one Cancel for
  the whole batch (up to 50,000 files per transfer).
- **SHA-256 verification.** The sender hashes each file, the receiver hashes it while writing, and any mismatch is rejected and deleted.
- **Accept / Decline handshake.** Incoming files always ask the receiver first.
- **Duplicate-filename safety.** An existing file is never overwritten — you get `photo (1).jpg`, `photo (2).jpg`, …
- **Live *Connected & Attempted Devices* panel.** Shows every device that is connected or has tried to connect, with its name, IP address and whether it is sending or receiving (badges: Connected / Sending / Receiving / Attempted / Declined).
- **Automatic discovery.** Devices on the same network find each other over UDP; you can also type an `IP:Port` manually.
- **100% offline.** No CDNs, no web fonts, no internet services, no accounts — it works on a router with no internet at all.

### New in v1.1

- **Quick-Connect QR code** — click **QR** in the header and scan it with a phone camera to open LanDrop instantly.
- **Send to Phone** — make a private link + QR code for files or a whole folder (zipped on the fly). Expires after
  10 min / 30 min / 1 hour, optional one-time download, **Revoke** any time. The phone needs no app.
- **Quick Text / Link** — send a note, code or link to one device, all devices or a phone; Copy button + clickable links.
- **Folders** — drag folders in (or **Choose folder**); the folder structure is recreated on the other side.
- **Live MB/s + ETA**, **Cancel**, and **resume** after a Wi-Fi drop (the whole file is still SHA-256 verified).
- **Trusted devices** (auto-accept) and an optional **receive PIN** for everyone else.
- **Settings** drawer: device name, custom save folder (native folder picker in the app), **Show in Folder**,
  notifications **Mute**, **Launch at Login**, optional **local HTTPS**, partial-file cleanup.
- **Menu bar / system tray icon** for the native app (Open LanDrop, Show Quick-Connect QR, Quit LanDrop);
  closing the window keeps LanDrop receiving in the background.
- **Notifications** for incoming files, texts and finished transfers.
- Settings and the last 100 transfers are **saved** between runs (see [Settings & data](#settings--data)).

LanDrop comes in three flavours that all speak the same protocol and interoperate:

| Flavour | What it is | Needs to run |
| --- | --- | --- |
| **Native desktop app** (Windows `LanDropNative.exe`, macOS `LanDrop.app`) | Real window frame, taskbar/Dock icon, menu bar / tray icon, Launch at Login (Python + pywebview + pystray + PyInstaller) | Nothing — fully bundled |
| **Standalone Go binaries** (Windows, macOS Intel, macOS Apple Silicon, Linux) | Small single binary that opens the LanDrop UI in your default browser | Nothing |
| **Browser-based fallback** (`browser-fallback/`, same server as `python/landrop.py`) | Same UI served in your browser | Python 3.8+ (standard library only) |

Phones and guests don't need to install anything: they open the LAN address shown in the LanDrop header in their browser.

---

## Native Apps vs. Browser-Based Fallback — When to Use Each

All editions speak the same protocol, so they discover each other and transfer files interchangeably.
Every edition also serves the web page that phones use, so an iPhone/iPad/Android can send files to
**any** running LanDrop by opening `http://<computer-ip>:45846` (or the fallback port shown in the header).

| | **Native desktop app** (`LanDropNative.exe` / `LanDrop.app`) | **Browser-based fallback** (`browser-fallback/`) | Standalone Go binaries (`dist/LanDrop.exe`, `LanDrop-mac-*`, `LanDrop-linux`) |
| --- | --- | --- | --- |
| Window | Own app window, taskbar/Dock icon, no browser tab | Opens in your default browser | Opens in your default browser |
| Menu bar / tray icon, hide-on-close, native folder picker | Yes | No | No |
| QR, Send to Phone, Quick Text, folders, resume, PIN, trusted devices, HTTPS, saved settings | Yes | Yes | Yes |
| Needs installed to run | Nothing (bundled) | Python 3.8+ | Nothing |
| Best for | Daily desktop use | Phones, locked-down or shared computers, quick start from source | Computers without Python where you don't need a native window |

**Use the Native Windows/Mac Desktop Apps (`LanDropNative.exe` / `LanDrop.app`) when:**
- You use LanDrop every day on your desktop and want it to feel like a normal app.
- You want a real app window with a Dock/taskbar icon instead of a browser tab.
- You want the live **Connected & Attempted Devices** panel in its own window.
- You don't want to install Python or keep a terminal open.

**Use the Browser-Based Fallback (`browser-fallback/`) when:**
- You're on an **iPhone/iPad (Safari)** or **Android** phone: nothing to install, just open `http://<computer-ip>:45846` in Safari/Chrome on the same Wi-Fi.
- You're on a computer where you can't or don't want to install or run a native binary (work/school PC, guest machine), but Python 3 is available.
- You want a quick, **zero-dependency local web server**: `cd browser-fallback && python3 landrop.py`.
- You use **Linux or a Chromebook** (Linux desktop mode) and are happy using the browser.
- You want to read or tweak the UI: `browser-fallback/index.html` is the plain HTML/JavaScript page.

See [`browser-fallback/README.md`](browser-fallback/README.md) for details.

---

## Quick start

Clone the repo and work from its root folder:

```bash
git clone https://github.com/your-username/landrop.git
cd landrop
```

### 1. Native Windows desktop app

On Windows, with Python 3 installed (the script can install Python 3.12 with `winget` if it is missing):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build_windows_native.ps1
```

This installs `python\requirements.txt` (pywebview, pystray, Pillow, cryptography, pyinstaller) and builds **`dist\LanDropNative.exe`** — a single
file with a real window frame, taskbar icon (`assets/landrop.ico`) and no browser chrome. Copy it anywhere
(e.g. your Desktop) and double-click it. The window uses the Microsoft Edge WebView2 runtime that ships with Windows 11.

Useful flags: `--headless` / `--no-window` (server only), `--browser` (open in the browser instead),
`--minimized` (start hidden in the tray), `--port`, `--name`, `--save-dir`, `--config-dir`, `--version`.

### 2. Standalone Go binaries (no Python on any device)

Requires [Go](https://go.dev/dl/) 1.21+ **only to build**. From macOS, Linux, or Git Bash / WSL on Windows:

```bash
./scripts/build_go_all.sh
```

This cross-compiles into `dist/`:

| File | Platform |
| --- | --- |
| `dist/LanDrop.exe` | Windows (amd64) |
| `dist/LanDrop-mac-intel` | macOS Intel (amd64) |
| `dist/LanDrop-mac-arm64` | macOS Apple Silicon (arm64) |
| `dist/LanDrop-linux` | Linux (amd64) |

Or build one target by hand:

```bash
cd go
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o ../dist/LanDrop.exe .
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o ../dist/LanDrop-mac-arm64 .
```

Run the binary directly, or copy it next to the matching launcher:
`scripts/Start_Windows.bat` (Windows) or `scripts/Start_Mac.command` (Mac — picks Intel vs Apple Silicon
automatically). Both launchers also find the binaries in `../dist` when run from `scripts/`.

### 3. Native macOS .app

On the Mac itself (Intel or Apple Silicon), with Python 3 installed:

```bash
./scripts/build_mac_native.sh
# UNIVERSAL=1 ./scripts/build_mac_native.sh    # universal2 build (needs a universal2 python.org Python)
```

This creates an isolated build environment, installs `python/requirements.txt` (pywebview, pystray, Pillow,
cryptography, pyinstaller), and builds
**`dist/LanDrop.app`** with the `assets/landrop.icns` icon. Drag it to `/Applications`.

### 4. Python browser fallback and phones

With Python 3.8+ (no packages needed):

```bash
python3 python/landrop.py
# options: --port 45846  --name "My Laptop"  --save-dir ~/Downloads/LanDrop  --config-dir DIR  --no-browser  --version
```

The UI opens at `http://127.0.0.1:45846`. The native edition can also run from source:

```bash
pip install -r python/requirements.txt
python3 python/landrop_native.py            # native window; add --browser or --headless if you prefer
```

**Phones / Safari / guests:** on the phone, connected to the **same WiFi**, open

```text
http://<your-lan-ip>:45846
```

(`<your-lan-ip>` is the computer's local address, for example `192.168.1.50` — it is shown in the LanDrop header.)
Easier: click **QR** in the LanDrop header and point the phone camera at it.
From the phone's browser you can send files, folders and text to the computer. To get files **onto** the phone,
use **Send to Phone** on the computer and scan the QR code it shows.

### Using it

1. Start LanDrop on each computer.
2. Drag files or folders onto the drop zone (or use **Choose files** / **Choose folder**).
3. Pick the target device. If it isn't listed, type its `IP:Port` manually. If the other computer uses a PIN,
   type it in the **Receiver PIN** box first.
4. On the receiving computer, click **Accept** or **Decline** (tick *Trust this device* to auto-accept next time).
5. Watch MB/s and time left; **Cancel** any time. Interrupted transfers resume automatically.
6. Received files are saved to `~/Downloads/LanDrop` by default — change it in **Settings** (or with `--save-dir`).
   Click **Show in Folder** on a finished transfer to reveal it.

**Send to Phone:** select files or a folder, choose an expiry (and *One-time download* if you like), click
**Create phone link** and scan the QR code. Revoke links from the list at any time.

**Quick Text / Link:** type or paste text, pick a device, *All devices* or *Phone (QR link)*, and click **Send text**.

### Ports

| Port | Protocol | Purpose |
| --- | --- | --- |
| `45845` | UDP | Device discovery broadcasts |
| `45846` | TCP | Web UI and file transfers. If it is busy, LanDrop automatically uses `45847`, `45848`, … and announces the real port to other devices. |

---

## Firewall, Gatekeeper, SmartScreen and security notes

- **Trusted networks only.** LanDrop is designed for a home or office LAN you trust. Anyone on the same network can see
  your device and offer files, but **nothing is saved until you press Accept**. Don't expose ports `45845`/`45846`
  to the internet or run LanDrop on untrusted public WiFi.
- **Encryption is optional.** Traffic stays on your LAN. By default it is plain HTTP; turn on **Settings → Local HTTPS**
  to encrypt transfers with a self-signed certificate (peers pin its fingerprint; phones show a one-time certificate
  warning). The same port keeps answering plain HTTP so older v1.0 devices still work.
- **Receive PIN (optional).** With a PIN set, other devices and phones must enter it before they can offer files or send
  text; trusted devices skip it. Wrong attempts appear as *Attempted* in the devices panel.
- **Local-only controls.** Settings, sending, shares, Show in Folder and Cancel only work from the computer itself;
  other devices on the network get "403 Forbidden".
- **Windows Firewall:** on first launch Windows asks whether to allow LanDrop (or Python) on the network.
  Tick **Private networks** and click **Allow**. If you dismissed it, allow the app under
  *Windows Security → Firewall & network protection → Allow an app through firewall*.
- **Windows SmartScreen:** unsigned downloaded `.exe` files may show "Windows protected your PC".
  If you built or trust the file, click **More info → Run anyway**.
- **macOS Gatekeeper:** downloaded scripts/binaries are quarantined. If macOS blocks `Start_Mac.command` or a binary,
  right-click it and choose **Open**. If macOS says an app "is damaged":
  `xattr -dr com.apple.quarantine <path-to-app-or-binary>`. If `Start_Mac.command` isn't executable:
  `chmod +x scripts/Start_Mac.command`.
- **macOS local network permission:** click **Allow** when macOS asks for permission to find devices on the local network
  and to accept incoming connections.
- **Integrity checks:** every LanDrop-to-LanDrop transfer is checked with SHA-256. Uploads from a phone browser carry no
  sender hash, so they are shown as "SHA-256 computed, not sender-verified" rather than verified.
- **Privacy:** the Connected & Attempted Devices list is only shown on the computer itself, not to remote phone browsers.

---

## Troubleshooting

**Other devices don't show up in the device list**
- Make sure both devices are on the **same WiFi / LAN** (not a guest network, and not one on WiFi with "client isolation" and the other on a different subnet).
- Check the firewall rules below — discovery uses UDP `45845`, transfers use TCP `45846` (or the fallback port).
- If discovery is blocked, type the other computer's address in the **Manual: IP:Port** box (e.g. `192.168.1.50:45846`).

**Windows Firewall blocked it / the private-network rule**
- On first launch Windows asks *"Do you want to allow this app to communicate on these networks?"*. Tick **Private networks** and click **Allow**. Public networks should stay unticked.
- If you clicked **Cancel**, fix it in *Windows Security → Firewall & network protection → Allow an app through firewall → Change settings*, find `LanDropNative.exe` / `LanDrop.exe` (or Python), tick it and tick **Private**.
- Make sure your WiFi is set to a **Private** network profile: *Settings → Network & internet → Wi-Fi → (your network) → Network profile type → Private*.

**Windows SmartScreen: "Windows protected your PC"**
- The exe is not code-signed, so SmartScreen may warn on downloaded copies. If you built it yourself or trust the download, click **More info → Run anyway**.
- Verify the download against the `SHA256SUMS.txt` published with the release if one is provided.

**macOS Gatekeeper: "cannot be opened because it is from an unidentified developer" / "is damaged"**
- Right-click (Control-click) `Start_Mac.command`, the binary, or `LanDrop.app` and choose **Open**, then confirm **Open**.
- If macOS says the file "is damaged" or "can't be opened", clear the download quarantine flag in Terminal:
  ```bash
  xattr -dr com.apple.quarantine ./Start_Mac.command ./LanDrop-mac-intel ./LanDrop-mac-arm64
  xattr -dr com.apple.quarantine /Applications/LanDrop.app
  ```
- If double-clicking does nothing, make it executable: `chmod +x Start_Mac.command LanDrop-mac-*`.
- If macOS asks to allow incoming connections or local-network access, click **Allow**.

**Port 45846 is busy / LanDrop is using 45847 (or higher)**
- If `45846` is already taken (for example another LanDrop edition is running), LanDrop automatically moves to `45847`, then `45848`, and so on, and announces its real port to other devices over UDP, so they still find it.
- The UI shows a note when it is using a fallback port, and the address in the header always shows the **actual** port.
- Phones must use the exact address shown in the header. A Home Screen shortcut saved for `:45846` won't reach an instance on `:45847`. Either close the other LanDrop and restart this one so it can take `45846` again, or re-save the shortcut with the new port.
- To force a port: `--port 45850` (Python/native) or `-port 45850` (Go).

**Phone / Safari can't open LanDrop**
- The phone must be on the **same WiFi** as the computer (turn off cellular-only mode / VPN on the phone, and don't use the guest WiFi).
- Use the full address from the LanDrop header, including the port, e.g. `http://192.168.1.50:45846` — note `http://`,
  not `https://` (unless you turned on Local HTTPS; then the header and QR code show the `https://` address). The QR code
  always contains the right address.
- Check that the computer's firewall allows LanDrop (see above) and that LanDrop is still running.
- Find the computer's LAN IP with `ipconfig` (Windows) or `ipconfig getifaddr en0` (Mac) if the header doesn't show it.

**Received files — where are they?**
- They are saved to `~/Downloads/LanDrop` unless you chose another folder in **Settings** or started LanDrop with
  `--save-dir` / `-save-dir`. Unfinished downloads are hidden `.landrop-*.part` files; they are removed after 24 hours
  or with **Settings → Clean up partial files now**.

**No menu bar / tray icon**
- The native app needs `pystray` and `Pillow` (installed by the build scripts). Without them it still works, it just
  can't hide to the tray. On Linux, some desktops need an AppIndicator extension to show tray icons.

---

## Settings & data

LanDrop saves its settings (device name, save folder, trusted devices, PIN, toggles) and the last 100 transfers in
`config.json`:

| OS | Folder |
| --- | --- |
| Windows | `%APPDATA%\LanDrop` |
| macOS | `~/Library/Application Support/LanDrop` |
| Linux | `~/.config/landrop` (or `$XDG_CONFIG_HOME/landrop`) |

Override it with the `LANDROP_CONFIG_DIR` environment variable or `--config-dir` / `-config-dir`. The Local HTTPS
certificate lives in the `tls/` sub-folder. `--name` and `--save-dir` flags override the saved values for that run.
**Launch at Login** writes `~/Library/LaunchAgents/io.github.landrop.app.plist` (macOS), the `LanDrop` value under
`HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (Windows) or `~/.config/autostart/landrop.desktop` (Linux),
and removes it again when you switch it off.

---

## Project layout

```text
landrop/
├── README.md
├── LICENSE                        MIT
├── assets/
│   ├── landrop.ico                Windows icon
│   ├── landrop.icns               macOS icon
│   └── landrop.png                512x512 icon
├── python/
│   ├── landrop.py                 core server + browser UI (standard library only)
│   ├── landrop_native.py          core + native pywebview window (generated by tools/build_native.py)
│   ├── requirements.txt           pywebview, pystray, Pillow, cryptography, pyinstaller (native app only)
│   └── tools/
│       ├── build_native.py        syncs go/index.html into landrop.py and regenerates landrop_native.py
│       ├── native_tail.py         native-window code appended by build_native.py
│       └── make_icon.py           regenerates the icons in assets/ (needs Pillow)
├── go/
│   ├── go.mod
│   ├── main.go, node.go, server.go, outgoing.go, devices.go, util.go, reuse_*.go
│   ├── config.go, features.go, shares.go, tlsutil.go, hide_*.go   (v1.1: settings, shares, HTTPS, …)
│   └── index.html                 shared web UI (also embedded into the Python editions)
├── scripts/
│   ├── build_windows_native.ps1   -> dist/LanDropNative.exe
│   ├── build_mac_native.sh        -> dist/LanDrop.app
│   ├── build_go_all.sh            -> dist/LanDrop.exe, LanDrop-mac-intel, LanDrop-mac-arm64, LanDrop-linux
│   ├── package_release.sh         -> every release asset (binaries, Mac bundle, browser-fallback zip, SHA256SUMS)
│   ├── Start_Windows.bat          launcher for the standalone Windows build
│   └── Start_Mac.command          launcher for the standalone Mac builds
├── browser-fallback/              browser-based fallback (self-contained, runs in any browser)
│   ├── landrop.py                 zero-dependency local server: python3 landrop.py
│   ├── index.html                 the HTML/JavaScript UI (served when next to landrop.py)
│   ├── Start_Browser_Windows.bat  double-click launcher (Windows, needs Python 3)
│   ├── Start_Browser_Mac.command  double-click launcher (macOS, needs Python 3)
│   └── README.md                  how to run it + connect from iPhone/iPad Safari
├── tests/
│   └── test_landrop.py            automated end-to-end tests (Linux)
└── CHANGELOG.md
```

### Development

```bash
# After editing go/index.html or python/landrop.py, regenerate the embedded UI and landrop_native.py:
python3 python/tools/build_native.py

# Run the test suite (builds the Go binary from go/ itself; Linux). Optional: Node.js runs the in-page QR
# generator, "pip install zxing-cpp Pillow" decodes its QR codes, OLD_BIN=<v1.0.0 Linux build> adds v1.0 compat tests.
python3 tests/test_landrop.py

# Build all release assets into dist/release/:
./scripts/package_release.sh
```

## License

[MIT](LICENSE) © 2026 LanDrop Contributors

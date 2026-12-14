# LanDrop — Browser-Based Fallback

*Version 1.1.1*

The original browser-based LanDrop: a tiny **zero-dependency Python 3 local web server** that serves the
LanDrop HTML/JavaScript page in your normal web browser. It speaks the same protocol as the native desktop
apps and the standalone Go builds, so all of them find each other and transfer files.

- Needs only **Python 3.8+** (standard library only — nothing to `pip install`).
- Works on Windows, macOS and Linux.
- **Phones and tablets need nothing installed**: open the address shown in the LanDrop header in
  iPhone/iPad **Safari**, Android **Chrome**, or any browser on the same Wi-Fi.
- Same features as the other editions (v1.1): UDP peer discovery, Accept/Decline, chunked streaming with
  SHA-256 verification, duplicate-filename safety, the Connected & Attempted Devices panel, Quick-Connect QR,
  Send to Phone links, Quick Text / Link, folders, live MB/s + ETA, Cancel + resume, trusted devices, optional PIN,
  custom save folder, optional local HTTPS and saved settings/history.
- 100% offline: no CDNs or internet services. Only the native desktop app adds a tray icon and native folder picker.

## Files

| File | Purpose |
| --- | --- |
| `landrop.py` | The local server (single file, Python 3 standard library only) |
| `index.html` | The HTML/JavaScript UI. Served when it sits next to `landrop.py`; an identical copy is embedded in `landrop.py`, so `landrop.py` also works on its own |
| `Start_Browser_Windows.bat` | Double-click launcher for Windows |
| `Start_Browser_Mac.command` | Double-click launcher for macOS (also works on Linux from a terminal) |
| `README.md` | This file |

## Run it

From this folder:

```bash
python3 landrop.py
```

or double-click `Start_Browser_Windows.bat` (Windows) / `Start_Browser_Mac.command` (macOS).
If macOS refuses to open the `.command` file, right-click it → **Open**, or run `chmod +x Start_Browser_Mac.command`.

Your default browser opens `http://127.0.0.1:45846`. The terminal prints the address to use from phones.
Stop it with **Ctrl+C** (or close the terminal window).

Options:

```text
python3 landrop.py [--port 45846] [--name "My PC"] [--os Windows] [--save-dir ~/Downloads/LanDrop] [--config-dir DIR] [--no-browser] [--version]
```

**Ports:** discovery uses UDP `45845`; the web page and transfers use TCP `45846`. If `45846` is busy
(for example another LanDrop is already running), it automatically uses `45847`, `45848`, … and announces
the real port to other devices.

## Connect from iPhone / iPad (Safari) or any browser

1. Start LanDrop on the computer.
2. Make sure the phone/tablet is on the **same Wi-Fi** as the computer (not a guest network, VPN off).
3. Easiest: click **QR** in the page header on the computer and scan it with the phone camera. Or read the
   **"Phone / browser drop"** address printed in the terminal and shown in the page header,
   for example `http://192.168.1.50:45846` (use the port actually shown).
4. Open that address in Safari/Chrome. Choose files, tap **Send selected files to …**.
5. On the computer, click **Accept** in the popup. Files are saved to `~/Downloads/LanDrop`.

Tip for iPhone/iPad: in Safari use **Share → Add to Home Screen** to get a shortcut. If LanDrop later
starts on a fallback port (e.g. `45847`), re-save the shortcut with the new port.

A phone browser opened this way sends files, folders and text **to** the computer (if the computer has a PIN,
the phone asks for it). To move files **from** the computer **to** the phone, select them on the computer, click
**Create phone link** in the *Send to Phone* card and scan the QR code — the phone downloads them directly
(folders arrive as a .zip). Links expire automatically and can be revoked.

## Send between computers

Both computers run LanDrop (any edition) on the same network. The other computer appears automatically
within a few seconds. Drop files and click its icon; the receiver clicks **Accept** or **Decline**.
If it doesn't appear, type its `IP:Port` into the **Manual: IP:Port** box.

## Firewall

- **Windows:** if Windows Firewall asks, tick **Private networks** and click **Allow**.
- **macOS:** if macOS asks about incoming connections, click **Allow**.

Use LanDrop only on networks you trust: anyone on the same network can *offer* files, but nothing is
saved unless you accept (or you trusted that device). For extra protection set a **PIN** and/or turn on
**Local HTTPS** in Settings. Settings and history are saved in `config.json` (see the main README).

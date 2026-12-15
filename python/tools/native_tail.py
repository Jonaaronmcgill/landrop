

# --------------------------------------------------------------------------- #
# Native desktop window (pywebview) -- LanDrop Native edition
#   + system tray / menu bar (pystray + Pillow, optional), minimize-to-tray,
#     native folder picker for the save folder, launch at login (--minimized)
# --------------------------------------------------------------------------- #

def resource_path(name):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    for cand in (os.path.join(base, name), os.path.join(base, "assets", name),
                 os.path.join(os.path.dirname(base), "assets", name)):
        if os.path.exists(cand):
            return cand
    return os.path.join(base, name)


def tray_image():
    """The LanDrop icon for the tray / menu bar (bundled PNG, else drawn with Pillow)."""
    from PIL import Image, ImageDraw
    p = resource_path("landrop.png")
    if os.path.exists(p):
        try:
            return Image.open(p).convert("RGBA").resize((64, 64))
        except Exception:
            pass
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((2, 2, 62, 62), radius=14, fill=(79, 140, 255, 255))
    d.polygon([(14, 24), (40, 24), (40, 16), (52, 28), (40, 40), (40, 32), (14, 32)], fill="white")
    d.polygon([(50, 40), (24, 40), (24, 32), (12, 44), (24, 56), (24, 48), (50, 48)], fill=(220, 230, 255, 255))
    return img


def start_tray(holder, node, on_quit):
    """Start the tray icon / menu bar item. Returns the pystray Icon, or None (graceful fallback)."""
    if os.environ.get("LANDROP_NO_TRAY"):
        return None
    try:
        import pystray
        img = tray_image()
    except Exception as e:  # pragma: no cover - depends on the user's machine
        print("[LanDrop] System tray / menu bar not available (%s). Install it with: pip install pystray Pillow" % e)
        return None

    def show(icon=None, item=None):
        w = holder.get("window")
        if w is not None:
            try:
                w.show()
                w.restore()
            except Exception:
                pass

    def show_qr(icon=None, item=None):
        show()
        w = holder.get("window")
        if w is not None:
            try:
                w.evaluate_js("window.LanDrop && window.LanDrop.showQR()")
            except Exception:
                pass

    menu = pystray.Menu(pystray.MenuItem("Open LanDrop", show, default=True),
                        pystray.MenuItem("Show Quick-Connect QR", show_qr),
                        pystray.Menu.SEPARATOR,
                        pystray.MenuItem("Quit LanDrop", lambda icon, item: on_quit()))
    icon = pystray.Icon("LanDrop", img, "LanDrop", menu)
    try:
        if sys.platform == "darwin":
            icon.run_detached()          # shares the Cocoa main loop that pywebview runs
        else:
            threading.Thread(target=icon.run, name="landrop-tray", daemon=True).start()
    except Exception as e:  # pragma: no cover
        print("[LanDrop] Could not start the tray icon (%s)." % e)
        return None
    return icon


def native_main(argv=None):
    global EDITION, AUTOSTART_ARGS, NOTIFY_HOOK
    EDITION = "native"
    AUTOSTART_ARGS = ["--minimized"]
    ensure_stdio()
    ap = argparse.ArgumentParser(
        description="LanDrop Native - AirDrop-style LAN file transfer in a real desktop window")
    add_common_args(ap)
    ap.add_argument("--headless", "--no-window", dest="headless", action="store_true",
                    help="run only the server + discovery (no window); for servers and automated tests")
    ap.add_argument("--browser", action="store_true",
                    help="open in your default browser instead of a native window (fallback)")
    ap.add_argument("--minimized", action="store_true",
                    help="start hidden in the system tray / menu bar (used by Launch at Login)")
    args = ap.parse_args(argv)

    cdir = os.path.abspath(os.path.expanduser(args.config_dir)) if args.config_dir else config_dir()
    if not acquire_single_instance(cdir):
        msg = already_running_message(cdir)
        print("[LanDrop] " + msg)
        if sys.platform.startswith("win") and not (args.headless or args.browser):
            try:
                import ctypes
                ctypes.windll.user32.MessageBoxW(0, msg, "LanDrop", 0x40)
            except Exception:
                pass
        return 1
    try:
        srv = LanDropServer(args.port, args.name, args.os_name, args.save_dir, args.config_dir).start()
    except OSError as e:
        print("[LanDrop] Could not start: %s" % e)
        return 1
    node = srv.node
    print(srv.banner())
    sys.stdout.flush()

    stop_flag = threading.Event()

    def on_signal(signum, frame):
        stop_flag.set()

    for sig in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, sig):
            try:
                signal.signal(getattr(signal, sig), on_signal)
            except (ValueError, OSError):
                pass

    if args.headless or args.browser:
        if args.browser:
            webbrowser.open(srv.local_url)
        print("[LanDrop] %s mode - Ctrl+C / SIGTERM to quit." % ("Headless" if args.headless else "Browser"))
        sys.stdout.flush()
        try:
            while not stop_flag.is_set():
                time.sleep(0.2)
        finally:
            srv.stop()
            print("[LanDrop] Server and UDP broadcaster stopped.")
            sys.stdout.flush()
        return 0

    try:
        import webview  # pywebview
    except Exception as e:  # pragma: no cover - depends on the user's machine
        print("[LanDrop] pywebview is not available (%s). Install it with: pip install pywebview\n"
              "          or run with --browser / --headless." % e)
        srv.stop()
        return 2

    holder = {}
    quitting = {"v": False}

    def quit_app():
        quitting["v"] = True
        t = holder.get("tray")
        if t is not None:
            try:
                t.stop()
            except Exception:
                pass
        w = holder.get("window")
        if w is not None:
            try:
                w.destroy()
            except Exception:
                pass

    tray = start_tray(holder, node, quit_app)
    holder["tray"] = tray
    node.tray_available = tray is not None
    if tray is not None and sys.platform.startswith("win"):
        def tray_notify(title, msg):
            try:
                tray.notify(msg, title)
                return True
            except Exception:
                return False
        NOTIFY_HOOK = tray_notify

    class Api:
        """Exposed to the page as window.pywebview.api (native folder picker)."""

        def pick_folder(self):
            w = holder.get("window")
            try:
                res = w.create_file_dialog(webview.FOLDER_DIALOG, directory=node.save_dir)
            except Exception:
                return ""
            if not res:
                return ""
            return res[0] if isinstance(res, (list, tuple)) else str(res)

    node.folder_picker = True
    kwargs = {"width": 1180, "height": 760, "min_size": (900, 620), "js_api": Api()}
    if args.minimized and tray is not None:
        kwargs["hidden"] = True
    window = webview.create_window("LanDrop", srv.local_url, **kwargs)
    holder["window"] = window

    def on_closing():
        # Close button -> hide to the tray / menu bar (setting "Minimize to Tray", default on).
        if quitting["v"] or holder.get("tray") is None or not node.settings.get("minimize_to_tray", True):
            return True
        try:
            window.hide()
        except Exception:
            return True
        if not holder.get("hint_shown"):
            holder["hint_shown"] = True
            node.notify("LanDrop is still running", "LanDrop keeps receiving files in the %s. Use Quit LanDrop there to exit."
                        % ("menu bar" if sys.platform == "darwin" else "system tray"))
        return False

    try:
        window.events.closing += on_closing
    except Exception:
        pass
    try:
        window.events.closed += srv.stop   # window closed -> stop server + UDP broadcaster
    except Exception:
        pass
    icon = resource_path("landrop.png")
    if sys.platform.startswith("win"):
        # WinForms' System.Drawing.Icon rejects PNG files (ArgumentException at startup); passing no icon makes
        # pywebview use the .ico already embedded in the .exe by PyInstaller (--icon=assets/landrop.ico).
        icon = ""
    try:
        webview.start(icon=icon if icon and os.path.exists(icon) else None)
    except TypeError:
        webview.start()
    finally:
        if holder.get("tray") is not None:
            try:
                holder["tray"].stop()
            except Exception:
                pass
        srv.stop()          # also covers the loop ending any other way (idempotent)
    return 0


if __name__ == "__main__":
    sys.exit(native_main())

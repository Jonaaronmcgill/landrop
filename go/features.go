package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

var logMu sync.Mutex

func logf(format string, a ...any) {
	logMu.Lock()
	fmt.Printf(format, a...)
	logMu.Unlock()
}

func sortTrusted(t []trustedDev) {
	sort.Slice(t, func(i, j int) bool { return t[i].ID < t[j].ID })
}

// ---- relative paths for folder transfers ------------------------------------------------

var errUnsafePath = errors.New("unsafe relative path")

// sanitizeRelPath validates a folder-relative path ("Photos/2024/a.jpg") strictly:
// rejects null bytes, absolute paths, drive letters and ".." components; backslashes become "/".
// Returns the cleaned directory components and the sanitized file name.
func sanitizeRelPath(p string) ([]string, string, error) {
	if strings.ContainsRune(p, 0) {
		return nil, "", errUnsafePath
	}
	p = strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(p, "/") || driveRe.MatchString(p) || strings.HasPrefix(p, "//") {
		return nil, "", errUnsafePath
	}
	var parts []string
	for _, c := range strings.Split(p, "/") {
		c = strings.TrimSpace(c)
		if c == "" || c == "." {
			continue
		}
		if c == ".." {
			return nil, "", errUnsafePath
		}
		parts = append(parts, sanitizeFilename(c))
	}
	if len(parts) == 0 {
		return nil, "", errUnsafePath
	}
	if len(parts) > 33 {
		return nil, "", errors.New("folder nesting too deep")
	}
	return parts[:len(parts)-1], parts[len(parts)-1], nil
}

// ---- smoothed speed / ETA ---------------------------------------------------------------

type rateMeter struct {
	lastT time.Time
	lastB int64
	ema   float64
}

func (m *rateMeter) add(total int64) {
	now := time.Now()
	if m.lastT.IsZero() || total < m.lastB {
		m.lastT, m.lastB = now, total
		return
	}
	dt := now.Sub(m.lastT).Seconds()
	if dt < 0.25 {
		return
	}
	inst := float64(total-m.lastB) / dt
	if m.ema == 0 {
		m.ema = inst
	} else {
		m.ema = 0.35*inst + 0.65*m.ema
	}
	m.lastT, m.lastB = now, total
}

func (m *rateMeter) value() float64 {
	if m.lastT.IsZero() || time.Since(m.lastT) > 3*time.Second {
		return 0
	}
	return m.ema
}

func etaFor(done, total int64, rate float64) *float64 {
	if rate <= 0 || total <= 0 || done >= total {
		return nil
	}
	e := round1(float64(total-done) / rate)
	return &e
}

func mbps(bps float64) float64 { return round2(bps / (1024 * 1024)) }

// ---- native OS notifications -------------------------------------------------------------

func (n *node) notify(title, msg string) {
	n.mu.Lock()
	muted := n.cfg.NotificationsMuted
	n.mu.Unlock()
	if muted || os.Getenv("LANDROP_NO_NOTIFY") != "" {
		return
	}
	if lp := os.Getenv("LANDROP_NOTIFY_LOG"); lp != "" {
		b, _ := json.Marshal(map[string]any{"title": title, "message": msg, "time": nowF()})
		if f, err := os.OpenFile(lp, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			f.Write(append(b, '\n'))
			f.Close()
		}
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		q := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "\\", "\\\\"), "\"", "\\\"") }
		cmd = exec.Command("osascript", "-e", fmt.Sprintf("display notification \"%s\" with title \"%s\"", q(msg), q(title)))
	case "windows":
		q := func(s string) string { return strings.ReplaceAll(s, "'", "''") }
		ps := "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; " +
			"$n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Information; " +
			"$n.Visible = $true; $n.ShowBalloonTip(5000, '" + q(title) + "', '" + q(msg) + "', 'Info'); Start-Sleep -Seconds 6; $n.Dispose()"
		cmd = exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
		hideWindow(cmd)
	default:
		if _, err := exec.LookPath("notify-send"); err != nil {
			return
		}
		cmd = exec.Command("notify-send", "-a", "LanDrop", title, msg)
	}
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}

// ---- launch at login ------------------------------------------------------------------------

// autostartTarget returns the platform and the base (home) directory to write into.
// LANDROP_AUTOSTART_DRYRUN=1 redirects every write into a sandbox folder (used by tests);
// LANDROP_AUTOSTART_PLATFORM overrides the platform there (darwin / windows / linux).
func (n *node) autostartTarget() (plat, base string, dry bool) {
	plat = runtime.GOOS
	base, _ = os.UserHomeDir()
	if os.Getenv("LANDROP_AUTOSTART_DRYRUN") != "" {
		dry = true
		base = os.Getenv("LANDROP_AUTOSTART_DIR")
		if base == "" {
			base = filepath.Join(n.cfgDir, "autostart-dryrun")
		}
		if p := os.Getenv("LANDROP_AUTOSTART_PLATFORM"); p != "" {
			plat = p
		}
	}
	return
}

func autostartCommand() []string {
	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	return []string{exe, "-no-browser"}
}

func xmlEsc(s string) string { return html.EscapeString(s) }

func winQuote(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t\"") || a == "" {
			q[i] = "\"" + strings.ReplaceAll(a, "\"", "\\\"") + "\""
		} else {
			q[i] = a
		}
	}
	return strings.Join(q, " ")
}

// setAutostart enables/disables launch at login; returns the path or registry key touched.
func (n *node) setAutostart(enable bool) (string, error) {
	plat, base, dry := n.autostartTarget()
	args := autostartCommand()
	switch plat {
	case "darwin":
		p := filepath.Join(base, "Library", "LaunchAgents", "io.github.landrop.app.plist")
		if !enable {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return p, err
			}
			return p, nil
		}
		var sb strings.Builder
		for _, a := range args {
			sb.WriteString("    <string>" + xmlEsc(a) + "</string>\n")
		}
		plist := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
			"<plist version=\"1.0\">\n<dict>\n  <key>Label</key>\n  <string>io.github.landrop.app</string>\n  <key>ProgramArguments</key>\n  <array>\n" +
			sb.String() + "  </array>\n  <key>RunAtLoad</key>\n  <true/>\n  <key>ProcessType</key>\n  <string>Interactive</string>\n</dict>\n</plist>\n"
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return p, err
		}
		return p, os.WriteFile(p, []byte(plist), 0o644)
	case "windows":
		key := "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
		if dry {
			p := filepath.Join(base, "windows-run-LanDrop.reg")
			if !enable {
				if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
					return p, err
				}
				return p, nil
			}
			os.MkdirAll(base, 0o755)
			val := strings.ReplaceAll(strings.ReplaceAll(winQuote(args), "\\", "\\\\"), "\"", "\\\"")
			reg := "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n\"LanDrop\"=\"" + val + "\"\r\n"
			return p, os.WriteFile(p, []byte(reg), 0o644)
		}
		var cmd *exec.Cmd
		if enable {
			cmd = exec.Command("reg", "add", key, "/v", "LanDrop", "/t", "REG_SZ", "/d", winQuote(args), "/f")
		} else {
			cmd = exec.Command("reg", "delete", key, "/v", "LanDrop", "/f")
		}
		hideWindow(cmd)
		out, err := cmd.CombinedOutput()
		if err != nil && enable {
			return key, fmt.Errorf("reg add failed: %v %s", err, strings.TrimSpace(string(out)))
		}
		return key + "\\LanDrop", nil
	default:
		p := filepath.Join(base, ".config", "autostart", "landrop.desktop")
		if !dry {
			if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
				p = filepath.Join(x, "autostart", "landrop.desktop")
			}
		}
		if !enable {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return p, err
			}
			return p, nil
		}
		q := make([]string, len(args))
		for i, a := range args {
			if strings.ContainsAny(a, " \t\"'\\") {
				q[i] = "\"" + strings.ReplaceAll(strings.ReplaceAll(a, "\\", "\\\\"), "\"", "\\\"") + "\""
			} else {
				q[i] = a
			}
		}
		desk := "[Desktop Entry]\nType=Application\nName=LanDrop\nComment=AirDrop-style LAN file transfer\nExec=" +
			strings.Join(q, " ") + "\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return p, err
		}
		return p, os.WriteFile(p, []byte(desk), 0o644)
	}
}

// ---- "Show in Folder" -------------------------------------------------------------------------

// resolveInSaveDir maps a saved_as value (relative to the save folder) to an absolute path and
// refuses anything that resolves outside the save folder (symlinks included).
func resolveInSaveDir(saveDir, rel string) (string, error) {
	if strings.ContainsRune(rel, 0) {
		return "", errUnsafePath
	}
	rel = strings.ReplaceAll(rel, "\\", "/")
	if strings.HasPrefix(rel, "/") || driveRe.MatchString(rel) {
		return "", errUnsafePath
	}
	for _, c := range strings.Split(rel, "/") {
		if c == ".." {
			return "", errUnsafePath
		}
	}
	root, err := filepath.EvalSymlinks(saveDir)
	if err != nil {
		return "", err
	}
	target := filepath.Join(root, filepath.FromSlash(rel))
	real, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", err
	}
	if real != root && !strings.HasPrefix(real, root+string(os.PathSeparator)) {
		return "", errUnsafePath
	}
	return real, nil
}

func revealCommand(path string, isDir bool) []string {
	switch runtime.GOOS {
	case "darwin":
		if isDir {
			return []string{"open", path}
		}
		return []string{"open", "-R", path}
	case "windows":
		if isDir {
			return []string{"explorer", path}
		}
		return []string{"explorer", "/select," + path}
	}
	if isDir {
		return []string{"xdg-open", path}
	}
	return []string{"xdg-open", filepath.Dir(path)}
}

func runDetached(args []string) bool {
	cmd := exec.Command(args[0], args[1:]...)
	if err := cmd.Start(); err != nil {
		return false
	}
	go cmd.Wait()
	return true
}

// ---- stale .part cleanup ----------------------------------------------------------------------

var partTTL = time.Duration(envFloat("LANDROP_PART_TTL_HOURS", 24) * float64(time.Hour))

// cleanupParts removes resumable .part files (and their .json sidecars) from the save folder.
// all=false only removes parts older than partTTL. Parts of uploads in progress are kept.
func (n *node) cleanupParts(all bool) int {
	n.mu.Lock()
	dir := n.saveDir
	busy := map[string]bool{}
	for _, o := range n.incoming {
		for i, f := range o.Files {
			if o.locks[i] && f.PartKey != "" {
				busy[f.PartKey] = true
			}
		}
	}
	n.mu.Unlock()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, ".landrop-") || !(strings.HasSuffix(name, ".part") || strings.HasSuffix(name, ".part.json")) {
			continue
		}
		key := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(name, ".landrop-"), ".json"), ".part")
		if busy[key] {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if all || time.Since(info.ModTime()) > partTTL {
			if os.Remove(filepath.Join(dir, name)) == nil && strings.HasSuffix(name, ".part") {
				removed++
			}
		}
	}
	return removed
}

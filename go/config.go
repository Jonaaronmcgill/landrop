package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const appVersion = "1.1.2"

type trustedDev struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// settings is persisted in config.json (same layout as the Python edition).
type settings struct {
	DeviceID           string       `json:"device_id"`
	DeviceName         string       `json:"device_name"`
	SaveDir            string       `json:"save_dir"`
	TrustedDevices     []trustedDev `json:"trusted_devices"`
	AutoAcceptTrusted  bool         `json:"auto_accept_trusted"`
	PinEnabled         bool         `json:"pin_enabled"`
	PinCode            string       `json:"pin_code"`
	NotificationsMuted bool         `json:"notifications_muted"`
	MinimizeToTray     bool         `json:"minimize_to_tray"`
	LaunchAtLogin      bool         `json:"launch_at_login"`
	HTTPSEnabled       bool         `json:"https_enabled"`
}

type configFile struct {
	Version  string         `json:"version"`
	Settings settings       `json:"settings"`
	History  []historyEntry `json:"history"`
}

func defaultSettings() settings {
	return settings{AutoAcceptTrusted: true, MinimizeToTray: true, TrustedDevices: []trustedDev{}}
}

// configDir: $LANDROP_CONFIG_DIR, else %APPDATA%LanDrop, ~/Library/Application Support/LanDrop, ~/.config/landrop.
func configDir() string {
	if v := strings.TrimSpace(os.Getenv("LANDROP_CONFIG_DIR")); v != "" {
		if a, err := absPath(v); err == nil {
			return a
		}
		return v
	}
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		if ad := os.Getenv("APPDATA"); ad != "" {
			return filepath.Join(ad, "LanDrop")
		}
		return filepath.Join(home, "AppData", "Roaming", "LanDrop")
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "LanDrop")
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "landrop")
	}
	return filepath.Join(home, ".config", "landrop")
}

func loadConfig(dir string) configFile {
	cf := configFile{Version: appVersion, Settings: defaultSettings()}
	raw, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err == nil {
		var tmp struct {
			Settings map[string]json.RawMessage `json:"settings"`
			History  []historyEntry             `json:"history"`
		}
		if json.Unmarshal(raw, &tmp) == nil {
			// Decode over the defaults so missing keys keep their default values.
			if b, e := json.Marshal(tmp.Settings); e == nil {
				json.Unmarshal(b, &cf.Settings)
			}
			cf.History = tmp.History
		}
	}
	if cf.Settings.TrustedDevices == nil {
		cf.Settings.TrustedDevices = []trustedDev{}
	}
	if cf.Settings.PinCode != "" && !pinCodeRe.MatchString(cf.Settings.PinCode) {
		cf.Settings.PinCode = "" // a hand-edited, invalid PIN is ignored
	}
	if cf.Settings.PinCode == "" {
		cf.Settings.PinEnabled = false
	}
	if len(cf.History) > 100 {
		cf.History = cf.History[:100]
	}
	return cf
}

// saveConfig writes atomically (temp file + rename).
func saveConfig(dir string, cf configFile) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	cf.Version = appVersion
	if cf.History == nil {
		cf.History = []historyEntry{}
	}
	b, err := json.MarshalIndent(cf, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(dir, "config.json")
	tmp := p + ".tmp-" + randHex(4)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// persistLocked must be called with n.mu held.
func (n *node) persistLocked() {
	s := n.cfg
	s.TrustedDevices = []trustedDev{}
	for id, name := range n.trusted {
		s.TrustedDevices = append(s.TrustedDevices, trustedDev{ID: id, Name: name})
	}
	sortTrusted(s.TrustedDevices)
	h := append([]historyEntry{}, n.history...)
	if err := saveConfig(n.cfgDir, configFile{Settings: s, History: h}); err != nil {
		logf("[LanDrop] Warning: could not save settings to %s: %v\n", n.cfgDir, err)
	}
}

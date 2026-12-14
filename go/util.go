package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func detectOS() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	case "linux":
		return "Linux"
	}
	return runtime.GOOS
}

// getLANIP returns this machine's LAN IPv4 address (UDP "connect" trick, no packets sent).
func getLANIP() string {
	if c, err := net.Dial("udp4", "8.8.8.8:80"); err == nil {
		defer c.Close()
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok && a.IP != nil && !a.IP.IsLoopback() {
			return a.IP.String()
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
					return ip4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

func nowF() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }
func round2(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

var (
	driveRe    = regexp.MustCompile(`^[A-Za-z]:`)
	badCharsRe = regexp.MustCompile(`[<>:"|?*]`)
	stageIDRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	reserved   = map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true}
)

func init() {
	for i := 1; i <= 9; i++ {
		reserved[fmt.Sprintf("COM%d", i)] = true
		reserved[fmt.Sprintf("LPT%d", i)] = true
	}
}

// splitExt mirrors Python's os.path.splitext.
func splitExt(p string) (string, string) {
	sep := strings.LastIndexAny(p, "/\\")
	dot := strings.LastIndex(p, ".")
	if dot > sep {
		for i := sep + 1; i < dot; i++ {
			if p[i] != '.' {
				return p[:dot], p[dot:]
			}
		}
	}
	return p, ""
}

// sanitizeFilename returns a safe bare filename (no directories, no traversal).
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	name = driveRe.ReplaceAllString(name, "")
	var b strings.Builder
	for _, r := range name {
		if r >= 32 && r != 127 {
			b.WriteRune(r)
		}
	}
	name = badCharsRe.ReplaceAllString(b.String(), "_")
	name = strings.TrimSpace(name)
	name = strings.TrimRight(name, ". ")
	if name == "" || name == "." || name == ".." {
		name = "file"
	}
	stem := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	if reserved[stem] {
		name = "_" + name
	}
	if len(name) > 200 {
		root, ext := splitExt(name)
		er := []rune(ext)
		if len(er) > 20 {
			er = er[:20]
		}
		ext = string(er)
		rr := []rune(root)
		for len(string(rr))+len(ext) > 200 && len(rr) > 0 {
			rr = rr[:len(rr)-1]
		}
		if len(rr) == 0 {
			rr = []rune("file")
		}
		name = string(rr) + ext
	}
	return name
}

func uniquePath(dir, filename string) string {
	base, ext := splitExt(filename)
	candidate := dir + string(os.PathSeparator) + filename
	n := 1
	for {
		if _, err := os.Lstat(candidate); err != nil {
			return candidate
		}
		candidate = fmt.Sprintf("%s%c%s (%d)%s", dir, os.PathSeparator, base, n, ext)
		n++
	}
}

func openFolder(path string) bool {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("explorer", path)
	case "darwin":
		cmd = exec.Command("open", path)
	default:
		cmd = exec.Command("xdg-open", path)
	}
	if err := cmd.Start(); err != nil {
		return false
	}
	go cmd.Wait()
	return true
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err == nil {
		go cmd.Wait()
	}
}

// parseHostPort mirrors the Python helper: "ip", "ip:port", "http://ip:port/".
func parseHostPort(text string) (string, int, bool) {
	text = strings.TrimSpace(text)
	text = strings.ReplaceAll(text, "http://", "")
	text = strings.Trim(text, "/")
	if text == "" {
		return "", 0, false
	}
	host, port := text, defaultHTTPPort
	if i := strings.LastIndex(text, ":"); i >= 0 {
		host = text[:i]
		p, err := strconv.Atoi(strings.TrimSpace(text[i+1:]))
		if err != nil {
			return "", 0, false
		}
		port = p
	}
	if host == "" || port <= 0 || port >= 65536 {
		return "", 0, false
	}
	return host, port, true
}

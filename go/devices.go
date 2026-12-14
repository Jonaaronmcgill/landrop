package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---- Connected & Attempted Devices ----------------------------------------------------------

var (
	shaRe        = regexp.MustCompile("^[0-9a-fA-F]{64}$")
	eventTTL     = time.Duration(envFloat("LANDROP_EVENT_TTL", 90) * float64(time.Second))
	throttleKBps = envFloat("LANDROP_THROTTLE_KBPS", 0) // test-only: throttle outgoing streaming
)

const maxPortTries = 200

func envFloat(name string, def float64) float64 {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

type device struct {
	Key      string
	Name     string
	IP       string
	OS       string
	Port     int
	Kind     string
	LastSeen time.Time
	evKind   string
	evDetail string
	evAt     time.Time
}

type activityPub struct {
	Direction string `json:"direction"`
	File      string `json:"file"`
	Files     int    `json:"files"`
	Bytes     int64  `json:"bytes"`
	Total     int64  `json:"total"`
	Progress  int    `json:"progress"`
	State     string `json:"state"`
}

type devicePub struct {
	Key        string        `json:"key"`
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	IP         string        `json:"ip"`
	Port       int           `json:"port"`
	OS         string        `json:"os"`
	Kind       string        `json:"kind"`
	Status     string        `json:"status"`
	Direction  string        `json:"direction"`
	Detail     string        `json:"detail"`
	Online     bool          `json:"online"`
	LastSeen   float64       `json:"last_seen"`
	SeenAgo    *float64      `json:"seen_ago"`
	EventAt    *float64      `json:"event_at"`
	Activity   *activityPub  `json:"activity"`
	Activities []activityPub `json:"activities"`
	Trusted    bool          `json:"trusted"`
}

func unixF(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }

// deviceKeyFor maps an offer's sender to a stable device key.
func deviceKeyFor(senderID, ip string) string {
	if senderID != "" && !strings.HasPrefix(senderID, "browser-") {
		return senderID
	}
	return "browser:" + ip
}

// touchDeviceLocked must be called with n.mu held.
func (n *node) touchDeviceLocked(key, name, ip, osName string, port int, kind string, online bool) *device {
	d := n.devices[key]
	if d == nil {
		d = &device{Key: key, Name: "Unknown device", OS: "Unknown", Kind: kind}
		n.devices[key] = d
	}
	if name != "" {
		d.Name = name
	}
	if ip != "" {
		d.IP = ip
	}
	if osName != "" {
		d.OS = osName
	}
	if port > 0 {
		d.Port = port
	}
	if online {
		d.LastSeen = time.Now()
	}
	return d
}

func (n *node) touchDevice(key, name, ip, osName string, port int, kind string) {
	n.mu.Lock()
	n.touchDeviceLocked(key, name, ip, osName, port, kind, true)
	n.mu.Unlock()
}

// setEventLocked / clearEventLocked must be called with n.mu held.
func (n *node) setEventLocked(key, kind, detail string) {
	if d := n.devices[key]; d != nil {
		d.evKind, d.evDetail, d.evAt = kind, detail, time.Now()
	}
}

func (n *node) clearEventLocked(key string) {
	if d := n.devices[key]; d != nil {
		d.evKind = ""
	}
}

func (n *node) setEvent(key, kind, detail string) {
	n.mu.Lock()
	n.setEventLocked(key, kind, detail)
	n.mu.Unlock()
}

func (n *node) clearEvent(key string) {
	n.mu.Lock()
	n.clearEventLocked(key)
	n.mu.Unlock()
}

func (n *node) deviceList() []devicePub {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []devicePub{}
	for key, d := range n.devices {
		var acts []activityPub
		pending := false
		for _, t := range n.outgoing {
			if t.PeerKey != key || (t.Status != "offering" && t.Status != "waiting" && t.Status != "transferring") {
				continue
			}
			var f *outFile
			for _, ff := range t.Files {
				if ff.Sent < ff.Size {
					f = ff
					break
				}
			}
			if f == nil && len(t.Files) > 0 {
				f = t.Files[len(t.Files)-1]
			}
			a := activityPub{Direction: "sending", Files: len(t.Files), Bytes: t.Sent, Total: t.Total, State: t.Status}
			if f != nil {
				a.File = f.Name
			}
			if t.Total > 0 {
				a.Progress = int(100 * t.Sent / t.Total)
			}
			acts = append(acts, a)
		}
		for _, o := range n.incoming {
			if o.DeviceKey != key {
				continue
			}
			if o.Status == "pending" {
				pending = true
			} else if o.Status == "accepted" {
				var f *fileMeta
				for _, ff := range o.Files {
					if !ff.Done {
						f = ff
						break
					}
				}
				if f == nil && len(o.Files) > 0 {
					f = o.Files[len(o.Files)-1]
				}
				a := activityPub{Direction: "receiving", Files: len(o.Files), Bytes: o.Received, Total: o.Total, State: "accepted"}
				if o.Received > 0 {
					a.State = "transferring"
				}
				if f != nil {
					a.File = f.Name
				}
				if o.Total > 0 {
					a.Progress = int(100 * o.Received / o.Total)
				}
				acts = append(acts, a)
			}
		}
		evLive := d.evKind != "" && now.Sub(d.evAt) < eventTTL
		online := !d.LastSeen.IsZero() && now.Sub(d.LastSeen) <= peerTTL
		status, direction, detail := "", "", ""
		switch {
		case len(acts) > 0:
			if acts[0].Direction == "sending" {
				status = "Sending"
			} else {
				status = "Receiving"
			}
			direction = acts[0].Direction
			for _, a := range acts {
				if a.Direction != direction {
					direction = "both"
				}
			}
		case pending:
			status, detail = "Attempted", "Waiting for you to Accept or Decline"
		case evLive:
			if d.evKind == "declined" {
				status = "Declined"
			} else {
				status = "Attempted"
			}
			detail = d.evDetail
		case online:
			status = "Connected"
		default:
			if d.LastSeen.IsZero() || now.Sub(d.LastSeen) > time.Hour {
				delete(n.devices, key)
			}
			continue
		}
		p := devicePub{Key: key, ID: key, Name: d.Name, IP: d.IP, Port: d.Port, OS: d.OS, Kind: d.Kind,
			Status: status, Direction: direction, Detail: detail, Online: online, Activities: []activityPub{}}
		if d.Kind != "peer" {
			p.ID = ""
		}
		if _, ok := n.trusted[key]; ok {
			p.Trusted = true
		}
		if !d.LastSeen.IsZero() {
			p.LastSeen = round3(unixF(d.LastSeen))
			ago := round1(now.Sub(d.LastSeen).Seconds())
			p.SeenAgo = &ago
		}
		if d.evKind != "" {
			e := round3(unixF(d.evAt))
			p.EventAt = &e
		}
		if len(acts) > 0 {
			a := acts[0]
			p.Activity = &a
			p.Activities = acts
		}
		out = append(out, p)
	}
	rank := map[string]int{"Sending": 0, "Receiving": 0, "Attempted": 1, "Declined": 2, "Connected": 3}
	sort.Slice(out, func(i, j int) bool {
		if rank[out[i].Status] != rank[out[j].Status] {
			return rank[out[i].Status] < rank[out[j].Status]
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func round3(f float64) float64 { return float64(int64(f*1000+0.5)) / 1000 }

// guessDevice gives phones / browsers a friendly name from their User-Agent.
func guessDevice(ua string) string {
	switch {
	case strings.Contains(ua, "iPhone"):
		return "iPhone (browser)"
	case strings.Contains(ua, "iPad"):
		return "iPad (browser)"
	case strings.Contains(ua, "Android"):
		return "Android device (browser)"
	case strings.Contains(ua, "Macintosh"):
		return "Mac (browser)"
	case strings.Contains(ua, "Windows"):
		return "Windows PC (browser)"
	case strings.Contains(ua, "Linux"), strings.Contains(ua, "X11"):
		return "Linux (browser)"
	}
	return "Browser device"
}

// ---- SHA-256 ------------------------------------------------------------------------------

type shaMismatch struct{ Expected, Actual string }

func (e *shaMismatch) Error() string {
	return "SHA-256 mismatch (sender " + e.Expected[:12] + "..., received " + e.Actual[:12] + "...)"
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verdict combines per-file verify states into verified / mismatch / unchecked.
func verdict(states []string) string {
	all := len(states) > 0
	for _, s := range states {
		if s == "mismatch" {
			return "mismatch"
		}
		if s != "verified" {
			all = false
		}
	}
	if all {
		return "verified"
	}
	return "unchecked"
}

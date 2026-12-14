package main

import (
	"archive/zip"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ---- "Send to Phone" share queue -----------------------------------------------------------

type shareFile struct {
	Abs  string
	Rel  string
	Size int64
}

type share struct {
	Token     string
	Kind      string // file | zip | text
	Name      string
	Dir       string
	Files     []shareFile
	Size      int64
	Text      string
	Created   time.Time
	Expires   time.Time
	OneTime   bool
	Downloads int
	Revoked   bool
	Used      bool
	Ended     time.Time
}

type sharePub struct {
	Token     string   `json:"token"`
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Size      int64    `json:"size"`
	Files     int      `json:"files"`
	URL       string   `json:"url"`
	Status    string   `json:"status"`
	OneTime   bool     `json:"one_time"`
	Downloads int      `json:"downloads"`
	ExpiresIn float64  `json:"expires_in"`
	Created   float64  `json:"created"`
	Preview   string   `json:"preview,omitempty"`
	Paths     []string `json:"paths"`
}

func (s *share) status(now time.Time) string {
	switch {
	case s.Revoked:
		return "revoked"
	case s.Used:
		return "used"
	case now.After(s.Expires):
		return "expired"
	}
	return "active"
}

// shareURLLocked must be called with n.mu held.
func (n *node) shareURLLocked(token string) string {
	return fmt.Sprintf("%s://%s:%d/share/%s", n.schemeLocked(), n.ip, n.port, token)
}

func (n *node) publicShareLocked(s *share, now time.Time) sharePub {
	p := sharePub{Token: s.Token, Kind: s.Kind, Name: s.Name, Size: s.Size, Files: len(s.Files), URL: n.shareURLLocked(s.Token),
		Status: s.status(now), OneTime: s.OneTime, Downloads: s.Downloads, Created: unixF(s.Created), Paths: []string{}}
	if p.Status == "active" {
		p.ExpiresIn = round1(s.Expires.Sub(now).Seconds())
	}
	if s.Kind == "text" {
		p.Preview = trunc(s.Text, 120)
	}
	for i, f := range s.Files {
		if i >= 20 {
			break
		}
		p.Paths = append(p.Paths, f.Rel)
	}
	return p
}

// endShareLocked deletes a share's files. Must be called with n.mu held.
func (n *node) endShareLocked(s *share) {
	if s.Ended.IsZero() {
		s.Ended = time.Now()
	}
	if s.Dir != "" {
		os.RemoveAll(s.Dir)
		s.Dir = ""
	}
}

// sweepShares ends expired shares and forgets finished ones after 10 minutes.
func (n *node) sweepShares() {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, s := range n.shares {
		if s.status(now) != "active" {
			n.endShareLocked(s)
			if now.Sub(s.Ended) > 10*time.Minute {
				delete(n.shares, k)
			}
		}
	}
}

// collectFiles lists the regular files below dir (recursively) with "/"-separated relative paths.
func collectFiles(dir string) ([]shareFile, error) {
	var out []shareFile
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() && !strings.HasPrefix(info.Name(), ".part-") {
			rel, e := filepath.Rel(dir, p)
			if e != nil {
				return e
			}
			out = append(out, shareFile{Abs: p, Rel: filepath.ToSlash(rel), Size: info.Size()})
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Rel < out[j].Rel })
	return out, err
}

func (h handler) handleShareCreate(w http.ResponseWriter, body map[string]any) {
	n := h.n
	mins := 30
	if v, ok := toInt(body["expiry_minutes"]); ok {
		mins = v
	}
	if mins < 1 {
		mins = 1
	}
	if mins > 1440 {
		mins = 1440
	}
	s := &share{Token: randToken(24), Created: time.Now(), OneTime: truthy(body["one_time"])}
	s.Expires = s.Created.Add(time.Duration(float64(mins) * shareMinute() * float64(time.Second)))
	if txt, ok := body["text"].(string); ok && strings.TrimSpace(txt) != "" {
		if len(txt) > 65536 {
			sendErr(w, 413, "text is limited to 64 KB")
			return
		}
		s.Kind, s.Text, s.Name, s.Size = "text", txt, "Text", int64(len(txt))
	} else {
		stageID := str(body["stage"])
		if !stageIDRe.MatchString(stageID) {
			sendErr(w, 400, "bad stage id")
			return
		}
		n.mu.Lock()
		src := filepath.Join(n.stageDir, stageID)
		dst := filepath.Join(n.stageDir, "share-"+s.Token)
		n.mu.Unlock()
		if err := os.Rename(src, dst); err != nil {
			sendErr(w, 400, "no staged files")
			return
		}
		files, err := collectFiles(dst)
		if err != nil || len(files) == 0 {
			os.RemoveAll(dst)
			sendErr(w, 400, "no staged files")
			return
		}
		s.Dir, s.Files = dst, files
		for _, f := range files {
			s.Size += f.Size
		}
		if len(files) == 1 && !strings.Contains(files[0].Rel, "/") {
			s.Kind, s.Name = "file", files[0].Rel
		} else {
			s.Kind = "zip"
			top := strings.SplitN(files[0].Rel, "/", 2)[0]
			same := strings.Contains(files[0].Rel, "/")
			for _, f := range files {
				if !strings.HasPrefix(f.Rel, top+"/") {
					same = false
				}
			}
			if same {
				s.Name = top + ".zip"
			} else {
				s.Name = fmt.Sprintf("LanDrop-%d-files.zip", len(files))
			}
		}
		if nm := sanitizeFilename(str(body["name"])); str(body["name"]) != "" && s.Kind == "zip" {
			if !strings.HasSuffix(strings.ToLower(nm), ".zip") {
				nm += ".zip"
			}
			s.Name = nm
		}
	}
	n.mu.Lock()
	n.shares[s.Token] = s
	pub := n.publicShareLocked(s, time.Now())
	n.mu.Unlock()
	logf("[LanDrop] Share created: %s (%s, expires in %d min%s)\n", s.Name, s.Kind, mins, map[bool]string{true: ", one-time", false: ""}[s.OneTime])
	sendJSON(w, 200, map[string]any{"ok": true, "share": pub, "url": pub.URL, "token": s.Token})
}

func (h handler) handleShareRevoke(w http.ResponseWriter, body map[string]any) {
	n := h.n
	n.mu.Lock()
	s := n.shares[str(body["token"])]
	if s != nil {
		s.Revoked = true
		n.endShareLocked(s)
	}
	n.mu.Unlock()
	if s == nil {
		sendErr(w, 404, "unknown share")
		return
	}
	sendJSON(w, 200, map[string]any{"ok": true, "status": "revoked"})
}

func contentDisposition(name string) string {
	ascii := strings.Map(func(r rune) rune {
		if r < 32 || r > 126 || r == '"' || r == '\\' {
			return '_'
		}
		return r
	}, name)
	return fmt.Sprintf("attachment; filename=\"%s\"; filename*=UTF-8''%s", ascii, url.PathEscape(name))
}

func fmtSize(b int64) string {
	f := float64(b)
	for _, u := range []string{"B", "KB", "MB", "GB"} {
		if f < 1024 || u == "GB" {
			if u == "B" {
				return fmt.Sprintf("%d B", b)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1024
	}
	return ""
}

const sharePageCSS = "body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0b0f17;color:#e6ecf7;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:18px;box-sizing:border-box}" +
	".c{width:min(460px,100%);background:#121826;border:1px solid #24304a;border-radius:20px;padding:24px;text-align:center}" +
	".logo{width:52px;height:52px;border-radius:14px;margin:0 auto 10px;background:linear-gradient(135deg,#4f8cff,#7c5cff);display:grid;place-items:center;font-size:26px}" +
	"h1{font-size:20px;margin:6px 0}.m{color:#8b98b3;font-size:14px;margin:4px 0 14px;word-break:break-word}" +
	"a.b,button{display:block;width:100%;box-sizing:border-box;background:#4f8cff;color:#fff;border:0;border-radius:12px;padding:15px;font-size:17px;font-weight:600;text-decoration:none;cursor:pointer;margin-top:10px}" +
	"pre{white-space:pre-wrap;word-break:break-word;text-align:left;background:#182033;border-radius:12px;padding:14px;font-size:15px;max-height:50vh;overflow:auto}" +
	"ul{text-align:left;font-size:13px;color:#8b98b3;max-height:30vh;overflow:auto;padding-left:20px}"

func sharePage(title, body string) string {
	return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>" +
		html.EscapeString(title) + " - LanDrop</title><style>" + sharePageCSS + "</style></head><body><div class=\"c\"><div class=\"logo\">&#8644;</div>" +
		body + "</div></body></html>"
}

func isLink(s string) bool {
	t := strings.TrimSpace(s)
	return (strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://")) && !strings.ContainsAny(t, " \n\t")
}

func (h handler) serveShare(w http.ResponseWriter, r *http.Request, token string, download bool) {
	n := h.n
	h.noteBrowser(r)
	now := time.Now()
	n.mu.Lock()
	s := n.shares[token]
	st := "missing"
	if s != nil {
		st = s.status(now)
	}
	if s == nil || st != "active" {
		n.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(410)
		msg := map[string]string{"missing": "This link does not exist.", "revoked": "This link was revoked.",
			"expired": "This link has expired.", "used": "This one-time link was already used."}[st]
		io.WriteString(w, sharePage("Link unavailable", "<h1>Link unavailable</h1><p class=\"m\">"+msg+"</p><p class=\"m\">Ask for a new QR code in LanDrop.</p>"))
		return
	}
	cp := *s
	isHead := r.Method == http.MethodHead
	if !isHead && (download || s.Kind == "text") {
		s.Downloads++
		if s.OneTime {
			s.Used = true
		}
	}
	n.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	if s.Kind == "text" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		link := ""
		if isLink(cp.Text) {
			u := html.EscapeString(strings.TrimSpace(cp.Text))
			link = "<a class=\"b\" href=\"" + u + "\" rel=\"noreferrer\">Open link</a>"
		}
		body := "<h1>Text from LanDrop</h1><pre id=\"t\">" + html.EscapeString(cp.Text) + "</pre>" + link +
			"<button onclick=\"var t=document.getElementById('t').textContent;if(navigator.clipboard){navigator.clipboard.writeText(t).then(function(){event.target.textContent='Copied!'})}else{var r=document.createRange();r.selectNode(document.getElementById('t'));getSelection().removeAllRanges();getSelection().addRange(r);document.execCommand('copy');event.target.textContent='Copied!'}\">Copy</button>"
		if !isHead {
			io.WriteString(w, sharePage("Text", body))
		}
		return
	}
	if !download {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		list := ""
		if cp.Kind == "zip" {
			list = "<ul>"
			for i, f := range cp.Files {
				if i >= 50 {
					list += fmt.Sprintf("<li>&hellip; and %d more</li>", len(cp.Files)-50)
					break
				}
				list += "<li>" + html.EscapeString(f.Rel) + "</li>"
			}
			list += "</ul>"
		}
		note := fmt.Sprintf("Link expires in %d min", int(cp.Expires.Sub(now).Minutes()+0.999))
		if cp.OneTime {
			note += " &middot; one-time download"
		}
		body := "<h1>" + html.EscapeString(cp.Name) + "</h1><p class=\"m\">" + fmtSize(cp.Size) + " &middot; " + fmt.Sprint(len(cp.Files)) + " file(s) from " +
			html.EscapeString(n.name) + "</p>" + list + "<a class=\"b\" href=\"/share/" + url.PathEscape(cp.Token) + "/download\">Download</a><p class=\"m\" style=\"margin-top:14px\">" + note + "</p>"
		if !isHead {
			io.WriteString(w, sharePage(cp.Name, body))
		}
		return
	}
	w.Header().Set("Content-Disposition", contentDisposition(cp.Name))
	finish := func() {
		if cp.OneTime {
			n.mu.Lock()
			n.endShareLocked(s)
			n.mu.Unlock()
		}
	}
	if cp.Kind == "file" {
		f, err := os.Open(cp.Files[0].Abs)
		if err != nil {
			sendErr(w, 410, "file is no longer available")
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprint(cp.Files[0].Size))
		if !isHead {
			io.Copy(w, f)
			finish()
		}
		logf("[LanDrop] Share downloaded: %s\n", cp.Name)
		return
	}
	// Folder / multi-file share: stream a .zip built on the fly (stored, no temp file).
	w.Header().Set("Content-Type", "application/zip")
	if isHead {
		return
	}
	zw := zip.NewWriter(w)
	for _, f := range cp.Files {
		src, err := os.Open(f.Abs)
		if err != nil {
			continue
		}
		hdr := &zip.FileHeader{Name: f.Rel, Method: zip.Store}
		if st, err := src.Stat(); err == nil {
			hdr.Modified = st.ModTime()
		}
		if dst, err := zw.CreateHeader(hdr); err == nil {
			io.Copy(dst, src)
		}
		src.Close()
	}
	zw.Close()
	finish()
	logf("[LanDrop] Share downloaded: %s\n", cp.Name)
}

// ---- quick text / link drops ------------------------------------------------------------------

type textDrop struct {
	ID        string  `json:"id"`
	Direction string  `json:"direction"`
	Peer      string  `json:"peer"`
	PeerOS    string  `json:"peer_os"`
	IP        string  `json:"ip"`
	SenderID  string  `json:"sender_id"`
	Text      string  `json:"text"`
	IsLink    bool    `json:"is_link"`
	Time      float64 `json:"time"`
	Trusted   bool    `json:"trusted"`
}

func (n *node) addTextLocked(t *textDrop) {
	t.ID = randHex(6)
	t.Time = nowF()
	t.IsLink = isLink(t.Text)
	n.texts = append([]*textDrop{t}, n.texts...)
	if len(n.texts) > 50 {
		n.texts = n.texts[:50]
	}
}

// shareMinute is the length of one "minute" of share expiry in seconds (60). Tests shorten it with
// LANDROP_SHARE_MINUTE_SECONDS so link expiry can be checked without waiting.
func shareMinute() float64 {
	if v := envFloat("LANDROP_SHARE_MINUTE_SECONDS", 60); v > 0 {
		return v
	}
	return 60
}

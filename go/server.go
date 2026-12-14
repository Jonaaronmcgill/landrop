package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type handler struct{ n *node }

var (
	offerGetRe    = regexp.MustCompile(`^/api/offer/([^/]+)$`)
	decisionRe    = regexp.MustCompile(`^/api/offer/([^/]+)/(accept|decline|cancel)$`)
	uploadRe      = regexp.MustCompile(`^/api/upload/([^/]+)(?:/(\d+))?$`)
	resumeRe      = regexp.MustCompile(`^/api/resume/([^/]+)/(\d+)$`)
	shareRe       = regexp.MustCompile(`^/share/([A-Za-z0-9_-]{8,64})(/download)?/?$`)
	pinCodeRe     = regexp.MustCompile(`^[A-Za-z0-9]{4,12}$`)
	indexMu       sync.Mutex
	errNotFound   = errors.New("not found")
	errCancelled  = errors.New("transfer cancelled")
	errOffsetBad  = errors.New("resume offset does not match the partial file")
	errPinMissing = errors.New("PIN required")
)

var features = []string{"qr", "share", "text", "folders", "resume", "cancel", "speed", "trusted", "pin", "settings", "https", "history", "notifications", "autostart"}

func sendJSON(w http.ResponseWriter, status int, v any) {
	data, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(data)
}

func sendErr(w http.ResponseWriter, status int, msg string) {
	sendJSON(w, status, map[string]any{"error": msg})
}

func closeConn(w http.ResponseWriter) { w.Header().Set("Connection", "close") }

func readJSON(r *http.Request) (map[string]any, error) { return readJSONLimit(r, maxJSON) }

func readJSONLimit(r *http.Request, limit int64) (map[string]any, error) {
	if r.ContentLength <= 0 || r.ContentLength > limit {
		return nil, errors.New("invalid JSON body length")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("invalid JSON body")
	}
	return m, nil
}

func isLocal(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	return host == "127.0.0.1" || host == "::1" || host == "::ffff:127.0.0.1"
}

// isLocalClient is isLocal plus requests that come from this computer's own LAN address.
func (h handler) isLocalClient(r *http.Request) bool {
	if isLocal(r) {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	h.n.mu.Lock()
	ip := h.n.ip
	h.n.mu.Unlock()
	return err == nil && host == ip
}

// noteBrowser registers a phone/tablet/browser that opened the page or polls state.
func (h handler) noteBrowser(r *http.Request) {
	if h.isLocalClient(r) {
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return
	}
	h.n.touchDevice("browser:"+host, guessDevice(r.Header.Get("User-Agent")), host, "Browser", 0, "browser")
}

// pinOK: the optional shared-WiFi PIN (X-LanDrop-Pin header or ?pin=) unless the sender is trusted.
func (h handler) pinOK(r *http.Request, senderID string) bool {
	n := h.n
	n.mu.Lock()
	en, code, tr := n.cfg.PinEnabled, n.cfg.PinCode, n.isTrustedLocked(senderID)
	n.mu.Unlock()
	if !en || code == "" || tr {
		return true
	}
	got := r.Header.Get("X-LanDrop-Pin")
	if got == "" {
		got = r.URL.Query().Get("pin")
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(code)) == 1
}

func sendPinRequired(w http.ResponseWriter) {
	sendJSON(w, 401, map[string]any{"error": "PIN required - enter this computer's LanDrop PIN", "pin_required": true})
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.doGet(w, r)
	case http.MethodPost:
		h.doPost(w, r)
	default:
		sendErr(w, 405, "method not allowed")
	}
}

// settingsPubLocked must be called with n.mu held.
func (n *node) settingsPubLocked() map[string]any {
	td := []trustedDev{}
	ids := []string{}
	for id, name := range n.trusted {
		td = append(td, trustedDev{ID: id, Name: name})
		ids = append(ids, id)
	}
	sortTrusted(td)
	sort.Strings(ids)
	return map[string]any{
		"device_id": n.id, "device_name": n.name, "save_dir": n.saveDir, "trusted_devices": td, "trusted": ids,
		"auto_accept_trusted": n.cfg.AutoAcceptTrusted, "pin_enabled": n.cfg.PinEnabled, "pin_code": n.cfg.PinCode,
		"notifications_muted": n.cfg.NotificationsMuted, "minimize_to_tray": n.cfg.MinimizeToTray,
		"launch_at_login": n.cfg.LaunchAtLogin, "https_enabled": n.cfg.HTTPSEnabled, "tls_fingerprint": n.tlsFP,
		"config_dir": n.cfgDir, "config_file": filepath.Join(n.cfgDir, "config.json"), "edition": "go",
		"native": false, "tray_available": false, "folder_picker": false,
	}
}

func (h handler) wantsHTTPSRedirect(r *http.Request) bool {
	n := h.n
	n.mu.Lock()
	on := n.schemeLocked() == "https"
	n.mu.Unlock()
	return on && !requestIsTLS(r.Context()) && !h.isLocalClient(r)
}

func (h handler) redirectHTTPS(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if host == "" {
		h.n.mu.Lock()
		host = fmt.Sprintf("%s:%d", h.n.ip, h.n.port)
		h.n.mu.Unlock()
	}
	http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusFound)
}

func (h handler) doGet(w http.ResponseWriter, r *http.Request) {
	n := h.n
	path := r.URL.Path
	switch path {
	case "/", "/index.html":
		if h.wantsHTTPSRedirect(r) {
			h.redirectHTTPS(w, r)
			return
		}
		h.noteBrowser(r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		io.WriteString(w, indexHTML)
		return
	case "/favicon.ico":
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(204)
		return
	case "/api/ping":
		n.mu.Lock()
		m := map[string]any{"landrop": protoVersion, "id": n.id, "name": n.name, "os": n.os, "version": appVersion,
			"scheme": n.schemeLocked(), "pin_required": n.cfg.PinEnabled && n.cfg.PinCode != "", "features": features}
		n.mu.Unlock()
		sendJSON(w, 200, m)
		return
	case "/api/settings":
		if !h.isLocalClient(r) {
			sendErr(w, 403, "settings are only available on this computer")
			return
		}
		n.mu.Lock()
		s := n.settingsPubLocked()
		n.mu.Unlock()
		sendJSON(w, 200, s)
		return
	case "/api/state":
		h.noteBrowser(r)
		local := h.isLocalClient(r)
		n.expireOffers()
		peers := n.peerList()
		n.mu.Lock()
		incoming := []offerPub{}
		for _, o := range n.incoming {
			incoming = append(incoming, publicOffer(o))
		}
		outgoing := []transferPub{}
		for _, t := range n.outgoing {
			outgoing = append(outgoing, publicTransfer(t))
		}
		history := append([]historyEntry{}, n.history...)
		trusted := []string{}
		for k := range n.trusted {
			trusted = append(trusted, k)
		}
		sort.Strings(trusted)
		scheme := n.schemeLocked()
		self := map[string]any{"id": n.id, "name": n.name, "os": n.os, "ip": n.ip, "port": n.port,
			"url": fmt.Sprintf("%s://%s:%d", scheme, n.ip, n.port), "save_dir": n.saveDir, "local": local,
			"default_port": defaultHTTPPort, "port_fallback": n.port != defaultHTTPPort,
			"requested_port": n.reqPort, "discovery_port": discoveryPort, "scheme": scheme, "https": scheme == "https",
			"tls_fp": n.tlsFP, "version": appVersion, "pin_required": n.cfg.PinEnabled && n.cfg.PinCode != "",
			"features": features, "edition": "go"}
		auto := n.cfg.AutoAcceptTrusted
		var sets map[string]any = map[string]any{}
		texts := []*textDrop{}
		shares := []sharePub{}
		if local {
			sets = n.settingsPubLocked()
			for _, t := range n.texts {
				c := *t
				texts = append(texts, &c)
			}
			now := time.Now()
			for _, s := range n.shares {
				shares = append(shares, n.publicShareLocked(s, now))
			}
		} else {
			self["save_dir"] = ""
			history = []historyEntry{}
		}
		n.mu.Unlock()
		sort.Slice(incoming, func(i, j int) bool { return incoming[i].Age > incoming[j].Age })
		sort.Slice(outgoing, func(i, j int) bool { return outgoing[i].Created > outgoing[j].Created })
		sort.Slice(shares, func(i, j int) bool { return shares[i].Created > shares[j].Created })
		devices := []devicePub{}
		if local {
			devices = n.deviceList()
		} else {
			incoming = []offerPub{}
			outgoing = []transferPub{}
		}
		sendJSON(w, 200, map[string]any{"self": self, "peers": peers, "devices": devices, "incoming": incoming,
			"outgoing": outgoing, "history": history, "auto_accept_trusted": auto, "trusted": trusted,
			"settings": sets, "texts": texts, "shares": shares})
		return
	}
	if m := shareRe.FindStringSubmatch(path); m != nil {
		if h.wantsHTTPSRedirect(r) {
			h.redirectHTTPS(w, r)
			return
		}
		h.serveShare(w, r, m[1], m[2] != "")
		return
	}
	if m := resumeRe.FindStringSubmatch(path); m != nil {
		idx, _ := strconv.Atoi(m[2])
		h.handleResumeQuery(w, m[1], idx)
		return
	}
	if m := offerGetRe.FindStringSubmatch(path); m != nil {
		n.expireOffers()
		n.mu.Lock()
		o := n.incoming[m[1]]
		var st string
		if o != nil {
			st = o.Status
		}
		n.mu.Unlock()
		if o == nil {
			sendErr(w, 404, "unknown offer")
			return
		}
		sendJSON(w, 200, map[string]any{"offer_id": m[1], "status": st})
		return
	}
	sendErr(w, 404, "not found")
}

// localOnly paths act on this computer (its files, settings and outgoing sends).
var localOnly = map[string]bool{"/api/stage": true, "/api/send": true, "/api/probe": true, "/api/settings": true,
	"/api/reveal": true, "/api/open-folder": true, "/api/cancel": true, "/api/share": true, "/api/share/revoke": true,
	"/api/text/send": true, "/api/cleanup-parts": true}

func (h handler) doPost(w http.ResponseWriter, r *http.Request) {
	n := h.n
	path := r.URL.Path
	if localOnly[path] && !h.isLocalClient(r) {
		io.Copy(io.Discard, io.LimitReader(r.Body, maxJSON))
		sendErr(w, 403, "only available on this computer")
		return
	}
	switch path {
	case "/api/offer":
		body, err := readJSONLimit(r, maxOfferJSON)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		if !h.pinOK(r, trunc(str(body["sender_id"]), 64)) {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			n.mu.Lock()
			key := deviceKeyFor(trunc(str(body["sender_id"]), 64), host)
			kind := "peer"
			if strings.HasPrefix(key, "browser:") {
				kind = "browser"
			}
			n.touchDeviceLocked(key, trunc(str(body["sender_name"]), 64), host, trunc(str(body["sender_os"]), 32), 0, kind, true)
			n.setEventLocked(key, "attempted", "Rejected: wrong or missing PIN")
			n.mu.Unlock()
			sendPinRequired(w)
			return
		}
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		o, err := n.addIncomingOffer(body, host)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		extra := ""
		if o.Auto {
			extra = " [auto-accepted]"
		}
		logf("[LanDrop] Incoming offer from %s (%s): %d file(s)%s\n", o.SenderName, o.SenderIP, len(o.Files), extra)
		sendJSON(w, 200, map[string]any{"offer_id": o.ID, "status": o.Status, "resume": true})
		return
	case "/api/text":
		body, err := readJSON(r)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		h.handleTextIncoming(w, r, body)
		return
	case "/api/stage":
		h.handleStage(w, r)
		return
	case "/api/send":
		body, err := readJSON(r)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		h.handleSend(w, body)
		return
	case "/api/probe":
		body, err := readJSON(r)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		pa, info, err := probePeer(str(body["address"]))
		if err != nil {
			sendErr(w, 502, err.Error())
			return
		}
		sendJSON(w, 200, map[string]any{"ok": true, "ip": pa.IP, "port": pa.Port, "scheme": pa.Scheme, "name": info["name"], "os": info["os"], "id": info["id"]})
		return
	case "/api/settings":
		body, err := readJSON(r)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		code, res := h.applySettings(body)
		sendJSON(w, code, res)
		return
	case "/api/reveal":
		io.Copy(io.Discard, io.LimitReader(r.Body, maxJSON))
		n.mu.Lock()
		dir := n.saveDir
		n.mu.Unlock()
		ok := openFolder(dir)
		sendJSON(w, 200, map[string]any{"ok": ok, "save_dir": dir})
		return
	case "/api/open-folder":
		body := map[string]any{}
		if r.ContentLength > 0 {
			b, err := readJSON(r)
			if err != nil {
				sendErr(w, 400, err.Error())
				return
			}
			body = b
		}
		n.mu.Lock()
		dir := n.saveDir
		n.mu.Unlock()
		target, err := resolveInSaveDir(dir, str(body["path"]))
		if err != nil {
			if errors.Is(err, errUnsafePath) {
				sendErr(w, 403, "path is outside the save folder")
			} else {
				sendErr(w, 404, "file not found in the save folder")
			}
			return
		}
		st, _ := os.Stat(target)
		cmd := revealCommand(target, st != nil && st.IsDir())
		ok := true
		if os.Getenv("LANDROP_OPEN_DRYRUN") == "" {
			ok = runDetached(cmd)
		}
		sendJSON(w, 200, map[string]any{"ok": ok, "path": target, "command": cmd})
		return
	case "/api/cleanup-parts":
		io.Copy(io.Discard, io.LimitReader(r.Body, maxJSON))
		sendJSON(w, 200, map[string]any{"ok": true, "removed": n.cleanupParts(true)})
		return
	case "/api/cancel":
		body, err := readJSON(r)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		if oid := str(body["offer_id"]); oid != "" {
			ok := n.cancelIncoming(oid, "You cancelled this transfer")
			sendJSON(w, 200, map[string]any{"ok": ok})
			return
		}
		n.mu.Lock()
		t := n.outgoing[str(body["transfer_id"])]
		if t != nil {
			t.Cancel = true
		}
		n.mu.Unlock()
		sendJSON(w, 200, map[string]any{"ok": t != nil})
		return
	case "/api/share":
		body, err := readJSON(r)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		h.handleShareCreate(w, body)
		return
	case "/api/share/revoke":
		body, err := readJSON(r)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		h.handleShareRevoke(w, body)
		return
	case "/api/text/send":
		body, err := readJSON(r)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		h.handleTextSend(w, body)
		return
	}
	if m := decisionRe.FindStringSubmatch(path); m != nil {
		if m[2] == "cancel" {
			io.Copy(io.Discard, io.LimitReader(r.Body, maxJSON))
			n.mu.Lock()
			o := n.incoming[m[1]]
			name := ""
			if o != nil {
				name = o.SenderName
			}
			n.mu.Unlock()
			if o == nil {
				sendErr(w, 404, "unknown offer")
				return
			}
			n.cancelIncoming(m[1], name+" cancelled the transfer")
			sendJSON(w, 200, map[string]any{"ok": true, "status": "cancelled"})
			return
		}
		h.handleDecision(w, r, m[1], m[2])
		return
	}
	if m := uploadRe.FindStringSubmatch(path); m != nil {
		idx := -1
		if m[2] != "" {
			idx, _ = strconv.Atoi(m[2])
		}
		h.handleUpload(w, r, m[1], idx)
		return
	}
	sendErr(w, 404, "not found")
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != "" && t != "0" && strings.ToLower(t) != "false"
	case float64:
		return t != 0
	}
	return true
}

// applySettings handles POST /api/settings (any subset of the persisted settings).
func (h handler) applySettings(body map[string]any) (int, map[string]any) {
	n := h.n
	n.mu.Lock()
	defer n.mu.Unlock()
	fail := func(code int, msg string) (int, map[string]any) {
		return code, map[string]any{"error": msg, "settings": n.settingsPubLocked()}
	}
	if v, ok := body["auto_accept_trusted"]; ok {
		n.cfg.AutoAcceptTrusted = truthy(v)
	}
	if v, ok := body["notifications_muted"]; ok {
		n.cfg.NotificationsMuted = truthy(v)
	}
	if v, ok := body["minimize_to_tray"]; ok {
		n.cfg.MinimizeToTray = truthy(v)
	}
	if v := body["untrust"]; truthy(v) {
		delete(n.trusted, str(v))
	}
	if v := body["trust"]; truthy(v) {
		id, name := str(v), ""
		if m, ok := v.(map[string]any); ok {
			id, name = str(m["id"]), str(m["name"])
		}
		if name == "" {
			if p := n.peers[id]; p != nil {
				name = p.Name
			} else if d := n.devices[id]; d != nil {
				name = d.Name
			} else {
				for _, o := range n.incoming {
					if o.SenderID == id {
						name = o.SenderName
					}
				}
			}
		}
		if id != "" {
			n.trusted[trunc(id, 64)] = trunc(name, 64)
		}
	}
	for _, k := range []string{"name", "device_name"} {
		if v := strings.TrimSpace(str(body[k])); v != "" {
			n.name = trunc(v, 64)
			n.cfg.DeviceName = n.name
		}
	}
	if v, ok := body["pin_code"]; ok {
		code := strings.TrimSpace(str(v))
		if code != "" && !pinCodeRe.MatchString(code) {
			return fail(400, "PIN must be 4-12 letters or digits")
		}
		n.cfg.PinCode = code
	}
	if v, ok := body["pin_enabled"]; ok {
		if truthy(v) && n.cfg.PinCode == "" {
			return fail(400, "set a PIN code first")
		}
		n.cfg.PinEnabled = truthy(v)
	}
	if v, ok := body["save_dir"]; ok && strings.TrimSpace(str(v)) != "" {
		if err := n.setSaveDirLocked(strings.TrimSpace(str(v))); err != nil {
			return fail(400, "cannot use that folder: "+err.Error())
		}
		n.cfg.SaveDir = n.saveDir
		n.saveFixed = false
	}
	if v, ok := body["https_enabled"]; ok {
		on := truthy(v)
		if on {
			if err := n.enableTLSLocked(); err != nil {
				n.cfg.HTTPSEnabled = false
				n.persistLocked()
				return fail(500, err.Error())
			}
		}
		n.cfg.HTTPSEnabled = on
	}
	var autostartPath string
	if v, ok := body["launch_at_login"]; ok {
		p, err := n.setAutostart(truthy(v))
		autostartPath = p
		if err != nil {
			n.persistLocked()
			return fail(500, "could not change launch at login: "+err.Error())
		}
		n.cfg.LaunchAtLogin = truthy(v)
	}
	n.persistLocked()
	s := n.settingsPubLocked()
	res := map[string]any{"ok": true, "settings": s, "auto_accept_trusted": n.cfg.AutoAcceptTrusted, "trusted": s["trusted"]}
	if autostartPath != "" {
		res["autostart_path"] = autostartPath
	}
	return 200, res
}

func (h handler) handleDecision(w http.ResponseWriter, r *http.Request, oid, action string) {
	n := h.n
	body := map[string]any{}
	if r.ContentLength > 0 {
		b, err := readJSON(r)
		if err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		body = b
	}
	n.mu.Lock()
	o := n.incoming[oid]
	if o == nil {
		n.mu.Unlock()
		sendErr(w, 404, "unknown offer")
		return
	}
	if o.Status != "pending" {
		st := o.Status
		n.mu.Unlock()
		sendJSON(w, 409, map[string]any{"error": "offer is already " + st, "status": st})
		return
	}
	if action == "accept" {
		o.Status = "accepted"
		n.clearEventLocked(o.DeviceKey)
		if truthy(body["trust"]) && o.SenderID != "" {
			n.trusted[o.SenderID] = o.SenderName
			o.Trusted = true
			n.persistLocked()
		}
	} else {
		o.Status = "declined"
		o.Finished = time.Now()
		n.setEventLocked(o.DeviceKey, "declined", "You declined this offer")
		names := []string{}
		for _, f := range o.Files {
			names = append(names, f.Name)
		}
		n.addHistory(historyEntry{Direction: "received", Peer: o.SenderName, PeerOS: o.SenderOS,
			Files: names, Status: "declined"})
	}
	status, who := o.Status, o.SenderName
	n.mu.Unlock()
	logf("[LanDrop] Offer from %s %s\n", who, status)
	sendJSON(w, 200, map[string]any{"offer_id": oid, "status": status})
}

// cancelIncoming marks an incoming offer cancelled and deletes its unfinished .part files.
func (n *node) cancelIncoming(oid, why string) bool {
	n.mu.Lock()
	o := n.incoming[oid]
	if o == nil || (o.Status != "pending" && o.Status != "accepted") {
		n.mu.Unlock()
		return o != nil
	}
	o.Status = "cancelled"
	o.Finished = time.Now()
	names := []string{}
	for i, f := range o.Files {
		names = append(names, f.Name)
		if f.PartKey != "" && !o.locks[i] && !f.Done {
			os.Remove(n.partPath(f.PartKey))
			os.Remove(n.partPath(f.PartKey) + ".json")
		}
	}
	n.setEventLocked(o.DeviceKey, "attempted", why)
	n.addHistory(historyEntry{Direction: "received", Peer: o.SenderName, PeerOS: o.SenderOS, Files: names,
		Bytes: o.Received, Status: "cancelled", Error: why})
	n.mu.Unlock()
	logf("[LanDrop] Incoming transfer from %s cancelled (%s)\n", o.SenderName, why)
	return true
}

func (n *node) partPath(key string) string {
	return filepath.Join(n.saveDir, ".landrop-"+key+".part")
}

// ---- resume + uploads (receiver) -------------------------------------------------------------

func (h handler) handleResumeQuery(w http.ResponseWriter, oid string, idx int) {
	n := h.n
	n.mu.Lock()
	defer n.mu.Unlock()
	o := n.incoming[oid]
	if o == nil {
		sendErr(w, 404, "unknown offer")
		return
	}
	if idx < 0 || idx >= len(o.Files) {
		sendErr(w, 400, "bad file index")
		return
	}
	if o.Status != "accepted" {
		sendJSON(w, 409, map[string]any{"error": "offer is " + o.Status, "status": o.Status})
		return
	}
	f := o.Files[idx]
	if o.locks[idx] {
		sendJSON(w, 409, map[string]any{"error": "upload in progress", "busy": true, "status": o.Status})
		return
	}
	if f.Done {
		sendJSON(w, 200, map[string]any{"offset": f.Size, "done": true, "resumable": f.PartKey != "", "status": o.Status})
		return
	}
	var off int64
	if f.PartKey != "" {
		if st, err := os.Stat(n.partPath(f.PartKey)); err == nil && st.Size() <= f.Size {
			off = st.Size()
		}
	}
	sendJSON(w, 200, map[string]any{"offset": off, "done": false, "resumable": f.PartKey != "", "status": o.Status})
}

func (h handler) handleUpload(w http.ResponseWriter, r *http.Request, offerID string, index int) {
	n := h.n
	n.expireOffers()
	n.mu.Lock()
	o := n.incoming[offerID]
	status, sender, trusted := "", "", false
	if o != nil {
		status, sender, trusted = o.Status, o.SenderID, o.Trusted
	}
	n.mu.Unlock()
	if o == nil {
		closeConn(w)
		sendErr(w, 404, "unknown offer")
		return
	}
	if status != "accepted" {
		closeConn(w)
		sendJSON(w, 403, map[string]any{"error": fmt.Sprintf("offer is %s; upload not allowed", status), "status": status})
		return
	}
	if !trusted && !h.pinOK(r, sender) {
		closeConn(w)
		sendPinRequired(w)
		return
	}
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		h.handleMultipart(w, r, o)
		return
	}
	length := r.ContentLength
	if length < 0 {
		closeConn(w)
		sendErr(w, 411, "Content-Length required")
		return
	}
	var offset int64
	if v := r.Header.Get("X-Resume-Offset"); v != "" {
		offset, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	} else if v := r.URL.Query().Get("offset"); v != "" {
		offset, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	}
	n.mu.Lock()
	idx := index
	if idx < 0 {
		idx = -1
		for i, f := range o.Files {
			if !f.Done && !o.locks[i] {
				idx = i
				break
			}
		}
	}
	valid := idx >= 0 && idx < len(o.Files) && !o.Files[idx].Done
	busy := valid && o.locks[idx]
	ok := valid && !busy
	if ok {
		o.locks[idx] = true
		if o.Started.IsZero() {
			o.Started = time.Now()
		}
	}
	n.mu.Unlock()
	if busy {
		closeConn(w)
		sendJSON(w, 409, map[string]any{"error": "file is already being uploaded", "busy": true})
		return
	}
	if !ok {
		closeConn(w)
		sendErr(w, 400, "bad or already-received file index")
		return
	}
	fm := o.Files[idx]
	name := fm.Name
	if hdr := r.Header.Get("X-Filename"); hdr != "" && fm.RelPath == "" {
		name = sanitizeFilename(unquote(hdr))
	}
	expected := strings.ToLower(strings.TrimSpace(r.Header.Get("X-SHA256")))
	if !shaRe.MatchString(expected) {
		expected = ""
	}
	if offset < 0 || offset > fm.Size || (offset > 0 && fm.PartKey == "") || (offset > 0 && length != fm.Size-offset) {
		n.mu.Lock()
		delete(o.locks, idx)
		n.mu.Unlock()
		closeConn(w)
		sendJSON(w, 409, map[string]any{"error": errOffsetBad.Error(), "offset": int64(0)})
		return
	}
	final, err := n.streamToDisk(o, fm, name, io.LimitReader(r.Body, length), length, expected, offset)
	n.mu.Lock()
	delete(o.locks, idx)
	if err != nil && fm.PartKey == "" {
		setReceived(o, fm, 0)
	}
	n.mu.Unlock()
	var sm *shaMismatch
	if errors.As(err, &sm) {
		n.failMismatch(o, fm, sm)
		closeConn(w)
		sendJSON(w, 422, map[string]any{"error": err.Error(), "verify": "mismatch", "sha256": sm.Actual})
		return
	}
	if errors.Is(err, errCancelled) {
		closeConn(w)
		sendJSON(w, 410, map[string]any{"error": "transfer cancelled", "status": "cancelled"})
		return
	}
	if errors.Is(err, errOffsetBad) {
		closeConn(w)
		var cur int64
		if st, e := os.Stat(n.partPath(fm.PartKey)); e == nil {
			cur = st.Size()
		}
		sendJSON(w, 409, map[string]any{"error": err.Error(), "offset": cur})
		return
	}
	if err != nil {
		closeConn(w)
		sendErr(w, 400, "upload failed: "+err.Error())
		return
	}
	n.finishIncomingIfDone(o)
	n.mu.Lock()
	sum := ""
	if fm.SHA256 != nil {
		sum = *fm.SHA256
	}
	verify := fm.Verify
	saved := ""
	if fm.SavedAs != nil {
		saved = *fm.SavedAs
	}
	n.mu.Unlock()
	_ = final
	sendJSON(w, 200, map[string]any{"ok": true, "saved_as": saved, "sha256": sum, "verify": verify, "resumed_from": offset})
}

// failMismatch rejects the whole offer after a SHA-256 mismatch and flags it in history + devices.
func (n *node) failMismatch(o *offer, fm *fileMeta, e *shaMismatch) {
	n.mu.Lock()
	fm.Verify = "mismatch"
	act := e.Actual
	fm.SHA256 = &act
	setReceived(o, fm, 0)
	o.Status = "failed"
	o.Finished = time.Now()
	names := []string{}
	for _, f := range o.Files {
		names = append(names, f.Name)
	}
	n.addHistory(historyEntry{Direction: "received", Peer: o.SenderName, PeerOS: o.SenderOS, Files: names,
		Status: "failed", Verified: "mismatch", SHA256: []string{e.Actual}, Error: e.Error()})
	n.setEventLocked(o.DeviceKey, "attempted", "SHA-256 mismatch - file rejected")
	n.mu.Unlock()
	logf("[LanDrop] REJECTED %s from %s: %s\n", fm.Name, o.SenderName, e.Error())
}

func unquote(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// setReceived sets one file's received count and keeps the offer total in step (O(1); caller holds n.mu).
func setReceived(o *offer, fm *fileMeta, v int64) {
	o.Received += v - fm.Received
	fm.Received = v
}

func sumReceived(o *offer) int64 {
	var s int64
	for _, f := range o.Files {
		s += f.Received
	}
	return s
}

func hashFile(h hash.Hash, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(h, f)
	return err
}

// streamToDisk writes src to a .part file in chunks (never the whole file in RAM), then moves it
// to a unique, non-overwriting final name (inside the file's sub-folder for folder transfers).
// Resumable uploads (peer sender + known SHA-256) use a deterministic .part that survives a
// network drop; offset > 0 appends to it. The full-file SHA-256 is always verified at the end.
func (n *node) streamToDisk(o *offer, fm *fileMeta, name string, src io.Reader, expect int64, expectedSum string, offset int64) (string, error) {
	n.mu.Lock()
	saveDir := n.saveDir
	n.mu.Unlock()
	resumable := fm.PartKey != ""
	var part string
	var out *os.File
	var err error
	h := sha256.New()
	if resumable {
		part = filepath.Join(saveDir, ".landrop-"+fm.PartKey+".part")
		if offset > 0 {
			st, e := os.Stat(part)
			if e != nil || st.Size() != offset {
				return "", errOffsetBad
			}
			if e := hashFile(h, part); e != nil {
				return "", e
			}
			out, err = os.OpenFile(part, os.O_WRONLY|os.O_APPEND, 0o644)
		} else {
			out, err = os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		}
		meta, _ := json.Marshal(map[string]any{"name": fm.Name, "path": fm.RelPath, "size": fm.Size, "sha256": fm.Expected,
			"sender_id": o.SenderID, "sender_name": o.SenderName, "updated": nowF()})
		os.WriteFile(part+".json", meta, 0o644)
	} else {
		part = filepath.Join(saveDir, ".landrop-"+randHex(6)+".part")
		out, err = os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	}
	if err != nil {
		return "", err
	}
	removePart := func() {
		os.Remove(part)
		if resumable {
			os.Remove(part + ".json")
		}
	}
	buf := make([]byte, chunkSize)
	var got int64
	fail := func(e error) (string, error) {
		out.Close()
		if !resumable || errors.Is(e, errCancelled) {
			removePart()
		}
		return "", e
	}
	n.mu.Lock()
	setReceived(o, fm, offset)
	n.mu.Unlock()
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			if _, ew := out.Write(buf[:nr]); ew != nil {
				return fail(ew)
			}
			h.Write(buf[:nr])
			got += int64(nr)
			n.mu.Lock()
			setReceived(o, fm, offset+got)
			o.rate.add(o.Received)
			cancelled := o.Status == "cancelled"
			n.mu.Unlock()
			if cancelled {
				return fail(errCancelled)
			}
		}
		if er == io.EOF {
			break
		}
		if er != nil {
			return fail(er)
		}
	}
	if expect >= 0 && got != expect {
		return fail(errors.New("connection closed during upload"))
	}
	if err := out.Close(); err != nil {
		removePart()
		return "", err
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if expectedSum == "" {
		expectedSum = fm.Expected
	}
	if expectedSum != "" && !strings.EqualFold(expectedSum, digest) {
		removePart()
		return "", &shaMismatch{Expected: strings.ToLower(expectedSum), Actual: digest}
	}
	dir := saveDir
	if len(fm.Dirs) > 0 {
		dir = filepath.Join(append([]string{saveDir}, fm.Dirs...)...)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			removePart()
			return "", err
		}
	}
	var final string
	for {
		final = uniquePath(dir, name)
		f, err := os.OpenFile(final, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			removePart()
			return "", err
		}
		f.Close()
		if err := os.Rename(part, final); err != nil {
			removePart()
			os.Remove(final)
			return "", err
		}
		break
	}
	if resumable {
		os.Remove(part + ".json")
	}
	rel, err := filepath.Rel(saveDir, final)
	if err != nil {
		rel = filepath.Base(final)
	}
	rel = filepath.ToSlash(rel)
	sum := digest
	total := offset + got
	n.mu.Lock()
	fm.Verify = "unchecked"
	if expectedSum != "" {
		fm.Verify = "verified"
	}
	fm.SavedAs = &rel
	fm.SHA256 = &sum
	setReceived(o, fm, total)
	fm.Done = true
	n.mu.Unlock()
	how := "SHA-256 computed, sender gave none"
	if expectedSum != "" {
		how = "SHA-256 verified"
	}
	if offset > 0 {
		how += fmt.Sprintf(", resumed at byte %d", offset)
	}
	logf("[LanDrop] Received %s (%d bytes) from %s [%s]\n", rel, total, o.SenderName, how)
	return final, nil
}

func (h handler) handleMultipart(w http.ResponseWriter, r *http.Request, o *offer) {
	n := h.n
	mr, err := r.MultipartReader()
	if err != nil {
		closeConn(w)
		sendErr(w, 400, "bad multipart request")
		return
	}
	saved := []string{}
	fail := func(msg string) {
		closeConn(w)
		sendErr(w, 400, "multipart upload failed: "+msg)
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			fail(err.Error())
			return
		}
		if part.FileName() == "" {
			io.Copy(io.Discard, part)
			continue
		}
		if err := h.multipartFile(o, part, &saved); err != nil {
			fail(err.Error())
			return
		}
	}
	n.finishIncomingIfDone(o)
	sendJSON(w, 200, map[string]any{"ok": true, "saved": saved})
}

func (h handler) multipartFile(o *offer, part *multipart.Part, saved *[]string) error {
	n := h.n
	fname := sanitizeFilename(unquote(part.FileName()))
	n.mu.Lock()
	idx := -1
	for i, f := range o.Files {
		if !f.Done && !o.locks[i] {
			idx = i
			break
		}
	}
	if idx >= 0 {
		o.locks[idx] = true
		if o.Started.IsZero() {
			o.Started = time.Now()
		}
	}
	n.mu.Unlock()
	if idx < 0 {
		return errors.New("more files than offered")
	}
	fm := o.Files[idx]
	if fm.RelPath != "" {
		fname = fm.Name
	}
	key := fm.PartKey
	fm.PartKey = "" // multipart uploads are never resumable
	final, err := n.streamToDisk(o, fm, fname, part, -1, "", 0)
	n.mu.Lock()
	fm.PartKey = key
	delete(o.locks, idx)
	if err != nil {
		setReceived(o, fm, 0)
	}
	n.mu.Unlock()
	var sm *shaMismatch
	if errors.As(err, &sm) {
		n.failMismatch(o, fm, sm)
	}
	if err != nil {
		return err
	}
	*saved = append(*saved, filepath.Base(final))
	return nil
}

// ---- staging (browser on this computer -> temp files -> outgoing offer / phone share) -----

func (h handler) handleStage(w http.ResponseWriter, r *http.Request) {
	n := h.n
	q := r.URL.Query()
	stageID := q.Get("stage")
	if !stageIDRe.MatchString(stageID) {
		stageID = randHex(8)
	}
	name := q.Get("name")
	if name == "" {
		name = "file"
	}
	name = sanitizeFilename(name)
	var dirs []string
	if rp := q.Get("path"); rp != "" {
		d, fname, err := sanitizeRelPath(rp)
		if err != nil {
			io.Copy(io.Discard, io.LimitReader(r.Body, maxJSON))
			closeConn(w)
			sendErr(w, 400, "rejected unsafe folder path")
			return
		}
		dirs, name = d, fname
	}
	if r.ContentLength < 0 {
		closeConn(w)
		sendErr(w, 411, "Content-Length required")
		return
	}
	n.mu.Lock()
	dir := filepath.Join(append([]string{n.stageDir, stageID}, dirs...)...)
	n.mu.Unlock()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		sendErr(w, 500, "server error: "+err.Error())
		return
	}
	tmp := dir + string(os.PathSeparator) + ".part-" + randHex(6)
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		sendErr(w, 500, "server error: "+err.Error())
		return
	}
	sh := sha256.New()
	got, err := io.Copy(out, io.TeeReader(io.LimitReader(r.Body, r.ContentLength), sh))
	out.Close()
	if err != nil || got != r.ContentLength {
		os.Remove(tmp)
		closeConn(w)
		sendErr(w, 400, "upload interrupted")
		return
	}
	var dest string
	for {
		dest = uniquePath(dir, name)
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			os.Remove(tmp)
			sendErr(w, 500, "server error: "+err.Error())
			return
		}
		f.Close()
		break
	}
	if err := os.Rename(tmp, dest); err != nil {
		sendErr(w, 500, "server error: "+err.Error())
		return
	}
	stageSum := hex.EncodeToString(sh.Sum(nil))
	n.mu.Lock()
	n.stageHashes[dest] = stageSum
	n.mu.Unlock()
	rel := strings.Join(append(append([]string{}, dirs...), filepath.Base(dest)), "/")
	sendJSON(w, 200, map[string]any{"ok": true, "stage": stageID, "name": filepath.Base(dest), "path": rel, "size": got, "sha256": stageSum})
}

// peerAddr is how to reach another LanDrop (scheme + pinned TLS fingerprint when https).
type peerAddr struct {
	IP     string
	Port   int
	Scheme string
	FP     string
}

// probePeer resolves a manual "IP:Port" / "http(s)://IP:Port" address to a LanDrop device.
func probePeer(text string) (peerAddr, map[string]any, error) {
	t := strings.TrimSpace(text)
	schemes := []string{"http", "https"}
	if strings.HasPrefix(strings.ToLower(t), "https://") {
		schemes = []string{"https"}
		t = t[8:]
	}
	ip, port, ok := parseHostPort(t)
	if !ok {
		return peerAddr{}, nil, errors.New("enter address as IP:Port")
	}
	var lastErr error
	for _, sc := range schemes {
		pa := peerAddr{IP: ip, Port: port, Scheme: sc}
		_, info, err := httpJSONP(pa, "GET", "/api/ping", nil, nil, 5*time.Second)
		if err != nil {
			lastErr = fmt.Errorf("could not reach %s:%d", ip, port)
			continue
		}
		if _, ok := info["landrop"]; !ok {
			lastErr = fmt.Errorf("%s:%d is not a LanDrop device", ip, port)
			continue
		}
		if str(info["scheme"]) == "https" && sc == "http" {
			pa.Scheme = "https"
		}
		return pa, info, nil
	}
	return peerAddr{}, nil, lastErr
}

func (h handler) handleSend(w http.ResponseWriter, body map[string]any) {
	n := h.n
	stageID := str(body["stage"])
	if !stageIDRe.MatchString(stageID) {
		sendErr(w, 400, "bad stage id")
		return
	}
	n.mu.Lock()
	dir := n.stageDir + string(os.PathSeparator) + stageID
	n.mu.Unlock()
	files, err := collectFiles(dir)
	if err != nil || len(files) == 0 {
		sendErr(w, 400, "no staged files")
		return
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.Abs)
	}
	var pa peerAddr
	var peerName, peerOS, peerKey string
	if truthy(body["peer_id"]) {
		n.mu.Lock()
		p := n.peers[str(body["peer_id"])]
		if p != nil {
			pa = peerAddr{p.IP, p.Port, p.Scheme, p.TLSFP}
			peerName, peerOS, peerKey = p.Name, p.OS, p.ID
		}
		n.mu.Unlock()
		if p == nil {
			sendErr(w, 404, "peer is no longer available")
			return
		}
	} else {
		var info map[string]any
		pa, info, err = probePeer(str(body["address"]))
		if err != nil {
			if err.Error() == "enter address as IP:Port" {
				sendErr(w, 400, err.Error())
			} else {
				sendErr(w, 502, err.Error())
			}
			return
		}
		peerName, peerOS = str(info["name"]), str(info["os"])
		if peerName == "" {
			peerName = fmt.Sprintf("%s:%d", pa.IP, pa.Port)
		}
		peerKey = str(info["id"])
		if peerKey == "" {
			peerKey = fmt.Sprintf("addr:%s:%d", pa.IP, pa.Port)
		}
		n.touchDevice(peerKey, peerName, pa.IP, peerOS, pa.Port, "peer")
	}
	tid := n.startOutgoing(pa, peerName, peerOS, paths, dir, peerKey, strings.TrimSpace(str(body["pin"])))
	sendJSON(w, 200, map[string]any{"ok": true, "transfer_id": tid})
}

// ---- quick text / links -------------------------------------------------------------------------

func (h handler) handleTextIncoming(w http.ResponseWriter, r *http.Request, body map[string]any) {
	n := h.n
	sid := trunc(str(body["sender_id"]), 64)
	text, _ := body["text"].(string)
	if strings.TrimSpace(text) == "" {
		sendErr(w, 400, "empty text")
		return
	}
	if len(text) > 65536 {
		sendErr(w, 413, "text is limited to 64 KB")
		return
	}
	if !h.pinOK(r, sid) {
		sendPinRequired(w)
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	name := trunc(str(body["sender_name"]), 64)
	if name == "" {
		name = guessDevice(r.Header.Get("User-Agent"))
	}
	osn := trunc(str(body["sender_os"]), 32)
	if osn == "" {
		osn = "Browser"
	}
	n.mu.Lock()
	key := deviceKeyFor(sid, host)
	kind := "peer"
	if strings.HasPrefix(key, "browser:") {
		kind = "browser"
	}
	n.touchDeviceLocked(key, name, host, osn, 0, kind, true)
	t := &textDrop{Direction: "received", Peer: name, PeerOS: osn, IP: host, SenderID: sid, Text: text, Trusted: n.isTrustedLocked(sid)}
	n.addTextLocked(t)
	id := t.ID
	n.mu.Unlock()
	logf("[LanDrop] Text received from %s (%d chars)\n", name, len([]rune(text)))
	preview := trunc(strings.TrimSpace(text), 80)
	go n.notify("LanDrop - text from "+name, preview)
	sendJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (h handler) handleTextSend(w http.ResponseWriter, body map[string]any) {
	n := h.n
	text, _ := body["text"].(string)
	if strings.TrimSpace(text) == "" {
		sendErr(w, 400, "empty text")
		return
	}
	if len(text) > 65536 {
		sendErr(w, 413, "text is limited to 64 KB")
		return
	}
	type target struct {
		pa   peerAddr
		name string
	}
	var targets []target
	if truthy(body["all"]) || str(body["peer_id"]) == "all" {
		for _, p := range n.peerList() {
			targets = append(targets, target{peerAddr{p.IP, p.Port, p.Scheme, p.TLSFP}, p.Name})
		}
		if len(targets) == 0 {
			sendErr(w, 404, "no LanDrop devices found")
			return
		}
	} else if pid := str(body["peer_id"]); pid != "" {
		n.mu.Lock()
		p := n.peers[pid]
		n.mu.Unlock()
		if p == nil {
			sendErr(w, 404, "peer is no longer available")
			return
		}
		targets = append(targets, target{peerAddr{p.IP, p.Port, p.Scheme, p.TLSFP}, p.Name})
	} else {
		pa, info, err := probePeer(str(body["address"]))
		if err != nil {
			sendErr(w, 502, err.Error())
			return
		}
		targets = append(targets, target{pa, str(info["name"])})
	}
	n.mu.Lock()
	payload := map[string]any{"sender_id": n.id, "sender_name": n.name, "sender_os": n.os, "text": text}
	n.mu.Unlock()
	pin := strings.TrimSpace(str(body["pin"]))
	results := []map[string]any{}
	okAll := true
	var wg sync.WaitGroup
	var rmu sync.Mutex
	for _, t := range targets {
		wg.Add(1)
		go func(t target) {
			defer wg.Done()
			hdr := map[string]string{}
			if pin != "" {
				hdr["X-LanDrop-Pin"] = pin
			}
			st, resp, err := httpJSONP(t.pa, "POST", "/api/text", payload, hdr, 8*time.Second)
			res := map[string]any{"peer": t.name, "ok": err == nil && st == 200}
			if err != nil {
				res["error"] = err.Error()
			} else if st != 200 {
				res["error"] = str(resp["error"])
				res["pin_required"] = st == 401
			}
			rmu.Lock()
			results = append(results, res)
			if res["ok"] != true {
				okAll = false
			}
			rmu.Unlock()
		}(t)
	}
	wg.Wait()
	names := []string{}
	for _, t := range targets {
		names = append(names, t.name)
	}
	n.mu.Lock()
	n.addTextLocked(&textDrop{Direction: "sent", Peer: strings.Join(names, ", "), Text: text})
	n.mu.Unlock()
	code := 200
	if !okAll && len(results) == 1 {
		code = 502
		if results[0]["pin_required"] == true {
			code = 401
		}
	}
	sendJSON(w, code, map[string]any{"ok": okAll, "results": results, "error": map[bool]string{true: "", false: "some devices did not receive the text"}[okAll]})
}

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	discoveryPort   = 45845
	defaultHTTPPort = 45846
	beaconInterval  = 2 * time.Second
	peerTTL         = 10 * time.Second
	offerTimeout    = 300 * time.Second
	chunkSize       = 256 * 1024
	maxJSON         = 1 << 20
	// An offer lists every file of a batch, so it may be bigger; 50,000 files fit comfortably.
	maxOfferJSON     = 32 << 20
	maxFilesPerOffer = 50000
	// /api/state is polled every ~800 ms: never more than this many per-file rows (counts cover the rest).
	stateFileCap   = 100 // a pending offer (the Accept dialog lists them)
	stateActiveCap = 10  // everything else: the UI only shows the first few names + the counts
	historyFileCap = 50
	protoVersion   = 1
)

type peer struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	OS       string  `json:"os"`
	IP       string  `json:"ip"`
	Port     int     `json:"port"`
	LastSeen float64 `json:"last_seen"`
	Scheme   string  `json:"scheme"`
	TLSFP    string  `json:"tls_fp,omitempty"`
	Version  string  `json:"version,omitempty"`
	Trusted  bool    `json:"trusted"`
	seen     time.Time
}

type fileMeta struct {
	Name     string
	Size     int64
	Received int64
	SavedAs  *string
	SHA256   *string
	Expected string
	Verify   string
	Done     bool
	RelPath  string   // "Folder/sub/name.ext" for folder transfers ("" = plain file)
	Dirs     []string // sanitized directory components of RelPath
	PartKey  string   // deterministic .part key for resumable uploads ("" = not resumable)
}

type offer struct {
	ID         string
	SenderID   string
	SenderName string
	SenderOS   string
	SenderIP   string
	Files      []*fileMeta
	Total      int64
	Received   int64
	Status     string
	Created    time.Time
	Started    time.Time
	Finished   time.Time
	Auto       bool
	DeviceKey  string
	Trusted    bool
	locks      map[int]bool
	rate       rateMeter
}

type outFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Sent   int64  `json:"sent"`
	SHA256 string `json:"sha256"`
	Verify string `json:"verify"`
	Path   string `json:"path,omitempty"`
}

type transfer struct {
	ID       string
	PeerKey  string
	PeerName string
	PeerOS   string
	PeerIP   string
	PeerPort int
	Status   string
	Files    []*outFile
	Total    int64
	Sent     int64
	Created  float64
	Started  time.Time
	Finished time.Time
	StageDir string
	Error    *string
	Cancel   bool
	Scheme   string
	TLSFP    string
	Pin      string
	OfferID  string
	Resumes  int
	rate     rateMeter
}

type historyEntry struct {
	Direction string   `json:"direction"`
	Peer      string   `json:"peer"`
	PeerOS    string   `json:"peer_os"`
	Files     []string `json:"files"`
	FileCount int      `json:"file_count"`
	Bytes     int64    `json:"bytes"`
	Status    string   `json:"status"`
	Seconds   float64  `json:"seconds"`
	Time      float64  `json:"time"`
	Verified  string   `json:"verified"`
	SHA256    []string `json:"sha256"`
	Error     string   `json:"error,omitempty"`
}

type node struct {
	id       string
	port     int
	reqPort  int
	name     string
	os       string
	ip       string
	saveDir  string
	stageDir string

	mu       sync.Mutex
	peers    map[string]*peer
	incoming map[string]*offer
	outgoing map[string]*transfer
	history  []historyEntry
	trusted  map[string]string // device id -> name (persisted as trusted_devices)
	running  bool

	cfgDir    string
	cfg       settings
	nameFixed bool // --name given on the command line
	saveFixed bool // --save-dir given on the command line
	texts     []*textDrop
	shares    map[string]*share
	tlsCert   *tls.Certificate
	tlsFP     string

	devices     map[string]*device
	stageHashes map[string]string
	stopCh      chan struct{}
	udpDone     chan struct{}
}

// newNode loads settings + history from cfgDir. Empty name / saveDir fall back to the saved
// settings (then hostname / ~/Downloads/LanDrop); non-empty values override them for this run.
func newNode(port int, name, osName, saveDir, cfgDir string) (*node, error) {
	cf := loadConfig(cfgDir)
	n := &node{
		port: port, reqPort: port, os: osName, ip: getLANIP(), cfgDir: cfgDir, cfg: cf.Settings,
		peers: map[string]*peer{}, incoming: map[string]*offer{}, outgoing: map[string]*transfer{},
		trusted: map[string]string{}, running: true, history: cf.History, shares: map[string]*share{},
		devices: map[string]*device{}, stageHashes: map[string]string{},
		stopCh: make(chan struct{}), udpDone: make(chan struct{}),
	}
	if n.history == nil {
		n.history = []historyEntry{}
	}
	if len(n.cfg.DeviceID) < 8 {
		n.cfg.DeviceID = randHex(16)
	}
	n.id = n.cfg.DeviceID
	for _, t := range n.cfg.TrustedDevices {
		if t.ID != "" {
			n.trusted[t.ID] = t.Name
		}
	}
	n.nameFixed = name != ""
	switch {
	case name != "":
		n.name = name
	case n.cfg.DeviceName != "":
		n.name = n.cfg.DeviceName
	default:
		n.name, _ = os.Hostname()
		if n.name == "" {
			n.name = "My Computer"
		}
	}
	n.saveFixed = saveDir != ""
	if saveDir == "" {
		saveDir = n.cfg.SaveDir
		if saveDir == "" {
			saveDir = "~" + string(os.PathSeparator) + "Downloads" + string(os.PathSeparator) + "LanDrop"
		}
	}
	if err := n.setSaveDirLocked(saveDir); err != nil {
		return nil, err
	}
	if n.cfg.HTTPSEnabled {
		if err := n.enableTLSLocked(); err != nil {
			logf("[LanDrop] Warning: %v - Local HTTPS disabled.\n", err)
			n.cfg.HTTPSEnabled = false
		}
	}
	n.persistLocked()
	return n, nil
}

// setSaveDirLocked switches the receive folder (created if needed). Must hold n.mu (or be in newNode).
func (n *node) setSaveDirLocked(dir string) error {
	abs, err := absPath(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return err
	}
	st, err := os.Stat(abs)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("%s is not a folder", abs)
	}
	n.saveDir = abs
	n.stageDir = abs + string(os.PathSeparator) + ".landrop_staging"
	return nil
}

func (n *node) schemeLocked() string {
	if n.cfg.HTTPSEnabled && n.tlsCert != nil {
		return "https"
	}
	return "http"
}

func (n *node) isTrustedLocked(id string) bool {
	if id == "" {
		return false
	}
	_, ok := n.trusted[id]
	return ok
}

// partKeyFor gives resumable uploads a deterministic .part name (same sender + file + hash).
func partKeyFor(senderID, sum, rel string, size int64) string {
	if senderID == "" || sum == "" {
		return ""
	}
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", senderID, sum, rel, size)))
	return hex.EncodeToString(h[:])[:32]
}

// ---- peers ---------------------------------------------------------------

func (n *node) peerList() []peer {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []peer{}
	for k, p := range n.peers {
		if now.Sub(p.seen) > peerTTL {
			delete(n.peers, k)
			continue
		}
		c := *p
		c.LastSeen = round1(now.Sub(p.seen).Seconds())
		c.Trusted = n.isTrustedLocked(p.ID)
		if c.Scheme == "" {
			c.Scheme = "http"
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func str(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%v", t)
	case bool:
		if t {
			return "True"
		}
		return "False"
	}
	return fmt.Sprintf("%v", v)
}

func toInt(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		return int(t), true
	case string:
		var i int
		if _, err := fmt.Sscanf(strings.TrimSpace(t), "%d", &i); err == nil {
			return i, true
		}
	}
	return 0, false
}

func (n *node) notePeer(data map[string]any, srcIP string) {
	pid := str(data["id"])
	if pid == "" || pid == n.id {
		return
	}
	if data["type"] == "bye" {
		n.mu.Lock()
		delete(n.peers, pid)
		if d := n.devices[pid]; d != nil {
			d.LastSeen = time.Time{}
		}
		n.mu.Unlock()
		return
	}
	port, ok := toInt(data["port"])
	if !ok || port <= 0 || port >= 65536 {
		return
	}
	name := str(data["name"])
	if name == "" {
		name = "Unknown"
	}
	osn := str(data["os"])
	if osn == "" {
		osn = "Unknown"
	}
	scheme := "http"
	if str(data["scheme"]) == "https" {
		scheme = "https"
	}
	fp := strings.ToLower(trunc(str(data["tls_fp"]), 64))
	n.mu.Lock()
	n.peers[pid] = &peer{ID: pid, Name: trunc(name, 64), OS: trunc(osn, 32), IP: srcIP, Port: port, seen: time.Now(),
		Scheme: scheme, TLSFP: fp, Version: trunc(str(data["v"]), 16)}
	n.touchDeviceLocked(pid, trunc(name, 64), srcIP, trunc(osn, 32), port, "peer", true)
	n.mu.Unlock()
}

// ---- offers --------------------------------------------------------------

func (n *node) addIncomingOffer(body map[string]any, srcIP string) (*offer, error) {
	files, ok := body["files"].([]any)
	if !ok || len(files) == 0 {
		return nil, fmt.Errorf("offer must list at least one file")
	}
	if len(files) > maxFilesPerOffer {
		return nil, fmt.Errorf("too many files in one transfer (%d, max %d) - send them in smaller batches", len(files), maxFilesPerOffer)
	}
	var metas []*fileMeta
	var total int64
	for _, fi := range files {
		f, ok := fi.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("bad file entry")
		}
		var size int64
		switch s := f["size"].(type) {
		case float64:
			size = int64(s)
		case string:
			if _, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &size); err != nil {
				return nil, fmt.Errorf("bad size")
			}
		case nil:
			size = 0
		default:
			return nil, fmt.Errorf("bad size")
		}
		if size < 0 {
			return nil, fmt.Errorf("bad size")
		}
		nm := "file"
		if f["name"] != nil {
			nm = str(f["name"])
		}
		exp := ""
		if sh, ok := f["sha256"].(string); ok && shaRe.MatchString(sh) {
			exp = strings.ToLower(sh)
		}
		fm := &fileMeta{Name: sanitizeFilename(nm), Size: size, Expected: exp}
		if rp, ok := f["path"].(string); ok && rp != "" {
			dirs, fname, err := sanitizeRelPath(rp)
			if err != nil {
				return nil, fmt.Errorf("rejected unsafe folder path %q", trunc(rp, 80))
			}
			fm.Dirs, fm.Name = dirs, fname
			fm.RelPath = strings.Join(append(append([]string{}, dirs...), fname), "/")
		}
		metas = append(metas, fm)
		total += size
	}
	sid := trunc(str(body["sender_id"]), 64)
	for _, fm := range metas {
		rel := fm.RelPath
		if rel == "" {
			rel = fm.Name
		}
		fm.PartKey = partKeyFor(sid, fm.Expected, rel, fm.Size)
	}
	sname := str(body["sender_name"])
	if sname == "" {
		sname = "Unknown device"
	}
	sos := str(body["sender_os"])
	if sos == "" {
		sos = "Unknown"
	}
	o := &offer{
		ID: randToken(16), SenderID: sid, SenderName: trunc(sname, 64), SenderOS: trunc(sos, 32),
		SenderIP: srcIP, Files: metas, Total: total, Status: "pending", Created: time.Now(),
		locks: map[int]bool{},
	}
	o.DeviceKey = deviceKeyFor(sid, srcIP)
	kind := "peer"
	if strings.HasPrefix(o.DeviceKey, "browser:") {
		kind = "browser"
	}
	n.mu.Lock()
	n.touchDeviceLocked(o.DeviceKey, o.SenderName, srcIP, o.SenderOS, 0, kind, true)
	o.Trusted = n.isTrustedLocked(sid)
	if n.cfg.AutoAcceptTrusted && o.Trusted {
		o.Status = "accepted"
		o.Auto = true
		n.clearEventLocked(o.DeviceKey)
	}
	n.incoming[o.ID] = o
	n.mu.Unlock()
	if o.Auto {
		n.notify("LanDrop", fmt.Sprintf("Receiving %d file(s) from %s (trusted)", len(o.Files), o.SenderName))
	} else {
		n.notify("LanDrop - incoming files", fmt.Sprintf("%s wants to send you %d file(s). Open LanDrop to Accept or Decline.", o.SenderName, len(o.Files)))
	}
	return o, nil
}

func (n *node) expireOffers() {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, o := range n.incoming {
		if o.Status == "pending" && now.Sub(o.Created) > offerTimeout {
			o.Status = "expired"
			n.setEventLocked(o.DeviceKey, "attempted", "Offer expired without a response")
		}
		switch o.Status {
		case "completed", "declined", "expired", "failed", "cancelled":
			ref := o.Finished
			if ref.IsZero() {
				ref = o.Created
			}
			if now.Sub(ref) > time.Hour {
				delete(n.incoming, k)
			}
		}
	}
}

type filePub struct {
	Name     string  `json:"name"`
	Size     int64   `json:"size"`
	Received int64   `json:"received"`
	SavedAs  *string `json:"saved_as"`
	SHA256   *string `json:"sha256"`
	Done     bool    `json:"done"`
	Verify   *string `json:"verify"`
	Path     string  `json:"path,omitempty"`
}

type offerPub struct {
	OfferID    string    `json:"offer_id"`
	SenderID   string    `json:"sender_id"`
	SenderName string    `json:"sender_name"`
	SenderOS   string    `json:"sender_os"`
	SenderIP   string    `json:"sender_ip"`
	Files      []filePub `json:"files"`
	Total      int64     `json:"total"`
	Received   int64     `json:"received"`
	Status     string    `json:"status"`
	Auto       bool      `json:"auto"`
	Speed      float64   `json:"speed"`
	SpeedMBps  float64   `json:"speed_mbps"`
	ETA        *float64  `json:"eta"`
	Age        float64   `json:"age"`
	Verified   string    `json:"verified"`
	Trusted    bool      `json:"trusted"`
	Resumable  bool      `json:"resumable"`
	FileCount  int       `json:"file_count"`
	FilesDone  int       `json:"files_done"`
	Truncated  bool      `json:"files_truncated"`
	FolderCnt  int       `json:"folder_count"`
	TopPaths   []string  `json:"top_paths"`
}

// publicOffer must be called with n.mu held.
func publicOffer(o *offer) offerPub {
	elapsed := 0.0
	if !o.Started.IsZero() {
		end := o.Finished
		if end.IsZero() {
			end = time.Now()
		}
		elapsed = end.Sub(o.Started).Seconds()
	}
	speed := 0.0
	if elapsed > 0 {
		speed = round1(float64(o.Received) / elapsed)
	}
	var eta *float64
	if o.Status == "accepted" && o.Received > 0 {
		if r := o.rate.value(); r > 0 {
			speed = round1(r)
		}
		eta = etaFor(o.Received, o.Total, speed)
	}
	resumable := false
	capRows := stateActiveCap
	if o.Status == "pending" {
		capRows = stateFileCap
	}
	fs := make([]filePub, 0, capRows)
	states := make([]string, 0, len(o.Files))
	doneN := 0
	folders := map[string]bool{}
	tops := []string{}
	topSeen := map[string]bool{}
	for i, f := range o.Files {
		if i < capRows {
			var vp *string
			if f.Verify != "" {
				v := f.Verify
				vp = &v
			}
			fs = append(fs, filePub{f.Name, f.Size, f.Received, f.SavedAs, f.SHA256, f.Done, vp, f.RelPath})
		}
		states = append(states, f.Verify)
		if f.PartKey != "" {
			resumable = true
		}
		if f.Done {
			doneN++
		}
		if i := strings.IndexByte(f.RelPath, '/'); i > 0 {
			folders[f.RelPath[:i]] = true
		}
		if f.Done && f.SavedAs != nil && len(tops) < 20 {
			t := *f.SavedAs
			if f.RelPath != "" {
				if i := strings.IndexByte(t, '/'); i > 0 {
					t = t[:i]
				}
			}
			if !topSeen[t] {
				topSeen[t] = true
				tops = append(tops, t)
			}
		}
	}
	return offerPub{o.ID, o.SenderID, o.SenderName, o.SenderOS, o.SenderIP, fs, o.Total, o.Received,
		o.Status, o.Auto, speed, mbps(speed), eta, round1(time.Since(o.Created).Seconds()), verdict(states), o.Trusted, resumable,
		len(o.Files), doneN, len(o.Files) > len(fs), len(folders), tops}
}

type transferPub struct {
	TransferID string     `json:"transfer_id"`
	PeerName   string     `json:"peer_name"`
	PeerOS     string     `json:"peer_os"`
	PeerIP     string     `json:"peer_ip"`
	PeerPort   int        `json:"peer_port"`
	Status     string     `json:"status"`
	Files      []*outFile `json:"files"`
	Total      int64      `json:"total"`
	Sent       int64      `json:"sent"`
	Speed      float64    `json:"speed"`
	SpeedMBps  float64    `json:"speed_mbps"`
	ETA        *float64   `json:"eta"`
	Error      *string    `json:"error"`
	Created    float64    `json:"created"`
	Resumes    int        `json:"resumes"`
	Scheme     string     `json:"scheme"`
	FileCount  int        `json:"file_count"`
	Truncated  bool       `json:"files_truncated"`
	Verified   string     `json:"verified"`
}

// publicTransfer must be called with n.mu held.
func publicTransfer(t *transfer) transferPub {
	elapsed := 0.0
	if !t.Started.IsZero() {
		end := t.Finished
		if end.IsZero() {
			end = time.Now()
		}
		elapsed = end.Sub(t.Started).Seconds()
	}
	speed := 0.0
	if elapsed > 0 {
		speed = round1(float64(t.Sent) / elapsed)
	}
	var eta *float64
	if t.Status == "transferring" {
		if r := t.rate.value(); r > 0 {
			speed = round1(r)
		}
		eta = etaFor(t.Sent, t.Total, speed)
	}
	nshow := len(t.Files)
	if nshow > stateActiveCap {
		nshow = stateActiveCap
	}
	files := make([]*outFile, nshow)
	allOK := len(t.Files) > 0
	for i, f := range t.Files {
		if i < nshow {
			c := *f
			files[i] = &c
		}
		if f.Verify != "verified" {
			allOK = false
		}
	}
	ver := ""
	if allOK {
		ver = "verified"
	}
	sch := t.Scheme
	if sch == "" {
		sch = "http"
	}
	return transferPub{t.ID, t.PeerName, t.PeerOS, t.PeerIP, t.PeerPort, t.Status, files, t.Total, t.Sent, speed, mbps(speed), eta, t.Error, t.Created, t.Resumes, sch, len(t.Files), len(t.Files) > nshow, ver}
}

// addHistory must be called with n.mu held.
func (n *node) addHistory(e historyEntry) {
	e.Time = nowF()
	e.FileCount = len(e.Files)
	if len(e.Files) > historyFileCap {
		e.Files = e.Files[:historyFileCap]
	}
	if len(e.SHA256) > historyFileCap {
		e.SHA256 = e.SHA256[:historyFileCap]
	}
	n.history = append([]historyEntry{e}, n.history...)
	if len(n.history) > 100 {
		n.history = n.history[:100]
	}
	n.persistLocked()
}

func (n *node) finishIncomingIfDone(o *offer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if o.Status != "accepted" {
		return
	}
	for _, f := range o.Files {
		if !f.Done {
			return
		}
	}
	o.Status = "completed"
	o.Finished = time.Now()
	names := []string{}
	states := []string{}
	sums := []string{}
	for _, f := range o.Files {
		names = append(names, *f.SavedAs)
		states = append(states, f.Verify)
		if f.SHA256 != nil {
			sums = append(sums, *f.SHA256)
		}
	}
	n.clearEventLocked(o.DeviceKey)
	st := o.Started
	if st.IsZero() {
		st = o.Finished
	}
	n.addHistory(historyEntry{Direction: "received", Peer: o.SenderName, PeerOS: o.SenderOS, Files: names,
		Bytes: o.Received, Status: "completed", Seconds: round2(o.Finished.Sub(st).Seconds()),
		Verified: verdict(states), SHA256: sums})
	go n.notify("LanDrop - files received", fmt.Sprintf("Received %d file(s) from %s", len(names), o.SenderName))
}

// ---- UDP discovery ---------------------------------------------------------

func listenUDP(port int) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = setSockOpts(fd) }); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func (n *node) isRunning() bool {
	select {
	case <-n.stopCh:
		return false
	default:
		return true
	}
}

func (n *node) beaconPayload(kind string) []byte {
	n.mu.Lock()
	m := map[string]any{"landrop": protoVersion, "type": kind, "id": n.id, "name": n.name,
		"os": n.os, "ip": n.ip, "port": n.port, "scheme": n.schemeLocked(), "v": appVersion}
	if n.schemeLocked() == "https" {
		m["tls_fp"] = n.tlsFP
	}
	n.mu.Unlock()
	b, _ := json.Marshal(m)
	return b
}

func broadcastTargets(ip string) []*net.UDPAddr {
	seen := map[string]bool{}
	var out []*net.UDPAddr
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			if a, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("%s:%d", s, discoveryPort)); err == nil {
				out = append(out, a)
			}
		}
	}
	add("255.255.255.255")
	add("127.0.0.1")
	if p := strings.Split(ip, "."); len(p) == 4 {
		add(strings.Join(append(p[:3:3], "255"), "."))
	}
	// Directed broadcast for every active interface (helps multi-adapter Windows PCs).
	if ifs, err := net.Interfaces(); err == nil {
		for _, ifc := range ifs {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagBroadcast == 0 {
				continue
			}
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				ipn, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				ip4 := ipn.IP.To4()
				if ip4 == nil || len(ipn.Mask) != 4 && len(ipn.Mask) != 16 {
					continue
				}
				mask := ipn.Mask
				if len(mask) == 16 {
					mask = mask[12:]
				}
				b := make(net.IP, 4)
				for i := 0; i < 4; i++ {
					b[i] = ip4[i] | ^mask[i]
				}
				add(b.String())
			}
		}
	}
	return out
}

func (n *node) discoveryLoop() {
	conn, err := listenUDP(discoveryPort)
	bound := err == nil
	if err != nil {
		fmt.Printf("[LanDrop] Warning: could not listen on UDP %d (%v). Auto-discovery may not work; use manual IP:Port.\n", discoveryPort, err)
		pc, err2 := net.ListenPacket("udp4", "0.0.0.0:0")
		if err2 != nil {
			return
		}
		conn = pc.(*net.UDPConn)
	}
	defer conn.Close()

	sendBeacon := func() {
		n.mu.Lock()
		if strings.HasPrefix(n.ip, "127.") {
			n.ip = getLANIP()
		}
		ip := n.ip
		n.mu.Unlock()
		data := n.beaconPayload("hello")
		for _, t := range broadcastTargets(ip) {
			conn.WriteToUDP(data, t)
		}
	}
	defer close(n.udpDone)
	beaconDone := make(chan struct{})
	go func() {
		defer close(beaconDone)
		sendBeacon()
		tk := time.NewTicker(beaconInterval)
		defer tk.Stop()
		for {
			select {
			case <-n.stopCh:
				return
			case <-tk.C:
				sendBeacon()
			}
		}
	}()
	// On the way out, tell peers we are leaving so their device lists update immediately.
	defer func() {
		<-beaconDone
		n.mu.Lock()
		ip := n.ip
		n.mu.Unlock()
		bye := n.beaconPayload("bye")
		for _, t := range broadcastTargets(ip) {
			conn.WriteToUDP(bye, t)
		}
	}()
	if !bound {
		<-n.stopCh
		return
	}
	buf := make([]byte, 4096)
	for n.isRunning() {
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		nr, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		var msg map[string]any
		if json.Unmarshal(buf[:nr], &msg) != nil {
			continue
		}
		if _, ok := msg["landrop"]; !ok {
			continue
		}
		n.notePeer(msg, addr.IP.String())
		if msg["type"] == "hello" && str(msg["id"]) != n.id {
			conn.WriteToUDP(n.beaconPayload("reply"), addr)
		}
	}
}

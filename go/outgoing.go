package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var errDone = errors.New("done")

func baseURL(pa peerAddr) string {
	sc := pa.Scheme
	if sc != "https" {
		sc = "http"
	}
	return fmt.Sprintf("%s://%s", sc, net.JoinHostPort(pa.IP, fmt.Sprint(pa.Port)))
}

func peerClient(pa peerAddr, timeout time.Duration) *http.Client {
	tr := &http.Transport{DisableKeepAlives: true, Proxy: nil}
	if pa.Scheme == "https" {
		tr.TLSClientConfig = clientTLSConfig(pa.FP)
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

func httpJSON(ip string, port int, method, path string, payload any, timeout time.Duration) (int, map[string]any, error) {
	return httpJSONP(peerAddr{IP: ip, Port: port, Scheme: "http"}, method, path, payload, nil, timeout)
}

func httpJSONP(pa peerAddr, method, path string, payload any, headers map[string]string, timeout time.Duration) (int, map[string]any, error) {
	var body io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		body = strings.NewReader(string(b))
	}
	req, err := http.NewRequest(method, baseURL(pa)+path, body)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := peerClient(pa, timeout).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	data := map[string]any{}
	if len(raw) > 0 {
		if json.Unmarshal(raw, &data) != nil {
			s := string(raw)
			if len(s) > 200 {
				s = s[:200]
			}
			data = map[string]any{"error": s}
		}
	}
	return resp.StatusCode, data, nil
}

func (n *node) startOutgoing(pa peerAddr, peerName, peerOS string, paths []string, stageDir, peerKey, pin string) string {
	if pa.Scheme == "" {
		pa.Scheme = "http"
	}
	t := &transfer{ID: randHex(8), PeerKey: peerKey, PeerName: peerName, PeerOS: peerOS, PeerIP: pa.IP, PeerPort: pa.Port,
		Status: "offering", Created: nowF(), StageDir: stageDir, Scheme: pa.Scheme, TLSFP: pa.FP, Pin: pin}
	n.mu.Lock()
	n.outgoing[t.ID] = t
	for len(n.outgoing) > 40 {
		oldest := ""
		for k, v := range n.outgoing {
			switch v.Status {
			case "completed", "declined", "failed", "expired", "cancelled":
				if oldest == "" || v.Created < n.outgoing[oldest].Created {
					oldest = k
				}
			}
		}
		if oldest == "" {
			break
		}
		delete(n.outgoing, oldest)
	}
	n.mu.Unlock()
	go n.outgoingWorker(t, paths)
	return t.ID
}

func (n *node) setStatus(t *transfer, s string) {
	n.mu.Lock()
	t.Status = s
	n.mu.Unlock()
}

func (n *node) cancelled(t *transfer) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return t.Cancel
}

// Test hook: LANDROP_TEST_DROP_AFTER=<bytes> simulates one Wi-Fi drop mid-upload (per process).
var (
	dropAfter = int64(envFloat("LANDROP_TEST_DROP_AFTER", 0))
	dropOnce  sync.Once
	errDrop   = errors.New("simulated network drop")
)

type progressReader struct {
	f       *os.File
	n       *node
	t       *transfer
	idx     int
	sentNow int64
}

func (p *progressReader) Read(b []byte) (int, error) {
	if p.n.cancelled(p.t) {
		return 0, errCancelled
	}
	if dropAfter > 0 && p.sentNow >= dropAfter {
		dropped := false
		dropOnce.Do(func() { dropped = true })
		if dropped {
			return 0, errDrop
		}
	}
	k, err := p.f.Read(b)
	if k > 0 && throttleKBps > 0 {
		time.Sleep(time.Duration(float64(k) / (throttleKBps * 1024) * float64(time.Second)))
	}
	if k > 0 {
		p.sentNow += int64(k)
		p.n.mu.Lock()
		p.t.Files[p.idx].Sent += int64(k)
		p.t.Sent += int64(k)
		p.t.rate.add(p.t.Sent)
		p.n.mu.Unlock()
	}
	return k, err
}

func (n *node) peerHeaders(t *transfer) map[string]string {
	h := map[string]string{}
	if t.Pin != "" {
		h["X-LanDrop-Pin"] = t.Pin
	}
	return h
}

func (n *node) outgoingWorker(t *transfer, paths []string) {
	var runErr error
	var hashes []string
	pa := peerAddr{t.PeerIP, t.PeerPort, t.Scheme, t.TLSFP}
	func() {
		type meta struct {
			Name   string `json:"name"`
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
			Path   string `json:"path,omitempty"`
		}
		var metas []meta
		// SHA-256 per file: normally computed while the file was staged; computed now otherwise.
		for _, p := range paths {
			n.mu.Lock()
			h := n.stageHashes[p]
			n.mu.Unlock()
			if h == "" {
				var err error
				if h, err = sha256File(p); err != nil {
					runErr = err
					return
				}
			}
			hashes = append(hashes, h)
		}
		n.mu.Lock()
		for i, p := range paths {
			st, err := os.Stat(p)
			if err != nil {
				n.mu.Unlock()
				runErr = err
				return
			}
			rel := ""
			if t.StageDir != "" {
				if r, err := filepath.Rel(t.StageDir, p); err == nil && strings.ContainsRune(r, os.PathSeparator) {
					rel = filepath.ToSlash(r)
				}
			}
			metas = append(metas, meta{filepath.Base(p), st.Size(), hashes[i], rel})
			t.Files = append(t.Files, &outFile{Name: filepath.Base(p), Size: st.Size(), SHA256: hashes[i], Path: rel})
			t.Total += st.Size()
		}
		n.mu.Unlock()
		status, resp, err := httpJSONP(pa, "POST", "/api/offer", map[string]any{
			"sender_id": n.id, "sender_name": n.name, "sender_os": n.os, "files": metas}, n.peerHeaders(t), 10*time.Second)
		if err != nil {
			runErr = err
			return
		}
		offerID, _ := resp["offer_id"].(string)
		if status == 401 {
			runErr = errors.New("PIN required: the receiver has a LanDrop PIN - enter it and send again")
			return
		}
		if status != 200 || offerID == "" {
			msg := str(resp["error"])
			if msg == "" {
				msg = fmt.Sprintf("peer refused the offer (HTTP %d)", status)
			}
			runErr = errors.New(msg)
			return
		}
		n.mu.Lock()
		t.OfferID = offerID
		n.mu.Unlock()
		st, _ := resp["status"].(string)
		if st != "accepted" {
			n.setStatus(t, "waiting")
		}
		deadline := time.Now().Add(offerTimeout)
		for st != "accepted" {
			if n.cancelled(t) {
				runErr = errCancelled
				return
			}
			status, resp, err = httpJSONP(pa, "GET", "/api/offer/"+url.PathEscape(offerID), nil, nil, 10*time.Second)
			if err != nil {
				runErr = err
				return
			}
			st, _ = resp["status"].(string)
			if st == "accepted" {
				break
			}
			if st == "declined" || st == "expired" || st == "cancelled" || status == 404 {
				switch st {
				case "declined":
					n.setStatus(t, "declined")
				case "cancelled":
					n.setStatus(t, "cancelled")
				default:
					n.setStatus(t, "expired")
				}
				runErr = errDone
				return
			}
			if time.Now().After(deadline) {
				n.setStatus(t, "expired")
				runErr = errDone
				return
			}
			time.Sleep(400 * time.Millisecond)
		}
		n.mu.Lock()
		t.Status = "transferring"
		t.Started = time.Now()
		n.mu.Unlock()
		for idx, path := range paths {
			if err := n.uploadWithResume(t, pa, offerID, idx, path, hashes[idx]); err != nil {
				runErr = err
				return
			}
		}
		n.setStatus(t, "completed")
		n.clearEvent(t.PeerKey)
		logf("[LanDrop] Sent %d file(s) to %s (SHA-256 verified)\n", len(paths), t.PeerName)
		go n.notify("LanDrop - sent", fmt.Sprintf("Sent %d file(s) to %s", len(paths), t.PeerName))
	}()

	if errors.Is(runErr, errCancelled) {
		n.mu.Lock()
		t.Status = "cancelled"
		oid := t.OfferID
		n.mu.Unlock()
		if oid != "" {
			httpJSONP(pa, "POST", "/api/offer/"+url.PathEscape(oid)+"/cancel", map[string]any{"reason": "sender cancelled"}, nil, 5*time.Second)
		}
		logf("[LanDrop] Transfer to %s cancelled\n", t.PeerName)
	} else if runErr == errDone {
		logf("[LanDrop] Transfer to %s was %s\n", t.PeerName, t.Status)
		switch t.Status {
		case "declined":
			n.setEvent(t.PeerKey, "declined", t.PeerName+" declined your files")
		case "cancelled":
			n.setEvent(t.PeerKey, "attempted", t.PeerName+" cancelled the transfer")
		default:
			n.setEvent(t.PeerKey, "attempted", "Offer to "+t.PeerName+" expired")
		}
	} else if runErr != nil {
		n.mu.Lock()
		if t.Status != "declined" && t.Status != "expired" && t.Status != "cancelled" {
			t.Status = "failed"
		}
		msg := runErr.Error()
		t.Error = &msg
		if strings.Contains(msg, "SHA-256 mismatch") || strings.Contains(msg, "PIN") {
			n.setEventLocked(t.PeerKey, "attempted", msg)
		}
		n.mu.Unlock()
		logf("[LanDrop] Transfer to %s failed: %v\n", t.PeerName, runErr)
	}
	n.mu.Lock()
	t.Finished = time.Now()
	names := []string{}
	states := []string{}
	for _, f := range t.Files {
		nm := f.Name
		if f.Path != "" {
			nm = f.Path
		}
		names = append(names, nm)
		states = append(states, f.Verify)
	}
	secs := 0.0
	if !t.Started.IsZero() {
		secs = round2(t.Finished.Sub(t.Started).Seconds())
	}
	he := historyEntry{Direction: "sent", Peer: t.PeerName, PeerOS: t.PeerOS, Files: names,
		Bytes: t.Sent, Status: t.Status, Seconds: secs, Verified: verdict(states), SHA256: hashes}
	if t.Error != nil {
		he.Error = *t.Error
	}
	n.addHistory(he)
	for _, p := range paths {
		delete(n.stageHashes, p)
	}
	n.mu.Unlock()
	if t.StageDir != "" {
		os.RemoveAll(t.StageDir)
	} else {
		for _, p := range paths {
			os.Remove(p)
		}
	}
}

func (n *node) setVerify(t *transfer, idx int, v string) {
	n.mu.Lock()
	t.Files[idx].Verify = v
	n.mu.Unlock()
}

type stopErr struct{ error }

// uploadWithResume uploads one file, retrying after network drops. Before each attempt it asks the
// receiver how many bytes it already holds (GET /api/resume/...) and continues from there; older
// (v1.0) receivers answer 404 and simply get the whole file again.
func (n *node) uploadWithResume(t *transfer, pa peerAddr, offerID string, idx int, path, sum string) error {
	var last error
	for attempt := 0; attempt < 8; attempt++ {
		if n.cancelled(t) {
			return errCancelled
		}
		if attempt > 0 {
			time.Sleep(time.Duration(300*attempt) * time.Millisecond)
		}
		var offset int64
		st, info, err := httpJSONP(pa, "GET", fmt.Sprintf("/api/resume/%s/%d", url.PathEscape(offerID), idx), nil, nil, 10*time.Second)
		if err != nil {
			last = err
			continue
		}
		if st == 409 {
			if truthy(info["busy"]) {
				last = errors.New("receiver still busy with the previous attempt")
				continue
			}
			s := str(info["status"])
			if s == "cancelled" {
				return errDoneCancelled(n, t)
			}
			return fmt.Errorf("receiver stopped the transfer (offer %s)", s)
		}
		if st == 200 {
			if truthy(info["done"]) {
				n.setVerify(t, idx, "verified")
				return nil
			}
			if o, ok := info["offset"].(float64); ok && truthy(info["resumable"]) {
				offset = int64(o)
			}
		}
		err = n.uploadOne(t, pa, offerID, idx, path, sum, offset)
		if err == nil {
			if offset > 0 {
				logf("[LanDrop] Resumed %s at byte %d\n", filepath.Base(path), offset)
			}
			return nil
		}
		var se stopErr
		if errors.As(err, &se) || errors.Is(err, errCancelled) {
			if errors.Is(err, errCancelled) {
				return errCancelled
			}
			return se.error
		}
		last = err
		n.mu.Lock()
		t.Resumes++
		n.mu.Unlock()
		logf("[LanDrop] Upload of %s interrupted (%v) - resuming\n", filepath.Base(path), err)
	}
	return fmt.Errorf("upload failed after retries: %v", last)
}

func errDoneCancelled(n *node, t *transfer) error {
	n.setStatus(t, "cancelled")
	n.setEvent(t.PeerKey, "attempted", t.PeerName+" cancelled the transfer")
	return stopErr{errors.New("cancelled by the receiver")}
}

func (n *node) uploadOne(t *transfer, pa peerAddr, offerID string, idx int, path, sum string, offset int64) error {
	f, err := os.Open(path)
	if err != nil {
		return stopErr{err}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return stopErr{err}
	}
	if offset > st.Size() {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return stopErr{err}
	}
	n.mu.Lock()
	t.Files[idx].Sent = offset
	var tot int64
	for _, ff := range t.Files {
		tot += ff.Sent
	}
	t.Sent = tot
	n.mu.Unlock()
	u := fmt.Sprintf("%s/api/upload/%s/%d", baseURL(pa), url.PathEscape(offerID), idx)
	var body io.ReadCloser = http.NoBody
	if st.Size()-offset > 0 {
		body = io.NopCloser(&progressReader{f: f, n: n, t: t, idx: idx})
	}
	req, err := http.NewRequest("POST", u, body)
	if err != nil {
		return stopErr{err}
	}
	req.ContentLength = st.Size() - offset
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Filename", url.PathEscape(filepath.Base(path)))
	req.Header.Set("X-SHA256", sum)
	if offset > 0 {
		req.Header.Set("X-Resume-Offset", fmt.Sprint(offset))
	}
	for k, v := range n.peerHeaders(t) {
		req.Header.Set(k, v)
	}
	resp, err := peerClient(pa, 0).Do(req)
	if err != nil {
		if n.cancelled(t) {
			return errCancelled
		}
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var info map[string]any
	json.Unmarshal(raw, &info)
	if resp.StatusCode == 422 || str(info["verify"]) == "mismatch" {
		n.setVerify(t, idx, "mismatch")
		return stopErr{fmt.Errorf("SHA-256 mismatch: receiver rejected %s", filepath.Base(path))}
	}
	if resp.StatusCode == 409 {
		return fmt.Errorf("receiver asked to resync (%s)", str(info["error"]))
	}
	if resp.StatusCode == 410 {
		return errDoneCancelled(n, t)
	}
	if resp.StatusCode == 401 {
		return stopErr{errors.New("PIN required: the receiver has a LanDrop PIN - enter it and send again")}
	}
	if resp.StatusCode != 200 {
		s := string(raw)
		if len(s) > 200 {
			s = s[:200]
		}
		if resp.StatusCode == 403 || resp.StatusCode == 404 {
			return stopErr{fmt.Errorf("upload failed (HTTP %d): %s", resp.StatusCode, s)}
		}
		return fmt.Errorf("upload failed (HTTP %d): %s", resp.StatusCode, s)
	}
	if !strings.EqualFold(str(info["sha256"]), sum) {
		n.setVerify(t, idx, "mismatch")
		return stopErr{fmt.Errorf("SHA-256 mismatch: receiver reported a different hash for %s", filepath.Base(path))}
	}
	n.setVerify(t, idx, "verified")
	return nil
}

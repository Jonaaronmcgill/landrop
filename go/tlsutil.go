package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ---- self-signed certificate (opt-in Local HTTPS) -----------------------------------------

func certFingerprint(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

// ensureCert loads <cfg>/tls/cert.pem + key.pem, or generates a fresh self-signed ECDSA P-256
// certificate whose SANs cover localhost, 127.0.0.1 and the current LAN IP.
func ensureCert(dir, lanIP string) (*tls.Certificate, string, error) {
	tdir := filepath.Join(dir, "tls")
	cp, kp := filepath.Join(tdir, "cert.pem"), filepath.Join(tdir, "key.pem")
	if c, err := tls.LoadX509KeyPair(cp, kp); err == nil && len(c.Certificate) > 0 {
		if x, err := x509.ParseCertificate(c.Certificate[0]); err == nil && time.Until(x.NotAfter) > 30*24*time.Hour {
			ok := false
			for _, ip := range x.IPAddresses {
				if ip.String() == lanIP {
					ok = true
				}
			}
			if ok {
				return &c, certFingerprint(c.Certificate[0]), nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	if ip := net.ParseIP(lanIP); ip != nil && !ip.IsLoopback() {
		ips = append(ips, ip)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "LanDrop Local", Organization: []string{"LanDrop (self-signed)"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(5, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(tdir, 0o700); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return nil, "", err
	}
	c, err := tls.LoadX509KeyPair(cp, kp)
	if err != nil {
		return nil, "", err
	}
	return &c, certFingerprint(der), nil
}

// ---- one port, both protocols: TLS ClientHello (0x16) -> HTTPS, anything else -> HTTP -------

type ctxKey struct{}

type autoConn struct {
	net.Conn
	getCfg func() *tls.Config
	once   sync.Once
	inner  net.Conn
	isTLS  bool
}

type prefixConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (c *autoConn) init() {
	c.once.Do(func() {
		br := bufio.NewReaderSize(c.Conn, 4096)
		pc := &prefixConn{Conn: c.Conn, r: br}
		b, err := br.Peek(1)
		if err == nil && b[0] == 0x16 {
			if cfg := c.getCfg(); cfg != nil {
				c.inner = tls.Server(pc, cfg)
				c.isTLS = true
				return
			}
		}
		c.inner = pc
	})
}

func (c *autoConn) Read(b []byte) (int, error)  { c.init(); return c.inner.Read(b) }
func (c *autoConn) Write(b []byte) (int, error) { c.init(); return c.inner.Write(b) }
func (c *autoConn) Close() error {
	if c.inner != nil {
		return c.inner.Close()
	}
	return c.Conn.Close()
}

type autoListener struct {
	net.Listener
	getCfg func() *tls.Config
}

func (l *autoListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &autoConn{Conn: c, getCfg: l.getCfg}, nil
}

func connContext(ctx context.Context, c net.Conn) context.Context {
	if ac, ok := c.(*autoConn); ok {
		return context.WithValue(ctx, ctxKey{}, ac)
	}
	return ctx
}

func requestIsTLS(ctx context.Context) bool {
	if ac, ok := ctx.Value(ctxKey{}).(*autoConn); ok {
		return ac.isTLS
	}
	return false
}

// serverTLSConfig returns the TLS config while Local HTTPS is enabled (nil otherwise).
func (n *node) serverTLSConfig() *tls.Config {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.cfg.HTTPSEnabled || n.tlsCert == nil {
		return nil
	}
	return &tls.Config{Certificates: []tls.Certificate{*n.tlsCert}, MinVersion: tls.VersionTLS12}
}

// enableTLSLocked generates/loads the certificate. Must be called with n.mu held.
func (n *node) enableTLSLocked() error {
	c, fp, err := ensureCert(n.cfgDir, n.ip)
	if err != nil {
		return errors.New("could not create the local HTTPS certificate: " + err.Error())
	}
	n.tlsCert, n.tlsFP = c, fp
	return nil
}

// clientTLSConfig trusts a peer's self-signed certificate, pinned to its announced fingerprint.
func clientTLSConfig(fp string) *tls.Config {
	fp = strings.ToLower(strings.TrimSpace(fp))
	return &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
		if fp == "" || len(cs.PeerCertificates) == 0 {
			return nil
		}
		if certFingerprint(cs.PeerCertificates[0].Raw) != fp {
			return errors.New("peer TLS certificate fingerprint mismatch")
		}
		return nil
	}}
}

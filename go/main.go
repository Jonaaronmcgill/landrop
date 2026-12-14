package main

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

//go:embed index.html
var indexHTML string

func absPath(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		p = filepath.Join(home, p[1:])
	}
	return filepath.Abs(p)
}

// fatal prints the message and, on Windows (double-clicked console), waits so it stays visible.
func fatal(format string, a ...any) {
	fmt.Printf(format+"\n", a...)
	if runtime.GOOS == "windows" {
		fmt.Print("Press Enter to close...")
		bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(1)
}

// listenWithFallback binds start, or the next free port (start+1, +2, ...) when it is in use.
func listenWithFallback(start int) (net.Listener, error) {
	if start == 0 {
		return net.Listen("tcp4", "0.0.0.0:0")
	}
	var last error
	for p := start; p < start+maxPortTries && p < 65536; p++ {
		ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err == nil {
			return ln, nil
		}
		last = err
	}
	return nil, fmt.Errorf("no free port in %d-%d: %v", start, start+maxPortTries-1, last)
}

func main() {
	port := flag.Int("port", defaultHTTPPort, fmt.Sprintf("preferred HTTP port (default %d; the next free port is used if busy)", defaultHTTPPort))
	name := flag.String("name", "", "device name shown to others")
	osName := flag.String("os", "", "OS label shown to others")
	saveDir := flag.String("save-dir", "", "folder for received files (default: saved setting, else "+filepath.Join("~", "Downloads", "LanDrop")+")")
	noBrowser := flag.Bool("no-browser", false, "don't open the web UI automatically")
	cfgFlag := flag.String("config-dir", "", "settings folder (default: $LANDROP_CONFIG_DIR or the standard per-user config folder)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("LanDrop " + appVersion)
		return
	}

	on := *osName
	if on == "" {
		on = detectOS()
	}
	cdir := configDir()
	if *cfgFlag != "" {
		if a, err := absPath(*cfgFlag); err == nil {
			cdir = a
		}
	}
	nd, err := newNode(*port, *name, on, *saveDir, cdir)
	if err != nil {
		fatal("[LanDrop] Could not prepare save folder: %v", err)
	}
	ln, err := listenWithFallback(*port)
	if err != nil {
		fatal("[LanDrop] Could not start: %v", err)
	}
	nd.port = ln.Addr().(*net.TCPAddr).Port
	if *port != 0 && nd.port != *port {
		fmt.Printf("[LanDrop] Port %d is busy (another LanDrop running?) - using port %d instead; it is announced to other devices over UDP %d.\n", *port, nd.port, discoveryPort)
	}

	go nd.discoveryLoop()
	go nd.maintenanceLoop()

	url := fmt.Sprintf("http://127.0.0.1:%d", nd.port)
	nd.mu.Lock()
	scheme := nd.schemeLocked()
	nd.mu.Unlock()
	fmt.Println(strings.Repeat("=", 60))
	fmt.Printf("  LanDrop %s is running:  %s  (%s)\n", appVersion, nd.name, nd.os)
	fmt.Printf("  Open on this computer:   %s\n", url)
	fmt.Printf("  Phone / browser drop:    %s://%s:%d\n", scheme, nd.ip, nd.port)
	fmt.Printf("  Received files go to:    %s\n", nd.saveDir)
	fmt.Printf("  Settings + history:      %s\n", filepath.Join(nd.cfgDir, "config.json"))
	fmt.Println("  Press Ctrl+C to quit.")
	fmt.Println(strings.Repeat("=", 60))

	if !*noBrowser {
		time.AfterFunc(800*time.Millisecond, func() { openBrowser(url) })
	}
	srv := &http.Server{Handler: handler{nd}, ReadHeaderTimeout: 15 * time.Second, ConnContext: connContext}

	// Clean shutdown on Ctrl+C / SIGTERM: stop HTTP, say goodbye over UDP, exit.
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigc
		fmt.Println("\n[LanDrop] Shutting down.")
		close(nd.stopCh)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		select {
		case <-nd.udpDone:
		case <-time.After(2 * time.Second):
		}
	}()
	if err := srv.Serve(&autoListener{Listener: ln, getCfg: nd.serverTLSConfig}); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatal("[LanDrop] Server stopped: %v", err)
	}
	// Serve returns as soon as Shutdown starts; wait for the signal goroutine to finish.
	select {
	case <-nd.udpDone:
	case <-time.After(3 * time.Second):
	}
}

// maintenanceLoop expires phone shares and removes stale resumable .part files (default 24 h).
func (n *node) maintenanceLoop() {
	if c := n.cleanupParts(false); c > 0 {
		fmt.Printf("[LanDrop] Removed %d stale partial file(s).\n", c)
	}
	tk := time.NewTicker(15 * time.Second)
	defer tk.Stop()
	last := time.Now()
	for {
		select {
		case <-n.stopCh:
			return
		case <-tk.C:
			n.sweepShares()
			if time.Since(last) > time.Hour {
				n.cleanupParts(false)
				last = time.Now()
			}
		}
	}
}

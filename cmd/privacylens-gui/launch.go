package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rdataback/privacylens/internal/buildinfo"
	"github.com/rdataback/privacylens/internal/gui"
	"github.com/rdataback/privacylens/internal/paths"
)

// serveArg starts the background web server instead of the launcher.
const serveArg = "--serve"

// serverStartTimeout bounds how long the launcher waits for the background
// server to report its address.
const serverStartTimeout = 30 * time.Second

// serverState is what the running background server records so the next
// launch can find it. The URL carries the session token, so the file is
// private to the user (0600, in their own data folder).
type serverState struct {
	PID     int    `json:"pid"`
	URL     string `json:"url"`
	Version string `json:"version"`
}

func stateFile() (string, error) {
	d, err := paths.DataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "gui-server.json"), nil
}

func readState(path string) (serverState, bool) {
	var st serverState
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &st) != nil || st.URL == "" {
		return serverState{}, false
	}
	return st, true
}

// writeState replaces the state file atomically, so a launcher reading it
// at the same moment never sees half a file.
func writeState(path string, st serverState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", path, st.PID)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// removeStateIfOwned deletes the state file unless a newer server (after an
// update, say) has already replaced it with its own.
func removeStateIfOwned(path string, pid int) {
	if st, ok := readState(path); ok && st.PID == pid {
		os.Remove(path)
	}
}

// reusable reports whether the server recorded in st is this version and
// still answering. A server of another version is left alone: right after
// an update the old one is still shutting down, and reopening it would put
// the user back on the version they just replaced.
func reusable(st serverState, version string) bool {
	if st.Version != version {
		return false
	}
	u, err := url.Parse(st.URL)
	if err != nil || u.Scheme != "http" {
		return false
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return false
	}
	u.Path = "/api/ping"
	client := http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(u.String())
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}

// launch opens the page of the running server, starting one first if there
// is none.
func launch() error {
	state, err := stateFile()
	if err != nil {
		return fmt.Errorf("locating the CybX Privacy Lens data folder: %w", err)
	}
	st, ok := readState(state)
	if !ok || !reusable(st, buildinfo.Version) {
		if st.URL, err = startServer(state); err != nil {
			return err
		}
	}
	// For someone who started the launcher from a terminal.
	fmt.Printf("%s is running at:\n\n  %s\n", buildinfo.Name, st.URL)
	if err := openPage(st.URL); err != nil {
		showURL(buildinfo.Name+" is running, but your web browser could not be opened automatically ("+err.Error()+"). Copy this address into your browser:", st.URL)
	}
	return nil
}

// openPage opens url in the default browser and reports whether that
// worked. Some Linux browser helpers only return once the browser exits, so
// one that is still running after a few seconds counts as success.
func openPage(url string) error {
	cmd := gui.BrowserCommand(url)
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		return nil
	}
}

// startServer runs this binary with serveArg as a detached background
// process and waits for it to record its address in the state file. Its
// output goes to logs/gui.log in the data folder, which is also where the
// reason for a failed start is read from.
func startServer(state string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	logDir := filepath.Join(filepath.Dir(state), "logs")
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		return "", err
	}
	logPath := filepath.Join(logDir, "gui.log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer logf.Close()

	cmd := exec.Command(exe, serveArg)
	cmd.Stdout, cmd.Stderr = logf, logf
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("starting the CybX Privacy Lens server: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	deadline := time.NewTimer(serverStartTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case werr := <-exited:
			msg := lastLines(logPath, 5)
			if msg == "" {
				msg = fmt.Sprintf("the server stopped unexpectedly (%v)", werr)
			}
			return "", errors.New(msg)
		case <-deadline.C:
			cmd.Process.Kill()
			return "", fmt.Errorf("the server did not start within %s (details in %s)", serverStartTimeout, logPath)
		case <-tick.C:
			if st, ok := readState(state); ok && st.PID == cmd.Process.Pid {
				return st.URL, nil
			}
		}
	}
}

func lastLines(path string, n int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

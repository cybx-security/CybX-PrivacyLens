package gui

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSecurityHeaders(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, name := range []string{"Cache-Control", "Content-Security-Policy", "Referrer-Policy", "X-Content-Type-Options", "X-Frame-Options"} {
		if rr.Header().Get(name) == "" {
			t.Errorf("missing %s", name)
		}
	}
}

func TestAuthRequiresToken(t *testing.T) {
	s := &server{token: "secret"}
	h := s.auth(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	rr := httptest.NewRecorder()
	h(rr, httptest.NewRequest(http.MethodGet, "/api/progress", nil))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/progress", nil)
	req.Header.Set("X-PL-Token", "secret")
	h(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status = %d", rr.Code)
	}
}

func TestScanRejectsUnknownFields(t *testing.T) {
	s := &server{opts: Options{Tool: "PrivacyLens", Version: "test"}}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(`{"paths":["."],"typo":true}`))
	s.handleScan(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", rr.Code)
	}
}

// scanResponse is the slice of the /api/scan reply these tests check.
type scanResponse struct {
	Findings []struct {
		Category string `json:"category"`
	} `json:"findings"`
	Saved *struct {
		FindingsLog string `json:"findings_log"`
	} `json:"saved"`
	SaveError  string `json:"save_error"`
	LogWarning string `json:"log_warning"`
}

func runScan(t *testing.T, s *server, root string) scanResponse {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"paths": []string{root}})
	rr := httptest.NewRecorder()
	s.handleScan(rr, httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(string(body))))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body)
	}
	var resp scanResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func scanFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hr.txt"), []byte("Employee SSN: 219-09-9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

// On a machine that never ran the installer the GUI must use the per-user
// log quietly, exactly like the CLI — no Insights warning on every scan.
func TestScanQuietFallbackWithoutInstaller(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("PRIVACYLENS_DATA_DIR", dataDir)
	s := &server{
		opts:   Options{Tool: "PrivacyLens", Version: "test"},
		sysLog: filepath.Join(t.TempDir(), "not-installed", "findings.json"),
	}
	resp := runScan(t, s, scanFixture(t))
	if len(resp.Findings) != 1 || resp.Findings[0].Category != "SSN" {
		t.Fatalf("findings = %+v, want one SSN", resp.Findings)
	}
	if resp.LogWarning != "" || resp.SaveError != "" {
		t.Errorf("log_warning=%q save_error=%q, want neither", resp.LogWarning, resp.SaveError)
	}
	if resp.Saved == nil || !strings.HasPrefix(resp.Saved.FindingsLog, dataDir) {
		t.Errorf("saved = %+v, want findings log under %s", resp.Saved, dataDir)
	}
}

// When the installer's log directory exists, the GUI streams there.
func TestScanUsesSystemLogWhenInstalled(t *testing.T) {
	t.Setenv("PRIVACYLENS_DATA_DIR", t.TempDir())
	sysLog := filepath.Join(t.TempDir(), "findings.json")
	s := &server{opts: Options{Tool: "PrivacyLens", Version: "test"}, sysLog: sysLog}
	resp := runScan(t, s, scanFixture(t))
	if resp.LogWarning != "" || resp.Saved == nil || resp.Saved.FindingsLog != sysLog {
		t.Fatalf("log_warning=%q saved=%+v, want events in %s", resp.LogWarning, resp.Saved, sysLog)
	}
	b, err := os.ReadFile(sysLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"privacylens_event":"finding"`) || !strings.Contains(string(b), `"privacylens_event":"scan_summary"`) {
		t.Errorf("system log missing finding or scan_summary events:\n%s", b)
	}
}

// Installed but unwritable: fall back to the per-user log AND say so.
func TestScanLoudFallbackWhenSystemLogUnwritable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	dataDir := t.TempDir()
	t.Setenv("PRIVACYLENS_DATA_DIR", dataDir)
	sysDir := t.TempDir()
	if err := os.Chmod(sysDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(sysDir, 0o755) })
	s := &server{opts: Options{Tool: "PrivacyLens", Version: "test"}, sysLog: filepath.Join(sysDir, "findings.json")}
	resp := runScan(t, s, scanFixture(t))
	if !strings.Contains(resp.LogWarning, "Insights will NOT see this scan") {
		t.Errorf("log_warning = %q, want loud Insights warning", resp.LogWarning)
	}
	if resp.Saved == nil || !strings.HasPrefix(resp.Saved.FindingsLog, dataDir) {
		t.Errorf("saved = %+v, want per-user fallback under %s", resp.Saved, dataDir)
	}
}

// The pre-filled scan path is user data and must be HTML-escaped.
func TestIndexEscapesDefaultPath(t *testing.T) {
	// < and > are illegal in Windows file names; & is enough to prove the
	// escaping there.
	name := "R&D <x>"
	if runtime.GOOS == "windows" {
		name = "R&D x"
	}
	home := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	s := &server{opts: Options{Tool: "PrivacyLens", Version: "test"}}
	rr := httptest.NewRecorder()
	s.handleIndex(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	page := rr.Body.String()
	if strings.Contains(page, name) || !strings.Contains(page, html.EscapeString(name)) {
		t.Error("default path was not HTML-escaped in the page")
	}
	if strings.Contains(page, "__VERSION__") || strings.Count(page, "version test") == 0 || !strings.Contains(page, "<title>CybX Privacy Lens vtest</title>") {
		t.Error("every __VERSION__ placeholder must be filled in")
	}
}

func stopped(s *server) bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

// The idle watchdog stops the server once no page has made contact, but
// never while a scan is running.
func TestIdleWatchdog(t *testing.T) {
	s := &server{stop: make(chan struct{})}
	s.prog.Active = true
	go s.watchIdle(20*time.Millisecond, 5*time.Millisecond)
	time.Sleep(80 * time.Millisecond)
	if stopped(s) {
		t.Fatal("watchdog stopped the server during a scan")
	}
	s.progMu.Lock()
	s.prog.Active = false
	s.progMu.Unlock()
	select {
	case <-s.stop:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog never stopped an idle server")
	}
}

// Any authenticated request counts as contact and resets the idle clock.
func TestAuthResetsIdle(t *testing.T) {
	s := &server{token: "secret", stop: make(chan struct{})}
	s.idleTicks.Store(7)
	req := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req.Header.Set("X-PL-Token", "secret")
	rr := httptest.NewRecorder()
	s.auth(s.handlePing)(rr, req)
	if rr.Code != http.StatusNoContent || s.idleTicks.Load() != 0 {
		t.Fatalf("status = %d, idleTicks = %d", rr.Code, s.idleTicks.Load())
	}
}

func TestQuitStopsServer(t *testing.T) {
	s := &server{stop: make(chan struct{})}
	rr := httptest.NewRecorder()
	s.handleQuit(rr, httptest.NewRequest(http.MethodGet, "/api/quit", nil))
	if rr.Code != http.StatusMethodNotAllowed || stopped(s) {
		t.Fatalf("GET must not quit (status %d)", rr.Code)
	}
	rr = httptest.NewRecorder()
	s.handleQuit(rr, httptest.NewRequest(http.MethodPost, "/api/quit", nil))
	if rr.Code != http.StatusNoContent || !stopped(s) {
		t.Fatalf("POST should quit (status %d)", rr.Code)
	}
	s.handleQuit(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/quit", nil)) // second quit must not panic
}

// Keyword search through the page: hits come back as Keyword findings,
// "none" + keywords is a keyword-only scan, and "none" alone is refused.
func TestScanKeywords(t *testing.T) {
	s := &server{opts: Options{Tool: "PrivacyLens", Version: "test"}, sysLog: filepath.Join(t.TempDir(), "missing", "findings.json")}
	t.Setenv("PRIVACYLENS_DATA_DIR", t.TempDir())
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "memo.txt"), []byte("Project Falcon owner SSN: 219-09-9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	post := func(body map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		rr := httptest.NewRecorder()
		s.handleScan(rr, httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(string(b))))
		return rr
	}
	rr := post(map[string]any{"paths": []string{root}, "keywords": []string{"project falcon"}, "categories": []string{"none"}})
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body)
	}
	var resp scanResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Findings) != 1 || resp.Findings[0].Category != "Keyword" {
		t.Errorf("keyword-only scan should return one Keyword finding, got %+v", resp.Findings)
	}
	if rr := post(map[string]any{"paths": []string{root}, "categories": []string{"none"}}); rr.Code != http.StatusBadRequest {
		t.Errorf("none without keywords should be refused, got %d", rr.Code)
	}
	if rr := post(map[string]any{"paths": []string{root}, "keywords": []string{"*"}}); rr.Code != http.StatusBadRequest {
		t.Errorf("unusable keyword should be refused, got %d", rr.Code)
	}
}

// A page that reports closing gets the server stopped after closeGrace,
// well before the full idle timeout; any later contact (a reload, another
// tab) cancels that.
func TestClosingShortensIdleExit(t *testing.T) {
	saved := closeGrace
	closeGrace = 20 * time.Millisecond
	t.Cleanup(func() { closeGrace = saved })

	s := &server{token: "secret", stop: make(chan struct{})}
	h := s.auth(s.handleClosing)
	req := httptest.NewRequest(http.MethodPost, "/api/closing", nil)
	req.Header.Set("X-PL-Token", "secret")
	rr := httptest.NewRecorder()
	h(rr, req)
	if rr.Code != http.StatusNoContent || !s.closing.Load() {
		t.Fatalf("status = %d, closing = %v", rr.Code, s.closing.Load())
	}
	// A reload pings: the stop is called off.
	ping := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	ping.Header.Set("X-PL-Token", "secret")
	s.auth(s.handlePing)(httptest.NewRecorder(), ping)
	if s.closing.Load() {
		t.Fatal("a request after closing must cancel the pending stop")
	}
	h(httptest.NewRecorder(), req) // the last tab goes away for real

	go s.watchIdle(time.Hour, 5*time.Millisecond)
	select {
	case <-s.stop:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not stop after the last page closed")
	}
}

func TestClosingNeedsPost(t *testing.T) {
	s := &server{}
	rr := httptest.NewRecorder()
	s.handleClosing(rr, httptest.NewRequest(http.MethodGet, "/api/closing", nil))
	if rr.Code != http.StatusMethodNotAllowed || s.closing.Load() {
		t.Fatalf("GET: status = %d, closing = %v", rr.Code, s.closing.Load())
	}
}

// A stopping server waits for a scan in flight to return (so its cleanup
// runs), but not forever.
func TestDrainScanWaitsForScan(t *testing.T) {
	s := &server{}
	closed := make(chan struct{})
	close(closed)
	s.mu.Lock() // a scan is running
	released := make(chan struct{})
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(released)
		s.mu.Unlock()
	}()
	s.drainScan(closed, 5*time.Second)
	select {
	case <-released:
	default:
		t.Fatal("drainScan returned while the scan was still running")
	}

	s.mu.Lock() // a scan that never stops
	defer s.mu.Unlock()
	start := time.Now()
	s.drainScan(closed, 30*time.Millisecond)
	if time.Since(start) > 2*time.Second {
		t.Fatal("drainScan ignored its time limit")
	}
}

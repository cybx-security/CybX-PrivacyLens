// Package gui serves the browser-based interface: the same scan engine as
// the CLI behind a small localhost-only HTTP API and an embedded single-page
// app.
package gui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rdataback/privacylens/internal/buildinfo"
	"github.com/rdataback/privacylens/internal/detect"
	"github.com/rdataback/privacylens/internal/extract"
	"github.com/rdataback/privacylens/internal/paths"
	"github.com/rdataback/privacylens/internal/report"
	"github.com/rdataback/privacylens/internal/scanner"
)

//go:embed static/index.html
var indexHTML []byte

// Options configures the GUI server.
type Options struct {
	Addr        string // listen address; must stay loopback-only
	OpenBrowser bool
	Tool        string
	Version     string
	// UpdateRepo is the GitHub owner/name whose Releases carry new
	// versions; empty disables the update check.
	UpdateRepo string
	// IdleExit stops the server once no page has contacted it for this long
	// and no scan is running. Zero means run until stopped. The double-click
	// launcher sets it: with no console there is no Ctrl+C, and without it
	// every launch would leave a process behind until logout.
	IdleExit time.Duration
	// OnListen, if set, is called with the full page URL (token included)
	// once the server is listening and before it starts serving. The
	// double-click launcher uses it to record the running server so a later
	// double-click can reopen the page instead of doing nothing.
	OnListen func(url string)
}

type server struct {
	opts  Options
	token string
	// sysLog is the machine-wide Insights findings log; a field so tests can
	// point it away from the real one.
	sysLog string

	// idleTicks counts watchdog intervals since a page last made contact;
	// any authenticated request resets it. Counting ticks rather than
	// comparing wall-clock times means a laptop waking from sleep is not
	// mistaken for a long silence.
	idleTicks atomic.Int32
	// closing is set when a page reports it is going away (tab closed,
	// browser quit) and cleared by any later request — a reload, or
	// another PrivacyLens tab still open. While set, the idle watchdog
	// stops the server after closeGrace instead of the full IdleExit.
	closing  atomic.Bool
	stopOnce sync.Once
	stop     chan struct{} // closed to shut the server down

	mu   sync.Mutex
	last *report.Report // most recent scan, for report downloads

	// progMu guards prog on its own lock: s.mu is held for the entire scan,
	// and the whole point of the progress endpoint is answering while a scan
	// is running.
	progMu sync.Mutex
	prog   progressState

	history    historyCache // summaries of saved reports, for the Past scans tab
	settingsMu sync.Mutex   // serializes writes of the saved form state
	upd        updater      // state of a self-update in progress
}

// progressState is what /api/progress returns. During the discovery walk
// done is 0 while total grows; during scanning done climbs toward total.
type progressState struct {
	Active   bool `json:"active"`
	Done     int  `json:"done"`
	Total    int  `json:"total"`
	Findings int  `json:"findings"`
}

// Run starts the GUI server and blocks. Every API request must carry the
// per-session token (printed in the URL), so random local webpages cannot
// drive scans against the filesystem.
func Run(opts Options) error {
	tok := make([]byte, 16)
	if _, err := rand.Read(tok); err != nil {
		return err
	}
	s := &server{
		opts: opts, token: hex.EncodeToString(tok),
		sysLog: paths.SystemFindingsLog(), stop: make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/scan", s.auth(s.handleScan))
	mux.HandleFunc("/api/progress", s.auth(s.handleProgress))
	mux.HandleFunc("/api/download", s.auth(s.handleDownload))
	mux.HandleFunc("/api/history", s.auth(s.handleHistory))
	mux.HandleFunc("/api/history/report", s.auth(s.handleHistoryReport))
	mux.HandleFunc("/api/settings", s.auth(s.handleSettings))
	mux.HandleFunc("/api/update/check", s.auth(s.handleUpdateCheck))
	mux.HandleFunc("/api/update/install", s.auth(s.handleUpdateInstall))
	mux.HandleFunc("/api/update/status", s.auth(s.handleUpdateStatus))
	mux.HandleFunc("/api/mailaccess", s.auth(s.handleMailAccess))
	mux.HandleFunc("/api/mailaccess/settings", s.auth(s.handleOpenDiskAccess))
	mux.HandleFunc("/api/ping", s.auth(s.handlePing))
	mux.HandleFunc("/api/quit", s.auth(s.handleQuit))
	mux.HandleFunc("/api/closing", s.auth(s.handleClosing))

	ln, err := net.Listen("tcp", opts.Addr)
	if err != nil {
		return err
	}
	// Checked before the URL (and its token) is printed or opened anywhere.
	if !ln.Addr().(*net.TCPAddr).IP.IsLoopback() {
		ln.Close()
		return fmt.Errorf("refusing non-loopback GUI address %s", ln.Addr())
	}
	url := fmt.Sprintf("http://%s/?token=%s", ln.Addr(), s.token)
	fmt.Printf("%s GUI running at:\n\n  %s\n\nPress Ctrl+C (or use Quit on the page) to stop.\n", buildinfo.Name, url)
	if opts.OnListen != nil {
		opts.OnListen(url)
	}
	if opts.OpenBrowser {
		openBrowser(url)
	}
	h := securityHeaders(mux)
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		// A scan response can legitimately take hours, so WriteTimeout stays
		// unset; request cancellation is propagated to the scan instead.
	}
	if opts.IdleExit > 0 {
		go s.watchIdle(opts.IdleExit, idleTick)
	}
	// Ctrl+C, logout, or a kill goes through the same orderly stop as Quit,
	// so a scan in flight is cancelled and cleans up (helper processes,
	// extracted mail attachments) instead of the process just vanishing.
	// A second signal falls back to the default: exit at once.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	go func() {
		select {
		case <-sigs:
			signal.Stop(sigs)
			s.shutdown()
		case <-s.stop:
		}
	}()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		<-s.stop
		// Give the reply to /api/quit a moment to flush, then close for
		// real: Close (unlike Shutdown) also cancels a scan in flight.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		srv.Close()
	}()
	serveErr := srv.Serve(ln)
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	s.drainScan(closed, scanDrainTimeout)
	return nil
}

// scanDrainTimeout bounds how long a stopping server waits for a cancelled
// scan to wind down.
const scanDrainTimeout = 15 * time.Second

// drainScan waits (up to limit) for the connections to be closed and for a
// scan in flight to return. Serve returns the moment the listener closes,
// but the scan handler only notices its cancelled request afterwards;
// exiting before it returns would skip its cleanup — orphaning a PDF or
// OCR helper process, and leaving an email's extracted attachments in the
// temp folder. Scans hold s.mu for their whole run, so getting it means
// none is left.
func (s *server) drainScan(closed <-chan struct{}, limit time.Duration) {
	done := make(chan struct{})
	go func() {
		<-closed
		s.mu.Lock()
		s.mu.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(limit):
		fmt.Fprintf(os.Stderr, "a cancelled scan did not stop within %s; exiting anyway\n", limit)
	}
}

// idleTick is how often the idle watchdog checks for page contact.
const idleTick = 15 * time.Second

// closeGrace is how long the server lingers after a page reported closing
// with no further contact. Long enough for a reload, or for another open
// PrivacyLens tab whose timers the browser throttles to once a minute, to
// check in and cancel the stop.
var closeGrace = 90 * time.Second // a var so tests can shorten it

// watchIdle stops the server after limit has passed with no authenticated
// request and no scan running. An open page pings every few seconds (once
// a minute when the browser throttles a background tab), so this only fires
// when every PrivacyLens tab has been closed.
func (s *server) watchIdle(limit, tick time.Duration) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
		s.progMu.Lock()
		scanning := s.prog.Active
		s.progMu.Unlock()
		if scanning {
			s.idleTicks.Store(0)
			continue
		}
		idle := time.Duration(s.idleTicks.Add(1)) * tick
		if idle >= limit || (s.closing.Load() && idle >= min(closeGrace, limit)) {
			s.shutdown()
			return
		}
	}
}

func (s *server) shutdown() {
	s.stopOnce.Do(func() { close(s.stop) })
}

// handlePing is the page's heartbeat; auth() already recorded the contact.
func (s *server) handlePing(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

// handleClosing is sent by a page as it goes away (pagehide). It does not
// stop anything by itself: the idle watchdog stops the server once
// closeGrace passes without any page making contact again.
func (s *server) handleClosing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	s.closing.Store(true)
	w.WriteHeader(http.StatusNoContent)
}

// handleQuit stops PrivacyLens from the page — the only way to stop the
// windowed launcher, which has no console to press Ctrl+C in.
func (s *server) handleQuit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusNoContent)
	s.shutdown()
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	// Example paths must match the host OS: a Unix-style suggestion on
	// Windows leads users to type /Users, which fails to stat.
	examples := "/Users/you/Documents&#10;/shared/finance"
	if runtime.GOOS == "windows" {
		examples = `C:\Users\you\Documents&#10;C:\Users\you\OneDrive`
	}
	// Pre-fill the scan box with the whole user-profiles tree so "open the
	// GUI, press Scan" does something sensible without typing a path. Still
	// just a textarea value — edit or replace it to scan elsewhere.
	defaultPath := "."
	if home, err := os.UserHomeDir(); err == nil {
		defaultPath = filepath.Join(home, "Documents")
		if _, err := os.Stat(defaultPath); err != nil {
			defaultPath = home
		}
	}
	// The PII-type checkboxes come from the detector list itself, so a new
	// detector shows up in the GUI without touching the page.
	cats, _ := json.Marshal(detect.Categories())
	page := bytes.Replace(indexHTML, []byte("__EXAMPLE_PATHS__"), []byte(examples), 1)
	// Escaped: a profile folder may contain & or < (C:\Users\R&D), which
	// must land in the textarea as text, not markup.
	page = bytes.Replace(page, []byte("__DEFAULT_PATHS__"), []byte(html.EscapeString(defaultPath)), 1)
	page = bytes.Replace(page, []byte("__CATEGORIES__"), cats, 1)
	page = bytes.ReplaceAll(page, []byte("__VERSION__"), []byte(html.EscapeString(s.opts.Version)))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(page)
}

func (s *server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-PL-Token")
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			http.Error(w, "missing or invalid token", http.StatusForbidden)
			return
		}
		s.idleTicks.Store(0)
		s.closing.Store(false) // a page is still here (handleClosing sets it again)
		next(w, r)
	}
}

type scanRequest struct {
	Paths    []string `json:"paths"`
	Excludes []string `json:"excludes"`
	// ExcludeEmails suppresses Email Address findings for known-benign
	// addresses: exact ("info@x.com") or a whole domain ("@x.com").
	ExcludeEmails []string `json:"exclude_emails"`
	MinConfidence string   `json:"min_confidence"`
	MaxSizeMB     int64    `json:"max_size_mb"`
	ShowFull      bool     `json:"show_full"`
	// Categories restricts the scan to these PII types (detector display
	// names); empty means all, ["none"] means keyword search only.
	Categories []string `json:"categories"`
	// Keywords are words or phrases to find by name (see detect.Keywords).
	Keywords     []string `json:"keywords"`
	OCR          bool     `json:"ocr"`
	IncludeCloud bool     `json:"include_cloud"`
	ScanAll      bool     `json:"scan_all"`
	Mail         bool     `json:"mail"`
	// WazuhLog streams findings to the machine-wide log the installer
	// registered with the SIEM agent. Defaults to true when absent (a
	// pointer so "omitted" and "explicitly off" are distinguishable): the
	// machine-wide log is where Insights actually looks.
	WazuhLog *bool `json:"wazuh_log"`
}

func (s *server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req scanRequest
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(req.Paths) == 0 {
		http.Error(w, "at least one path is required", http.StatusBadRequest)
		return
	}
	if len(req.Paths) > 256 || len(req.Excludes) > 1024 || len(req.ExcludeEmails) > 1024 || len(req.Keywords) > 1024 {
		http.Error(w, "too many paths, exclusions, or keywords", http.StatusBadRequest)
		return
	}
	conf, ok := detect.ParseConfidence(req.MinConfidence)
	if !ok {
		conf = detect.Low
	}
	if len(req.Categories) > 0 {
		cats, err := detect.NormalizeCategories(req.Categories)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Categories = cats
	}
	kw, err := detect.CompileKeywords(req.Keywords)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.Keywords = kw.Terms()
	if detect.IsNoCategories(req.Categories) && kw == nil {
		http.Error(w, "select at least one PII type, or enter a keyword to search for", http.StatusBadRequest)
		return
	}
	if req.MaxSizeMB <= 0 {
		req.MaxSizeMB = 50
	}
	// Mail stores are multi-gigabyte; the GUI's default size box (50) would
	// skip every one, so a mail scan raises an untouched default to 50 GB.
	if req.Mail && req.MaxSizeMB == 50 {
		req.MaxSizeMB = 50 * 1024
	}

	// Serialize scans: the engine is concurrent internally, and the GUI is a
	// single-operator tool.
	s.mu.Lock()
	defer s.mu.Unlock()
	// A scan's working memory (extracted text, findings) is garbage once it
	// returns, but Go hands freed memory back to the OS only gradually, so
	// the process would keep looking as big as its peak for many minutes.
	// Give it back now. s.last (the report kept for downloads) stays.
	defer func() { go debug.FreeOSMemory() }()

	// Reset progress only after winning s.mu, so a queued scan can't stomp
	// on the counters of one already running.
	s.progMu.Lock()
	s.prog = progressState{Active: true}
	s.progMu.Unlock()
	defer func() {
		s.progMu.Lock()
		s.prog.Active = false
		s.progMu.Unlock()
	}()

	// Per-scan OCR toggle; safe because scans are serialized on s.mu.
	extract.SetOCR(req.OCR)
	defer extract.SetOCR(false)

	// Stream events to the findings log while the scan runs so a log
	// shipper (e.g. a Wazuh agent) tailing it ingests findings steadily
	// instead of one end-of-scan burst. The default target is the
	// machine-wide log the Wazuh agent actually tails; writing there needs
	// the setup the installer did (or elevation), so on failure the scan
	// falls back to the per-user log and says so loudly — a scan must
	// never fail just because Insights isn't set up, but rerouting must
	// never be silent either, or "scanned clean" and "Insights never saw
	// it" become indistinguishable.
	//
	// Target selection is shared with the CLI (OpenDefaultFindingsStream):
	// the warning fires only when this machine IS set up for Insights and
	// the log can't be written. A machine that never ran the installer
	// uses the per-user log quietly — a red warning on every laptop scan
	// would teach people to ignore the one that matters.
	var stream *report.EventWriter
	var logPath string
	var streamErr error
	logWarning := ""
	if req.WazuhLog == nil || *req.WazuhLog {
		var warn string
		stream, logPath, warn = report.OpenDefaultFindingsStream(s.sysLog, s.opts.Tool, s.opts.Version, !req.ShowFull)
		switch {
		case stream == nil:
			streamErr = errors.New(warn)
		case warn != "":
			logWarning = fmt.Sprintf("%s%s. Findings went to: %s", strings.ToUpper(warn[:1]), warn[1:], logPath)
		}
	} else {
		stream, logPath, streamErr = report.OpenFindingsStream(s.opts.Tool, s.opts.Version, !req.ShowFull)
	}
	scanOpts := scanner.Options{
		Excludes:      req.Excludes,
		ExcludeEmails: req.ExcludeEmails,
		MaxSizeBytes:  req.MaxSizeMB * 1024 * 1024,
		Workers:       runtime.NumCPU(),
		MinConfidence: conf,
		Categories:    req.Categories,
		Keywords:      req.Keywords,
		IncludeCloud:  req.IncludeCloud,
		ScanAll:       req.ScanAll,
		MailOnly:      req.Mail,
	}
	if stream != nil {
		scanOpts.OnFindings = stream.Findings
	}
	scanOpts.Progress = func(done, total, findings int) {
		s.progMu.Lock()
		s.prog.Done, s.prog.Total, s.prog.Findings = done, total, findings
		s.progMu.Unlock()
	}

	start := time.Now()
	findings, stats, err := scanner.ScanContext(r.Context(), req.Paths, scanOpts)
	if err != nil {
		if stream != nil {
			stream.Abort()
		}
		status := http.StatusBadRequest
		if err == context.Canceled || err == context.DeadlineExceeded {
			status = 499 // client closed request
		}
		http.Error(w, err.Error(), status)
		return
	}
	s.last = &report.Report{
		Tool:        s.opts.Tool,
		Version:     s.opts.Version,
		GeneratedAt: time.Now(),
		Roots:       req.Paths,
		Masked:      !req.ShowFull,
		Duration:    time.Since(start).Round(time.Millisecond).String(),
		Stats:       stats,
		Findings:    findings,
		Params: &report.Params{
			Source:        "gui",
			Excludes:      req.Excludes,
			ExcludeEmails: req.ExcludeEmails,
			MinConfidence: conf.String(),
			MaxSizeMB:     req.MaxSizeMB,
			Categories:    req.Categories,
			Keywords:      req.Keywords,
			OCR:           req.OCR,
			IncludeCloud:  req.IncludeCloud,
			ScanAll:       req.ScanAll,
			Mail:          req.Mail,
			InsightsLog:   stream != nil,
		},
	}

	// Always persist GUI scans to the per-user data folder — non-technical
	// users should never lose results because they forgot to download.
	var savedPtr *report.SavedPaths
	saveErr := ""
	if stream != nil {
		if err := stream.Finish(s.last); err != nil && streamErr == nil {
			streamErr = err
		}
	}
	if streamErr != nil {
		saveErr = "findings log: " + streamErr.Error()
	}
	if saved, err := report.SaveDefaults(s.last); err != nil {
		saveErr = strings.TrimPrefix(saveErr+"; "+err.Error(), "; ")
	} else {
		if stream != nil && streamErr == nil {
			saved.FindingsLog = logPath
		}
		savedPtr = &saved
	}

	resp := pageReport{
		Report: s.last.ForOutput(), Settings: s.last.Params.Lines(),
		Saved: savedPtr, SaveError: saveErr, LogWarning: logWarning,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// handleProgress reports the state of the scan in flight (if any), so the
// page can show "scanning file 139 of 9,022" while /api/scan is still
// blocked on the engine. Deliberately not serialized on s.mu — that lock is
// held for the whole scan.
func (s *server) handleProgress(w http.ResponseWriter, r *http.Request) {
	s.progMu.Lock()
	p := s.prog
	s.progMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(p)
}

// handleDownload renders the most recent scan — or, with ?report=<name>, a
// saved one from the Past scans tab — in the requested format.
func (s *server) handleDownload(w http.ResponseWriter, r *http.Request) {
	var rep *report.Report
	if name := r.URL.Query().Get("report"); name != "" {
		var err error
		if rep, err = loadSavedReport(name); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
	} else {
		s.mu.Lock()
		rep = s.last
		s.mu.Unlock()
	}
	if rep == nil {
		http.Error(w, "no scan has run yet", http.StatusNotFound)
		return
	}
	stamp := rep.GeneratedAt.Format("20060102-150405")
	var err error
	switch r.URL.Query().Get("format") {
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=privacylens-report-%s.html", stamp))
		err = report.WriteHTML(w, rep)
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=privacylens-report-%s.csv", stamp))
		err = report.WriteCSV(w, rep)
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=privacylens-report-%s.json", stamp))
		err = report.WriteJSON(w, rep)
	case "syslog":
		hostname, _ := os.Hostname()
		var lines []string
		lines, err = report.SyslogLines(rep, "cef", hostname, true)
		if err == nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=privacylens-findings-%s.log", stamp))
			for _, l := range lines {
				fmt.Fprintln(w, l)
			}
		}
	default:
		http.Error(w, "format must be html, csv, json, or syslog", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func openBrowser(url string) {
	if err := BrowserCommand(url).Start(); err != nil {
		fmt.Printf("(could not open browser automatically: %v)\n", err)
	}
}

// BrowserCommand returns the command that opens url in the user's default
// browser. Callers that need to know whether that worked should Run it: the
// helpers exit non-zero when no browser is registered.
func BrowserCommand(url string) *exec.Cmd {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url)
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		return exec.Command("xdg-open", url)
	}
}

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestStateRoundTripAndOwnership(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gui-server.json")
	if _, ok := readState(path); ok {
		t.Fatal("missing file read as a state")
	}
	st := serverState{PID: 42, URL: "http://127.0.0.1:1/?token=x", Version: "1.0.0"}
	if err := writeState(path, st); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode = %v, %v; want 0600 (it holds the token)", info.Mode().Perm(), err)
	}
	if got, ok := readState(path); !ok || got != st {
		t.Fatalf("readState = %+v, %v", got, ok)
	}
	removeStateIfOwned(path, 7) // another server's: must stay
	if _, ok := readState(path); !ok {
		t.Fatal("state removed by a process that does not own it")
	}
	removeStateIfOwned(path, 42)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("owner did not remove its state: %v", err)
	}
}

func TestReadStateRejectsGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gui-server.json")
	os.WriteFile(path, []byte("{not json"), 0o600)
	if _, ok := readState(path); ok {
		t.Fatal("corrupt state accepted")
	}
}

func TestReusable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/ping" && r.URL.Query().Get("token") == "good" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer srv.Close()
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	cases := []struct {
		name string
		st   serverState
		want bool
	}{
		{"running, same version", serverState{URL: srv.URL + "/?token=good", Version: "1.0"}, true},
		{"older version still shutting down", serverState{URL: srv.URL + "/?token=good", Version: "0.9"}, false},
		{"stale token", serverState{URL: srv.URL + "/?token=bad", Version: "1.0"}, false},
		{"server gone", serverState{URL: deadURL + "/?token=good", Version: "1.0"}, false},
		{"not loopback", serverState{URL: "http://example.com/?token=good", Version: "1.0"}, false},
		{"not http", serverState{URL: "file:///etc/passwd", Version: "1.0"}, false},
	}
	for _, c := range cases {
		if got := reusable(c.st, "1.0"); got != c.want {
			t.Errorf("%s: reusable = %v, want %v", c.name, got, c.want)
		}
	}
}

//go:build !windows

package extract

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Cancelling the scan kills an OCR tool in flight instead of leaving it
// running to its own timeout.
func TestOCRCancelKillsTool(t *testing.T) {
	enableOCRForTest(t)
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	stub := filepath.Join(dir, "tesseract")
	writeStub(t, stub, "echo $$ > "+pidFile+"\nexec sleep 30\n")
	t.Setenv("PRIVACYLENS_TESSERACT", stub)
	img := filepath.Join(dir, "scan.png")
	if err := os.WriteFile(img, []byte("png"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for i := 0; i < 200; i++ {
			if _, err := os.Stat(pidFile); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
	}()
	start := time.Now()
	_, _, err := FromFileContext(ctx, img)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("cancel took %s", d)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid > 0 && syscall.Kill(pid, 0) == nil {
		t.Errorf("tesseract (pid %d) still running after cancel", pid)
	}
}

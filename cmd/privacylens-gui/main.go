// Command privacylens-gui is the double-click launcher for the PrivacyLens
// GUI: no console, no flags. It starts the local web interface on a random
// loopback port and opens the default browser. The Windows release is built
// with -ldflags -H=windowsgui so no console window appears; startup
// failures are shown in a native dialog instead (there is no terminal to
// print to).
//
// The launcher itself exits as soon as the page is open; the web server runs
// in a separate background process (the same binary started with
// serveArg). On macOS this is what makes a second double-click work: while
// the launched process is alive, Finder treats the app as running and a
// double-click only "activates" it — which, for a program with no window,
// does nothing at all. With the launcher gone every double-click runs it
// again, and it reopens the page of the server that is already running.
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/rdataback/privacylens/internal/buildinfo"
	"github.com/rdataback/privacylens/internal/extract"
	"github.com/rdataback/privacylens/internal/gui"
)

func main() {
	// PDF extraction re-executes this same binary as a sandboxed child, so
	// the launcher must answer the child invocation exactly like the CLI.
	if len(os.Args) > 1 && os.Args[1] == extract.PDFChildArg {
		os.Exit(extract.RunPDFChild(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == serveArg {
		os.Exit(serve())
	}
	if err := launch(); err != nil {
		alert(fmt.Sprintf("%s could not start: %v", buildinfo.Name, err))
		os.Exit(1)
	}
}

// serve runs the web server in the background process the launcher starts.
// Its output goes to the launcher's log file; the launcher reports failures.
func serve() int {
	extract.EnablePDFIsolation()
	state, err := stateFile()
	if err != nil {
		fmt.Fprintf(os.Stderr, "locating the CybX Privacy Lens data folder: %v\n", err)
		return 1
	}
	pid := os.Getpid()
	err = gui.Run(gui.Options{
		Addr:        "127.0.0.1:0",
		OpenBrowser: false, // the launcher opens it, and reports if it can't
		Tool:        buildinfo.Tool,
		Version:     buildinfo.Version,
		UpdateRepo:  buildinfo.UpdateRepo,
		// No console means no Ctrl+C: stop on our own once every
		// PrivacyLens tab has been closed for a while.
		IdleExit: 15 * time.Minute,
		OnListen: func(url string) {
			st := serverState{PID: pid, URL: url, Version: buildinfo.Version}
			if err := writeState(state, st); err != nil {
				fmt.Fprintf(os.Stderr, "recording the running server in %s: %v\n", state, err)
				os.Exit(1)
			}
		},
	})
	removeStateIfOwned(state, pid)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

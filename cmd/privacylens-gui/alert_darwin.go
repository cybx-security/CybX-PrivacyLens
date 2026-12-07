//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
)

// alert shows a native dialog: launched from an .app bundle there is no
// terminal for a startup failure to print to. Stderr is still written for
// the Terminal-launch case.
func alert(msg string) {
	script := fmt.Sprintf("display dialog %q buttons {\"OK\"} default button 1 with icon stop with title \"CybX Privacy Lens\"", msg)
	exec.Command("osascript", "-e", script).Run()
	fmt.Fprintln(os.Stderr, msg)
}

// showURL shows msg with url in a text field, where it can be selected and
// copied (dialog text itself cannot be).
func showURL(msg, url string) {
	script := fmt.Sprintf("display dialog %q default answer %q buttons {\"OK\"} default button 1 with title \"CybX Privacy Lens\"", msg, url)
	exec.Command("osascript", "-e", script).Run()
	fmt.Fprintf(os.Stderr, "%s\n  %s\n", msg, url)
}

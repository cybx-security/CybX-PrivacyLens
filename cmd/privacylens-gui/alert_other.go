//go:build !windows && !darwin

package main

import (
	"fmt"
	"os"
)

func alert(msg string) {
	fmt.Fprintln(os.Stderr, msg)
}

func showURL(msg, url string) {
	fmt.Fprintf(os.Stderr, "%s\n  %s\n", msg, url)
}

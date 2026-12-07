//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

const (
	mbIconError       = 0x10
	mbIconInformation = 0x40
)

// alert shows a native error dialog: a -H=windowsgui process has no console,
// so a message box is the only way a startup failure reaches the user.
func alert(msg string) {
	messageBox(msg, mbIconError)
}

// showURL shows msg and url in a message box; Ctrl+C on a message box
// copies its text.
func showURL(msg, url string) {
	messageBox(msg+"\n\n"+url, mbIconInformation)
}

func messageBox(msg string, icon uintptr) {
	text, terr := syscall.UTF16PtrFromString(msg)
	title, cerr := syscall.UTF16PtrFromString("CybX Privacy Lens")
	if terr != nil || cerr != nil {
		return
	}
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").
		Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), icon)
}

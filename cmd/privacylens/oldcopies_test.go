package main

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func touch(t *testing.T, path string, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fakeApp(t *testing.T, app, bundleID string) {
	t.Helper()
	touch(t, filepath.Join(app, "Contents", "Info.plist"),
		"<plist><dict><key>CFBundleIdentifier</key><string>"+bundleID+"</string></dict></plist>")
	touch(t, filepath.Join(app, "Contents", "MacOS", "PrivacyLens"), "exe")
}

func rel(root string, paths []string) []string {
	var out []string
	for _, p := range paths {
		r, _ := filepath.Rel(root, p)
		out = append(out, filepath.ToSlash(r))
	}
	sort.Strings(out)
	return out
}

func TestFindOldCopiesMac(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "Users", "pat")
	p := installPaths{
		guiPath:   filepath.Join(root, "Applications", macAppName),
		legacyGUI: filepath.Join(root, "Applications", "PrivacyLens.app"),
		binPath:   filepath.Join(root, "bin", "privacylens"),
	}
	fakeApp(t, p.guiPath, macBundleID)
	fakeApp(t, p.legacyGUI, macBundleID)
	fakeApp(t, filepath.Join(home, "Downloads", "PrivacyLens-0.9.19-macos-arm64", "PrivacyLens.app"), macBundleID)
	fakeApp(t, filepath.Join(home, "Desktop", "Copy of PrivacyLens.app"), macBundleID)
	fakeApp(t, filepath.Join(home, "Downloads", "Other.app"), "com.example.other")
	touch(t, filepath.Join(home, "Downloads", "PrivacyLens-0.9.19.pkg"), "old")
	touch(t, filepath.Join(home, "Downloads", "PrivacyLens-1.0.0.pkg"), "this version")
	touch(t, filepath.Join(home, "Downloads", "notes.txt"), "keep")
	// Deeper than the sweep looks: left alone.
	fakeApp(t, filepath.Join(home, "Downloads", "a", "b", "c", "PrivacyLens.app"), macBundleID)
	// Outside the swept folders: left alone.
	fakeApp(t, filepath.Join(home, "Projects", "dist", "PrivacyLens-arm64.app"), macBundleID)

	got := rel(root, findOldCopies(p, "darwin", []string{home, filepath.Join(root, "Users", "nobody")}, "", "1.0.0"))
	want := []string{
		"Applications/PrivacyLens.app",
		"Users/pat/Desktop/Copy of PrivacyLens.app",
		"Users/pat/Downloads/PrivacyLens-0.9.19-macos-arm64/PrivacyLens.app",
		"Users/pat/Downloads/PrivacyLens-0.9.19.pkg",
	}
	if len(got) != len(want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q\nwant %q", got, want)
		}
	}
}

func TestFindOldCopiesWindows(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "Users", "pat")
	p := installPaths{
		binPath:        filepath.Join(root, "Program Files", "PrivacyLens", "privacylens.exe"),
		guiPath:        filepath.Join(root, "Program Files", "PrivacyLens", "privacylens-gui.exe"),
		shortcut:       filepath.Join(root, "Start Menu", displayName+".lnk"),
		legacyShortcut: filepath.Join(root, "Start Menu", "PrivacyLens.lnk"),
	}
	touch(t, p.binPath, "new")
	touch(t, p.shortcut, "new")
	touch(t, p.legacyShortcut, "old")
	oldPkg := filepath.Join(home, "Downloads", "PrivacyLens-0.9.20-windows-amd64")
	touch(t, filepath.Join(oldPkg, "privacylens.exe"), "old")
	touch(t, filepath.Join(oldPkg, "privacylens-gui.exe"), "old")
	touch(t, filepath.Join(oldPkg, "READ ME FIRST.txt"), "keep")
	// The package the installer is running from: its own program stays.
	curPkg := filepath.Join(home, "Desktop", "PrivacyLens-1.0.0-windows-amd64")
	self := filepath.Join(curPkg, "privacylens.exe")
	touch(t, self, "running")
	touch(t, filepath.Join(curPkg, "privacylens-gui.exe"), "copied already")
	touch(t, filepath.Join(home, "Downloads", "PrivacyLens-Setup-0.9.20.exe"), "old")
	touch(t, filepath.Join(home, "Downloads", "PrivacyLens-Setup-1.0.0.exe"), "running setup")
	touch(t, filepath.Join(home, "Downloads", "tools", "privacylens.exe"), "not in a release folder")

	got := rel(root, findOldCopies(p, "windows", []string{home}, self, "1.0.0"))
	want := []string{
		"Start Menu/PrivacyLens.lnk",
		"Users/pat/Desktop/PrivacyLens-1.0.0-windows-amd64/privacylens-gui.exe",
		"Users/pat/Downloads/PrivacyLens-0.9.20-windows-amd64/privacylens-gui.exe",
		"Users/pat/Downloads/PrivacyLens-0.9.20-windows-amd64/privacylens.exe",
		"Users/pat/Downloads/PrivacyLens-Setup-0.9.20.exe",
	}
	if len(got) != len(want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q\nwant %q", got, want)
		}
	}
}

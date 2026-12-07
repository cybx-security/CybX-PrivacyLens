package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/rdataback/privacylens/internal/update"
)

// macAppName is the app bundle in /Applications and in the macOS packages.
const macAppName = displayName + ".app"

// macBundleID identifies the app however its bundle is named, so copies
// from before the rename are recognised too.
const macBundleID = "com.cybx.privacylens.gui"

// Earlier copies of the program left on the disk by an install show up
// beside the installed one and get opened by mistake: every .app on a Mac
// is listed in Launchpad and Spotlight, and Windows search lists programs
// in Downloads. The installer therefore removes what it can tell is an
// old copy of this product:
//
//   - the app and Start Menu shortcut under the pre-rebranding name;
//   - in each person's Downloads and Desktop folders (and ~/Applications on
//     a Mac): copies of the app or programs inside unzipped release
//     packages, and installer files for versions older than this one.
//
// Copies anywhere else (a build folder, a network share) are reported, not
// touched. Saved reports, settings, and the findings log are never in
// scope: they live in the data folders, which this does not look at.

var (
	// unzipped portable package folder, e.g. PrivacyLens-0.9.20-windows-amd64
	pkgFolderRE = regexp.MustCompile(`^PrivacyLens-\d+\.\d+\.\d+-(windows|macos|linux)-`)
	// downloaded installer files
	macInstallerRE = regexp.MustCompile(`^PrivacyLens-(\d+\.\d+\.\d+)\.pkg$`)
	winInstallerRE = regexp.MustCompile(`^PrivacyLens-Setup-(\d+\.\d+\.\d+)\.exe$`)
	bundleIDRE     = regexp.MustCompile(`<key>CFBundleIdentifier</key>\s*<string>([^<]+)</string>`)
)

// userHomes lists the home folders of the people who use this computer.
func userHomes() []string {
	var base string
	skip := map[string]bool{}
	switch runtime.GOOS {
	case "darwin":
		base, skip["Shared"] = "/Users", true
	case "windows":
		drive := os.Getenv("SystemDrive")
		if drive == "" {
			drive = "C:"
		}
		base = drive + `\Users`
		for _, n := range []string{"Public", "Default", "Default User", "All Users"} {
			skip[n] = true
		}
	default:
		base = "/home"
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var homes []string
	for _, e := range entries {
		if e.IsDir() && !skip[e.Name()] && !strings.HasPrefix(e.Name(), ".") {
			homes = append(homes, filepath.Join(base, e.Name()))
		}
	}
	if runtime.GOOS == "linux" {
		homes = append(homes, "/root")
	}
	return homes
}

// sweepFolders are the folders under a home that downloads end up in.
func sweepFolders(goos string) []string {
	switch goos {
	case "darwin":
		return []string{"Downloads", "Desktop", "Applications"}
	case "windows":
		return []string{"Downloads", "Desktop", filepath.Join("OneDrive", "Desktop")}
	default:
		return []string{"Downloads", "Desktop"}
	}
}

// findOldCopies returns the old copies to remove. goos, the homes to look
// in, the running executable (never returned), and the version being
// installed are parameters so tests can exercise every platform.
func findOldCopies(p installPaths, goos string, homes []string, self, current string) []string {
	var out []string
	add := func(path string) {
		if path == "" || path == p.guiPath || path == p.binPath {
			return
		}
		if same, _ := sameFilePath(path, self); same {
			return
		}
		if _, err := os.Lstat(path); err == nil {
			out = append(out, path)
		}
	}
	add(p.legacyGUI)
	add(p.legacyShortcut)

	olderInstaller := func(name string) bool {
		re := winInstallerRE
		if goos == "darwin" {
			re = macInstallerRE
		}
		m := re.FindStringSubmatch(name)
		return m != nil && update.CompareVersions(m[1], current) < 0
	}
	for _, home := range homes {
		for _, sub := range sweepFolders(goos) {
			root := filepath.Join(home, sub)
			filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					if path == root {
						return fs.SkipDir
					}
					return nil
				}
				depth := strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator))
				name := d.Name()
				if d.IsDir() {
					if goos == "darwin" && strings.HasSuffix(name, ".app") {
						if isOurApp(path) {
							add(path)
						}
						return fs.SkipDir // never look inside a bundle
					}
					if depth >= 3 {
						return fs.SkipDir
					}
					return nil
				}
				if !d.Type().IsRegular() {
					return nil
				}
				if depth == 1 && goos != "linux" && olderInstaller(name) {
					add(path)
					return nil
				}
				if goos != "darwin" && pkgFolderRE.MatchString(filepath.Base(filepath.Dir(path))) {
					switch strings.ToLower(name) {
					case "privacylens.exe", "privacylens-gui.exe", "privacylens", "privacylens-gui":
						add(path)
					}
				}
				return nil
			})
		}
	}
	return out
}

// isOurApp reports whether an .app bundle is a copy of this product, by its
// bundle identifier rather than its name.
func isOurApp(app string) bool {
	b, err := os.ReadFile(filepath.Join(app, "Contents", "Info.plist"))
	if err != nil {
		return false
	}
	m := bundleIDRE.FindSubmatch(b)
	return m != nil && string(m[1]) == macBundleID
}

// removeOldCopies runs during install, once the new program is in place.
// Failures are warnings: a leftover copy does not affect scanning.
func removeOldCopies(p installPaths) {
	self, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	for _, path := range findOldCopies(p, runtime.GOOS, userHomes(), self, version) {
		if err := os.RemoveAll(path); err != nil {
			warnf("could not remove the old copy %s (%v); delete it by hand", path, err)
			continue
		}
		okf("removed old copy: %s", path)
	}
	// The running installer cannot remove itself. When it was started from
	// an unzipped package, say that the folder can go.
	if pkgFolderRE.MatchString(filepath.Base(filepath.Dir(self))) {
		notef("the downloaded folder %s is no longer needed; delete it", filepath.Dir(self))
	}
}

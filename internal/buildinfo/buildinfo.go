// Package buildinfo holds the product identity shared by every binary (the
// CLI and the GUI launcher), so a release bumps the version in one place.
package buildinfo

const (
	// Name is the product name people see: window titles, installers, the
	// app in Applications and the Start Menu, report headings, messages.
	Name = "CybX Privacy Lens"
	// Tool is the machine identifier. It is the "tool" field of every
	// findings event and saved report and the CEF product field, which the
	// Insights decoders and rules match on, so it must not change with the
	// branding.
	Tool    = "PrivacyLens"
	Version = "0.9.22"
	// UpdateRepo is the GitHub repository whose Releases carry new
	// versions (owner/name). It must be public: customer machines fetch
	// the latest release and its installers anonymously. A private source
	// repo can publish to a separate public releases-only repo.
	UpdateRepo = "cybx-security/CybX-PrivacyLens"
)

package scanner

import (
	"encoding/json"
	"os"
	"runtime"
	"runtime/debug"
	"time"
)

// ScanInfo says what a vulnerability scan was run with, so a result can state
// the platform, the tool and database versions behind it. Every field may be
// empty: govulncheck output from before the config message carries no tool or
// database fields.
type ScanInfo struct {
	// Platform is "goos/goarch" of the scan: GOOS and GOARCH as the go command resolves them in the project
	// directory (go env), which counts a `go env -w` setting and the toolchain's own platform. When go env cannot be
	// read, GOOS and GOARCH from the environment when set, else those of the running binary.
	Platform string `json:"platform,omitempty"`
	// GoVersion is the Go release govulncheck analysed with ("go1.26.9"), the one the standard library's advisories were matched
	// against. When govulncheck's output does not say (it failed before reporting, or an old version) the runner fills in the
	// release it gave govulncheck as GOVERSION.
	GoVersion string `json:"go_version,omitempty"`
	// GovulncheckVersion is the version of golang.org/x/vuln linked into this binary (the child process is the same
	// binary, so it links the same version), read from the build info. Empty when the build info does not list it. It is
	// NOT govulncheck's own scanner_version: that is the version of the binary that embeds it, which is unisupply.
	GovulncheckVersion string `json:"govulncheck_version,omitempty"`
	// VulnDB is the vulnerability database govulncheck read (its URL).
	VulnDB string `json:"vuln_db,omitempty"`
	// VulnDBLastModified is the database's last-modified time as govulncheck
	// reported it (RFC 3339).
	VulnDBLastModified string `json:"vuln_db_last_modified,omitempty"`
	// KEVStaleSince is set when the CISA KEV catalog could not be refreshed
	// and the copy from this date was used.
	KEVStaleSince *time.Time `json:"kev_stale_since,omitempty"`

	// CalledPassMode is the setting the scan ran with: "auto", "always" or "never".
	CalledPassMode string `json:"called_pass_mode,omitempty"`
	// CalledPass says whether govulncheck's called (symbol) pass ran: "ran", or "skipped" when only the imported (package)
	// pass ran. A skipped called pass means every reached finding is reported as imported, with no call path; in auto
	// mode that happens only when the called pass could not have changed the letter.
	CalledPass string `json:"called_pass,omitempty"`
	// CalledPassReason says in one sentence why the called pass ran or was skipped.
	CalledPassReason string `json:"called_pass_reason,omitempty"`
}

// gvcConfig is govulncheck's leading {"config": {...}} message.
type gvcConfig struct {
	GoVersion      string `json:"go_version"`
	DB             string `json:"db"`
	DBLastModified string `json:"db_last_modified"`
}

// vulnModulePath is the module that provides govulncheck.
const vulnModulePath = "golang.org/x/vuln"

// readBuildInfo is replaced in tests.
var readBuildInfo = debug.ReadBuildInfo

// govulncheckVersion is the version of golang.org/x/vuln in the build info's dependencies ("" when absent or unknown). A
// replacement with a version counts; a replacement by a local directory has none. It never falls back to the main
// module's version, which is unisupply's own.
func govulncheckVersion(read func() (*debug.BuildInfo, bool)) string {
	bi, ok := read()
	if !ok || bi == nil {
		return ""
	}
	for _, d := range bi.Deps {
		if d == nil || d.Path != vulnModulePath {
			continue
		}
		if d.Replace != nil {
			return d.Replace.Version
		}
		return d.Version
	}
	return ""
}

// apply copies the config message's fields into the info.
func (i *ScanInfo) apply(raw json.RawMessage) {
	var c gvcConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return
	}
	i.GoVersion = c.GoVersion
	i.VulnDB = c.DB
	i.VulnDBLastModified = c.DBLastModified
}

// scanPlatform is "goos/goarch" for the scan: GOOS and GOARCH as the go command resolves them in the project directory
// (projectEnv, when resolved), which is the platform govulncheck loads the packages for. That counts a `go env -w`
// setting and the toolchain's own platform when neither is set. When go env could not be read it is GOOS and GOARCH
// from the environment, else those of the running binary. resolver.readGoEnvTarget applies the same rule to the package
// graph behind import_path, with resolver.scanTarget as its fallback.
func scanPlatform(projectEnv goEnv, resolved bool) string {
	if resolved && projectEnv.goos != "" && projectEnv.goarch != "" {
		return projectEnv.goos + "/" + projectEnv.goarch
	}
	goos, goarch := os.Getenv("GOOS"), os.Getenv("GOARCH")
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	return goos + "/" + goarch
}

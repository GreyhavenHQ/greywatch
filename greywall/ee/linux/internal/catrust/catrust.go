// Package catrust installs the daemon-minted MITM CA as a trusted root for the
// programs on the host. Linux has no single trust store, so "installed" is a
// bundle of independent, idempotent steps — each reported separately:
//
//   - system anchors: the distro's anchor directory + update tool, which
//     feeds OpenSSL, GnuTLS, Go, curl, wget, Python (via the bundle)…
//   - NSS user databases (~/.pki/nssdb): Chrome/Chromium, Electron apps.
//   - Firefox enterprise policy: Certificates.Install.
//   - Environment: NODE_EXTRA_CA_CERTS for Node-based tools (Claude Code,
//     gemini, …) whose runtime ignores the system store; REQUESTS_CA_BUNDLE /
//     SSL_CERT_FILE pointing at the system bundle for certifi users.
//
// On macOS the trusted-root promotion is gated on Touch ID; on Linux the
// daemon runs as root and the package install is the consent boundary.
package catrust

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// Distro trust layouts, probed in order.
type distroStore struct {
	name      string
	anchorDir string
	fileName  string
	bundle    string   // where the compiled bundle lands (for verification)
	update    []string // command that rebuilds the bundle
}

var distroStores = []distroStore{
	{"debian", "/usr/local/share/ca-certificates", "greywatch-mitm-ca.crt", "/etc/ssl/certs/ca-certificates.crt", []string{"update-ca-certificates"}},
	{"redhat", "/etc/pki/ca-trust/source/anchors", "greywatch-mitm-ca.crt", "/etc/pki/tls/certs/ca-bundle.crt", []string{"update-ca-trust"}},
	{"suse", "/etc/pki/trust/anchors", "greywatch-mitm-ca.crt", "/etc/ssl/ca-bundle.pem", []string{"update-ca-certificates"}},
	{"arch", "/etc/ca-certificates/trust-source/anchors", "greywatch-mitm-ca.crt", "/etc/ssl/certs/ca-certificates.crt", []string{"trust", "extract-compat"}},
}

// Paths the installer manages besides the anchor.
const (
	PublicCertPath   = "/etc/greywatch/mitm-ca.crt"
	ProfileEnvPath   = "/etc/profile.d/greywatch-ca.sh"
	EnvironmentDPath = "/etc/environment.d/90-greywatch.conf"
	FirefoxPolicy    = "/etc/firefox/policies/policies.json"
	// Snap Firefox can read its policy directory, but not /etc/greywatch.
	FirefoxCertPath = "/etc/firefox/policies/greywatch-mitm-ca.crt"
	NSSNickname     = "Greywatch MITM CA"
)

// Report says what each step did.
type Report struct {
	Distro       string   `json:"distro"`
	System       bool     `json:"system"`
	SystemBundle string   `json:"system_bundle,omitempty"`
	NSS          []string `json:"nss_databases,omitempty"`
	Firefox      bool     `json:"firefox_policy"`
	Env          bool     `json:"env"`
	Errors       []string `json:"errors,omitempty"`
}

// Status is the verification result.
type Status struct {
	NSSAvailable bool     `json:"nss_available"`
	NSSMissing   []int    `json:"nss_missing_uids"`
	Installed    bool     `json:"installed"` // system anchor present and verifiable
	Distro       string   `json:"distro"`
	SystemBundle string   `json:"system_bundle,omitempty"`
	NSS          []string `json:"nss_databases,omitempty"`
	Firefox      bool     `json:"firefox_policy"`
	Env          bool     `json:"env"`
	Error        string   `json:"error,omitempty"`
}

// Overridable for tests.
var (
	rootFS   = "/"
	runCmd   = execRun
	findTool = exec.LookPath
)

func p(path string) string { return filepath.Join(rootFS, path) }

func detectDistro() (distroStore, bool) {
	for _, d := range distroStores {
		if st, err := os.Stat(p(d.anchorDir)); err == nil && st.IsDir() {
			if _, err := findTool(d.update[0]); err != nil {
				continue
			}
			return d, true
		}
	}
	return distroStore{}, false
}

// ParseCert decodes the first certificate in certPEM.
func ParseCert(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("catrust: no PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// Install makes certPEM a trusted root everywhere we know how. Idempotent.
func Install(certPEM []byte) (Report, error) {
	var rep Report
	cert, err := ParseCert(certPEM)
	if err != nil {
		return rep, err
	}
	fail := func(step string, err error) { rep.Errors = append(rep.Errors, step+": "+err.Error()) }

	if err := writeFile(p(PublicCertPath), certPEM, 0o644); err != nil {
		fail("public cert", err)
	}

	d, ok := detectDistro()
	if !ok {
		fail("system", errors.New("no known CA anchor directory found"))
	} else {
		rep.Distro = d.name
		anchor := filepath.Join(p(d.anchorDir), d.fileName)
		if err := writeFile(anchor, certPEM, 0o644); err != nil {
			fail("system", err)
		} else if err := runCmd(d.update...); err != nil {
			fail("system", err)
		} else {
			rep.SystemBundle = d.bundle
			rep.System = bundleContains(p(d.bundle), cert)
			if !rep.System {
				fail("system", fmt.Errorf("bundle %s does not contain the CA after %s", d.bundle, strings.Join(d.update, " ")))
			}
		}
	}

	rep.NSS = installNSS(certPEM, fail)
	if err := writeFile(p(FirefoxCertPath), certPEM, 0o644); err != nil {
		fail("firefox cert", err)
	} else if err := writeFirefoxPolicy(); err != nil {
		fail("firefox", err)
	} else {
		rep.Firefox = true
	}
	bundle := ""
	if ok {
		bundle = d.bundle
	}
	if err := writeEnv(bundle); err != nil {
		fail("env", err)
	} else {
		rep.Env = true
	}
	if !rep.System {
		return rep, errors.New("catrust: system trust not installed; see report errors")
	}
	return rep, nil
}

// Check verifies the current trust state for certPEM. Installed requires the
// system bundle to contain the exact certificate AND for it to verify as a
// root against a pool built from that bundle — the Linux analogue of the macOS
// "keychain presence + trusted-anchor evaluation" rule.
func Check(certPEM []byte) Status {
	st := Status{NSSMissing: []int{}}
	cert, err := ParseCert(certPEM)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	d, ok := detectDistro()
	if !ok {
		st.Error = "no known CA anchor directory found"
	} else {
		st.Distro = d.name
		st.SystemBundle = d.bundle
		st.Installed = bundleContains(p(d.bundle), cert) && verifiesAgainstBundle(p(d.bundle), cert)
	}
	st.NSSAvailable = certutilPath() != ""
	st.NSS = nssDatabasesWith(cert)
	present := map[string]bool{}
	for _, db := range st.NSS {
		present[db] = true
	}
	for _, h := range nssHomes() {
		if !present[filepath.Join(p(h.home), ".pki", "nssdb")] {
			st.NSSMissing = append(st.NSSMissing, h.uid)
		}
	}
	st.Firefox = firefoxPolicyHasCert(cert)
	st.Env = fileContains(p(ProfileEnvPath), PublicCertPath)
	return st
}

// Remove undoes Install (stale certs by nickname/file name too).
func Remove() error {
	var errs []error
	if d, ok := detectDistro(); ok {
		anchor := filepath.Join(p(d.anchorDir), d.fileName)
		if err := os.Remove(anchor); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
		if err := runCmd(d.update...); err != nil {
			errs = append(errs, err)
		}
	}
	removeNSS()
	errs = append(errs, removeFirefoxPolicy())
	for _, f := range []string{ProfileEnvPath, EnvironmentDPath, PublicCertPath, FirefoxCertPath} {
		if err := os.Remove(p(f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// bundleContains reports whether the PEM bundle at path holds cert (by DER).
func bundleContains(path string, cert *x509.Certificate) bool {
	data, err := os.ReadFile(path) //nolint:gosec // fixed distro path
	if err != nil {
		return false
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return false
		}
		if block.Type == "CERTIFICATE" && string(block.Bytes) == string(cert.Raw) {
			return true
		}
	}
}

func verifiesAgainstBundle(path string, cert *x509.Certificate) bool {
	data, err := os.ReadFile(path) //nolint:gosec // fixed distro path
	if err != nil {
		return false
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return false
	}
	_, err = cert.Verify(x509.VerifyOptions{Roots: pool})
	return err == nil
}

// --- Firefox enterprise policy -------------------------------------------

var firefoxPolicyMu sync.Mutex

// readFirefoxPolicy refuses to replace unreadable or malformed administrator
// configuration, including valid JSON with the wrong shape (such as null).
func readFirefoxPolicy() (map[string]any, error) {
	data, err := os.ReadFile(p(FirefoxPolicy))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid Firefox policy: %w", err)
	}
	if doc == nil {
		return nil, errors.New("firefox policy must be an object")
	}
	parent := doc
	for _, key := range []string{"policies", "Certificates"} {
		value, exists := parent[key]
		if !exists {
			return doc, nil
		}
		next, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("firefox %s must be an object", key)
		}
		parent = next
	}
	if value, exists := parent["Install"]; exists {
		items, ok := value.([]any)
		if !ok {
			return nil, errors.New("firefox Certificates.Install must be an array")
		}
		for _, item := range items {
			if _, ok := item.(string); !ok {
				return nil, errors.New("firefox certificate paths must be strings")
			}
		}
	}
	return doc, nil
}

func writeFirefoxPolicy() error {
	firefoxPolicyMu.Lock()
	defer firefoxPolicyMu.Unlock()
	path := p(FirefoxPolicy)
	doc, err := readFirefoxPolicy()
	if err != nil {
		return err
	}
	policies, _ := doc["policies"].(map[string]any)
	if policies == nil {
		policies = map[string]any{}
	}
	certs, _ := policies["Certificates"].(map[string]any)
	if certs == nil {
		certs = map[string]any{}
	}
	install, _ := certs["Install"].([]any)
	// Replace both current and legacy managed entries while preserving other CAs.
	kept := make([]any, 0, len(install)+1)
	for _, v := range install {
		if path, ok := v.(string); ok && (path == PublicCertPath || path == FirefoxCertPath) {
			continue
		}
		kept = append(kept, v)
	}
	certs["Install"] = append(kept, FirefoxCertPath)
	policies["Certificates"] = certs
	doc["policies"] = policies
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(out, '\n'), 0o644)
}

func firefoxPolicyHasCert(cert *x509.Certificate) bool {
	doc, err := readFirefoxPolicy()
	if err != nil {
		return false
	}
	policies, _ := doc["policies"].(map[string]any)
	certs, _ := policies["Certificates"].(map[string]any)
	install, _ := certs["Install"].([]any)
	for _, item := range install {
		if item == FirefoxCertPath {
			return bundleContains(p(FirefoxCertPath), cert)
		}
	}
	return false
}

func removeFirefoxPolicy() error {
	firefoxPolicyMu.Lock()
	defer firefoxPolicyMu.Unlock()
	path := p(FirefoxPolicy)
	doc, err := readFirefoxPolicy()
	if err != nil {
		return err
	}
	policies, _ := doc["policies"].(map[string]any)
	certs, _ := policies["Certificates"].(map[string]any)
	install, _ := certs["Install"].([]any)
	if certs == nil {
		return nil
	}
	var kept []any
	for _, v := range install {
		if s, ok := v.(string); !ok || (s != PublicCertPath && s != FirefoxCertPath) {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		delete(certs, "Install")
	} else {
		certs["Install"] = kept
	}
	if len(certs) == 0 {
		delete(policies, "Certificates")
	}
	if len(policies) == 0 {
		return os.Remove(path)
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(out, '\n'), 0o644)
}

// --- environment ------------------------------------------------------------

func writeEnv(bundle string) error {
	var sh, envd strings.Builder
	sh.WriteString("# Managed by greywatchd — makes the Greywatch MITM CA visible to runtimes\n# that ignore the system trust store. Removed on uninstall.\n")
	sh.WriteString("export NODE_EXTRA_CA_CERTS=" + PublicCertPath + "\n")
	envd.WriteString("NODE_EXTRA_CA_CERTS=" + PublicCertPath + "\n")
	if bundle != "" {
		sh.WriteString("export REQUESTS_CA_BUNDLE=" + bundle + "\n")
		sh.WriteString("export SSL_CERT_FILE=" + bundle + "\n")
		envd.WriteString("REQUESTS_CA_BUNDLE=" + bundle + "\n")
		envd.WriteString("SSL_CERT_FILE=" + bundle + "\n")
	}
	if err := writeFile(p(ProfileEnvPath), []byte(sh.String()), 0o644); err != nil {
		return err
	}
	if _, err := os.Stat(p("/etc/environment.d")); err == nil {
		return writeFile(p(EnvironmentDPath), []byte(envd.String()), 0o644)
	}
	return nil
}

// --- helpers ---------------------------------------------------------------

func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // trust anchors and policies live in world-readable dirs
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".greywatch-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func fileContains(path, needle string) bool {
	data, err := os.ReadFile(path) //nolint:gosec // fixed path
	return err == nil && strings.Contains(string(data), needle)
}

// Reconcile checks new user databases independently of machine-wide trust.
func Reconcile(certPEM []byte) (Status, error) {
	st := Check(certPEM)
	var errs []error
	fail := func(step string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", step, err))
		}
	}
	if !st.Installed {
		rep, err := Install(certPEM)
		fail("system trust", err)
		for _, msg := range rep.Errors {
			errs = append(errs, errors.New(msg))
		}
	} else {
		if !st.Firefox {
			if err := writeFile(p(FirefoxCertPath), certPEM, 0o644); err != nil {
				fail("Firefox certificate", err)
			} else {
				fail("Firefox policy", writeFirefoxPolicy())
			}
		}
		if !st.Env {
			fail("environment", writeEnv(st.SystemBundle))
		}
		if st.NSSAvailable && len(st.NSSMissing) > 0 {
			installNSSUsers(certPEM, st.NSSMissing, fail)
		}
	}
	result := Check(certPEM)
	err := errors.Join(errs...)
	if err != nil {
		result.Error = err.Error()
	}
	return result, err
}

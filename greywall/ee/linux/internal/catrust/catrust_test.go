package catrust

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/mitm"
)

// fakeRoot points every managed path under a temp dir and stubs the distro
// update tool to concatenate the anchor dir into the bundle.
func fakeRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	rootFS = root
	findTool = func(name string) (string, error) { return name, nil }
	t.Cleanup(func() { rootFS = "/"; runCmd = execRun; findTool = exec.LookPath })
	os.MkdirAll(filepath.Join(root, "usr/local/share/ca-certificates"), 0o755)
	os.MkdirAll(filepath.Join(root, "etc/ssl/certs"), 0o755)
	os.MkdirAll(filepath.Join(root, "etc/environment.d"), 0o755)
	runCmd = func(args ...string) error {
		if args[0] != "update-ca-certificates" {
			t.Fatalf("unexpected command %v", args)
		}
		var bundle []byte
		entries, _ := os.ReadDir(filepath.Join(root, "usr/local/share/ca-certificates"))
		for _, e := range entries {
			b, _ := os.ReadFile(filepath.Join(root, "usr/local/share/ca-certificates", e.Name()))
			bundle = append(bundle, b...)
		}
		return os.WriteFile(filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), bundle, 0o644)
	}
	return root
}

func TestInstallCheckRemove(t *testing.T) {
	root := fakeRoot(t)
	certPEM, _, err := mitm.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	if st := Check(certPEM); st.Installed {
		t.Fatal("must not be installed before Install")
	}
	rep, err := Install(certPEM)
	if err != nil {
		t.Fatalf("install: %v (%+v)", err, rep)
	}
	if !rep.System || rep.Distro != "debian" || !rep.Firefox || !rep.Env {
		t.Fatalf("report %+v", rep)
	}
	st := Check(certPEM)
	if !st.Installed || !st.Firefox || !st.Env {
		t.Fatalf("status %+v", st)
	}
	if b, _ := os.ReadFile(filepath.Join(root, ProfileEnvPath)); !strings.Contains(string(b), "NODE_EXTRA_CA_CERTS="+PublicCertPath) {
		t.Fatalf("profile.d: %s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(root, EnvironmentDPath)); !strings.Contains(string(b), "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt") {
		t.Fatalf("environment.d: %s", b)
	}

	// A different CA is not "installed" even though the bundle has ours.
	other, _, _ := mitm.GenerateCA()
	if Check(other).Installed {
		t.Fatal("another CA must not report installed")
	}

	// Idempotent re-install keeps a single policy entry.
	if _, err := Install(certPEM); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Policies struct {
			Certificates struct{ Install []string }
		}
	}
	b, _ := os.ReadFile(filepath.Join(root, FirefoxPolicy))
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Policies.Certificates.Install) != 1 {
		t.Fatalf("firefox policy %s (%v)", b, err)
	}

	if err := Remove(); err != nil {
		t.Fatal(err)
	}
	if st := Check(certPEM); st.Installed || st.Firefox || st.Env {
		t.Fatalf("after remove: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(root, FirefoxPolicy)); !os.IsNotExist(err) {
		t.Fatal("an otherwise-empty policy file should be removed")
	}
}

func TestFirefoxPolicyMergePreservesOtherPolicies(t *testing.T) {
	root := fakeRoot(t)
	os.MkdirAll(filepath.Join(root, "etc/firefox/policies"), 0o755)
	os.WriteFile(filepath.Join(root, FirefoxPolicy), []byte(`{"policies":{"DisableTelemetry":true,"Certificates":{"ImportEnterpriseRoots":true}}}`), 0o644)
	certPEM, _, _ := mitm.GenerateCA()
	if _, err := Install(certPEM); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, FirefoxPolicy))
	var doc map[string]any
	json.Unmarshal(b, &doc)
	pol := doc["policies"].(map[string]any)
	if pol["DisableTelemetry"] != true {
		t.Fatalf("other policies must survive: %s", b)
	}
	certs := pol["Certificates"].(map[string]any)
	if certs["ImportEnterpriseRoots"] != true || len(certs["Install"].([]any)) != 1 {
		t.Fatalf("certificates policy: %s", b)
	}
	if err := Remove(); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(root, FirefoxPolicy))
	if !strings.Contains(string(b), "DisableTelemetry") || strings.Contains(string(b), PublicCertPath) {
		t.Fatalf("after remove: %s", b)
	}
}

func TestNoDistroStore(t *testing.T) {
	rootFS = t.TempDir()
	t.Cleanup(func() { rootFS = "/" })
	certPEM, _, _ := mitm.GenerateCA()
	if _, err := Install(certPEM); err == nil {
		t.Fatal("expected error without an anchor dir")
	}
	if st := Check(certPEM); st.Installed || st.Error == "" {
		t.Fatalf("status %+v", st)
	}
}

func TestFirefoxSnapTrustMigratesLegacyPolicy(t *testing.T) {
	root := fakeRoot(t)
	certPEM, _, _ := mitm.GenerateCA()
	if err := writeFile(p(FirefoxPolicy), []byte(`{"policies":{"Certificates":{"Install":["/etc/greywatch/mitm-ca.crt","/etc/other-ca.crt"]}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(certPEM); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, FirefoxCertPath))
	if err != nil || string(data) != string(certPEM) {
		t.Fatalf("Firefox must receive its own CA copy: %v", err)
	}
	policy, _ := os.ReadFile(p(FirefoxPolicy))
	if strings.Contains(string(policy), PublicCertPath) || !strings.Contains(string(policy), FirefoxCertPath) || !strings.Contains(string(policy), "/etc/other-ca.crt") {
		t.Fatalf("migration did not preserve other CAs: %s", policy)
	}
	other, _, _ := mitm.GenerateCA()
	if err := os.WriteFile(p(FirefoxCertPath), other, 0o644); err != nil {
		t.Fatal(err)
	}
	if Check(certPEM).Firefox {
		t.Fatal("a stale Firefox CA copy must not report trusted")
	}
	if _, err := Install(certPEM); err != nil {
		t.Fatal(err)
	}
	if !Check(certPEM).Firefox {
		t.Fatal("reinstallation must repair the Firefox CA copy")
	}
	if err := Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p(FirefoxCertPath)); !os.IsNotExist(err) {
		t.Fatal("uninstall must remove the Firefox CA copy")
	}
	policy, _ = os.ReadFile(p(FirefoxPolicy))
	if strings.Contains(string(policy), FirefoxCertPath) || !strings.Contains(string(policy), "/etc/other-ca.crt") {
		t.Fatalf("uninstall must preserve unrelated certificates: %s", policy)
	}
}

func TestFirefoxPolicyRejectsMalformedWithoutChanges(t *testing.T) {
	for _, input := range []string{`{"policies":`, `null`, `[]`, `{"policies":null}`, `{"policies":{"Certificates":false}}`, `{"policies":{"Certificates":{"Install":"other-ca"}}}`} {
		t.Run(input, func(t *testing.T) {
			fakeRoot(t)
			if err := writeFile(p(FirefoxPolicy), []byte(input), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, operation := range []func() error{writeFirefoxPolicy, removeFirefoxPolicy} {
				if err := operation(); err == nil {
					t.Fatal("invalid policy accepted")
				}
				got, err := os.ReadFile(p(FirefoxPolicy))
				if err != nil || string(got) != input {
					t.Fatalf("administrator policy changed: %s (%v)", got, err)
				}
			}
		})
	}
}

func TestFirefoxPolicyMustActuallyInstallCertificate(t *testing.T) {
	fakeRoot(t)
	cert, _, _ := mitm.GenerateCA()
	if err := writeFile(p(FirefoxCertPath), cert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(p(FirefoxPolicy), []byte(`{"description":"`+FirefoxCertPath+`","policies":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	parsed, _ := ParseCert(cert)
	if firefoxPolicyHasCert(parsed) {
		t.Fatal("unrelated string reported as installed certificate")
	}
}

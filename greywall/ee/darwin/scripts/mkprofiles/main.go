// Command mkprofiles creates the provisioning profiles Greywatch EE needs for
// signing, via the App Store Connect API. It ensures both bundle IDs exist with
// the Network Extensions capability, then (re)creates and installs two profiles
// per bundle id:
//
//   - greywatch-*-developerid: Developer ID (MAC_APP_DIRECT), for the notarized
//     Release build (`just dist`).
//   - greywatch-*-development: Apple Development (MAC_APP_DEVELOPMENT), for the
//     local Debug build (`just run`). These are device-scoped, so this Mac is
//     registered as a device first.
//
// Whichever cert types are visible to the API key are provisioned; a missing
// type is skipped with a warning rather than failing the run.
//
// App Groups (how the app and the desktop app share state) can't be set up
// here: the App Store Connect API has no app-group resource — it's a legacy
// Developer Portal feature. mkprofiles only *detects* whether the group is
// configured and prints the one-time manual portal step if not; once it's done,
// re-running regenerates the profiles with the entitlement.
//
// Requires an App Store Connect API key with Admin/App Manager access:
//
//	ASC_KEY_ID=XXXXXXXXXX
//	ASC_ISSUER_ID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
//	ASC_KEY_PATH=/path/to/AuthKey_XXXXXXXXXX.p8
//
// Usage: go run ./scripts/mkprofiles [-developer-id-only]
//
// -developer-id-only creates just the Developer ID profiles (device-free) and
// never touches the development profiles or the device list — for CI, where
// regenerating the device-scoped development profiles would rebind them to the
// runner and orphan the dev Macs they were issued for.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const apiBase = "https://api.appstoreconnect.apple.com"

// bundlePrefix is the single source of truth for this tool's Apple ids; keep it
// in sync with project.yml's GREYWATCH_BUNDLE_PREFIX and Shared/AppIdentifiers.swift.
const bundlePrefix = "co.greywatch"

// appGroupIdentifier is shared by the app and the desktop app so they can
// read/write the same container. Must match the
// com.apple.security.application-groups entitlement in both targets.
const appGroupIdentifier = "group." + bundlePrefix

// One Developer ID + one Development profile per bundle ID. Names must match the
// per-config PROVISIONING_PROFILE_SPECIFIER values in project.yml.
var targets = []struct {
	bundleID    string
	bundleName  string
	developerID string // MAC_APP_DIRECT profile (Release / `just dist`)
	development string // MAC_APP_DEVELOPMENT profile (Debug / `just run`)
}{
	{bundlePrefix + ".app", "Greywatch EE", "greywatch-app-developerid", "greywatch-app-development"},
	{bundlePrefix + ".app.ne", "Greywatch EE Proxy Extension", "greywatch-ne-developerid", "greywatch-ne-development"},
	{bundlePrefix + ".app.esf", "Greywatch EE Filesystem Extension", "greywatch-esf-developerid", "greywatch-esf-development"},
	// The desktop app (app/, Tauri). It needs the app group
	// only (the local API socket is in its container): the Developer ID
	// profile is embedded by `just desktop-dist`. Dev builds (`just run` in
	// app/) carry no entitlements and use no profile.
	{bundlePrefix + ".desktop", "Greywatch Desktop", "greywatch-desktop-developerid", "greywatch-desktop-development"},
}

var developerIDOnly = flag.Bool("developer-id-only", false,
	"only (re)create the Developer ID profiles; skip development profiles and device registration")

func main() {
	flag.Parse()
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	c, err := newClient()
	if err != nil {
		return err
	}

	certs, err := c.certificates()
	if err != nil {
		return fmt.Errorf("listing certificates: %w", err)
	}
	developerID := certIDsByPrefix(certs, "Developer ID Application")
	development := certIDsByPrefix(certs, "Apple Development")
	fmt.Printf("Developer ID Application cert(s): %d, Apple Development cert(s): %d\n",
		len(developerID), len(development))
	if len(developerID) == 0 && len(development) == 0 {
		var seen []string
		for _, d := range certs {
			seen = append(seen, fmt.Sprintf("%s (%s)", attrString(d, "certificateType"), attrString(d, "name")))
		}
		return fmt.Errorf("no Developer ID Application or Apple Development certificate visible to this key: %v", seen)
	}
	if *developerIDOnly {
		if len(developerID) == 0 {
			return fmt.Errorf("-developer-id-only: no Developer ID Application certificate visible to this key")
		}
		development = nil
	}

	// Development (MAC_APP_DEVELOPMENT) profiles are device-scoped; register this
	// Mac once so they authorize signing on it. Developer ID profiles are
	// device-free, so this is only needed when an Apple Development cert exists.
	var deviceIDs []string
	if len(development) > 0 {
		id, err := c.ensureDevice()
		if err != nil {
			return fmt.Errorf("registering this Mac for the development profile: %w", err)
		}
		deviceIDs = []string{id}
	}

	dests, err := profileDirs()
	if err != nil {
		return err
	}

	var missingAppGroup []string
	var missingESClient bool

	for _, t := range targets {
		bundleID, err := c.ensureBundleID(t.bundleID, t.bundleName)
		if err != nil {
			return fmt.Errorf("bundle id %s: %w", t.bundleID, err)
		}
		// Capabilities per bundle: the app and NE proxy get NETWORK_EXTENSIONS
		// (and the app also SYSTEM_EXTENSION_INSTALL, which activates both
		// extensions). The .esf extension gets NEITHER: it isn't an NE, and its
		// entitlement — com.apple.developer.endpoint-security.client — is a
		// restricted, Apple-approved entitlement with no ASC-managed
		// capabilityType, enabled manually on the App ID (see the warning below),
		// exactly like the app group.
		var caps []string
		switch t.bundleID {
		case bundlePrefix + ".app":
			caps = []string{"NETWORK_EXTENSIONS", "SYSTEM_EXTENSION_INSTALL"}
		case bundlePrefix + ".app.ne":
			caps = []string{"NETWORK_EXTENSIONS"}
		}
		for _, cap := range caps {
			if err := c.ensureCapability(bundleID, cap); err != nil {
				return fmt.Errorf("capability %s for %s: %w", cap, t.bundleID, err)
			}
		}

		// One representative profile's bytes answer whether the app group is
		// actually granted (the ASC API can't report app-group config, so we
		// inspect the profile rather than query capabilities).
		var check []byte
		if len(developerID) > 0 {
			content, err := c.recreateProfile(t.developerID, bundleID, "MAC_APP_DIRECT", developerID, nil)
			if err != nil {
				return fmt.Errorf("profile %s: %w", t.developerID, err)
			}
			check = content
			if err := writeProfile(dests, t.developerID, content); err != nil {
				return err
			}
		}
		if len(development) > 0 {
			content, err := c.recreateProfile(t.development, bundleID, "MAC_APP_DEVELOPMENT", development, deviceIDs)
			if err != nil {
				return fmt.Errorf("profile %s: %w", t.development, err)
			}
			if check == nil {
				check = content
			}
			if err := writeProfile(dests, t.development, content); err != nil {
				return err
			}
		}
		if check != nil && !bytes.Contains(check, []byte(appGroupIdentifier)) {
			missingAppGroup = append(missingAppGroup, t.bundleID)
		}
		// The ES client entitlement is Apple-approved and can't be enabled via the
		// API; flag when the .esf profile doesn't yet carry it.
		if t.bundleID == bundlePrefix+".app.esf" && check != nil &&
			!bytes.Contains(check, []byte("com.apple.developer.endpoint-security.client")) {
			missingESClient = true
		}
	}

	if missingESClient {
		fmt.Printf("\nWARNING: Endpoint Security client entitlement is not on %s.\n"+
			"It is a restricted, Apple-approved entitlement the API can't enable. Once Apple has\n"+
			"granted com.apple.developer.endpoint-security.client to your account, enable it on the\n"+
			"App ID in the portal (Identifiers -> %s -> Additional Capabilities), then re-run\n"+
			"`just profiles` so the regenerated .esf profiles carry it.\n",
			bundlePrefix+".app.esf", bundlePrefix+".app.esf")
	}

	if len(missingAppGroup) > 0 {
		fmt.Printf("\nWARNING: App Group %q is not configured on: %s\n"+
			"The App Store Connect API can't manage app groups; do this once in the portal:\n"+
			"  developer.apple.com -> Identifiers -> App Groups -> (+) -> %s\n"+
			"  then for each App ID above: edit it -> enable \"App Groups\" -> configure -> select that group.\n"+
			"Re-run `just profiles` afterward so the regenerated profiles grant the entitlement.\n",
			appGroupIdentifier, strings.Join(missingAppGroup, ", "), appGroupIdentifier)
	}

	fmt.Println("done. run `just run` for a development build or `just dist` for a Developer ID build.")
	return nil
}

// --- client + auth ---

type client struct {
	http  *http.Client
	token string
}

func newClient() (*client, error) {
	keyID := os.Getenv("ASC_KEY_ID")
	issuer := os.Getenv("ASC_ISSUER_ID")
	if keyID == "" || issuer == "" {
		return nil, fmt.Errorf("set ASC_KEY_ID and ASC_ISSUER_ID")
	}
	keyData, err := loadKeyMaterial()
	if err != nil {
		return nil, err
	}
	token, err := makeJWT(keyID, issuer, keyData)
	if err != nil {
		return nil, err
	}
	return &client{http: &http.Client{Timeout: 30 * time.Second}, token: token}, nil
}

// loadKeyMaterial returns the .p8 key bytes from ASC_KEY (the key inline, either
// raw PEM or base64-encoded) or, failing that, ASC_KEY_PATH (a file).
func loadKeyMaterial() ([]byte, error) {
	if inline := os.Getenv("ASC_KEY"); inline != "" {
		if strings.Contains(inline, "PRIVATE KEY") {
			return []byte(inline), nil // raw PEM
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(inline))
		if err != nil {
			return nil, fmt.Errorf("ASC_KEY is neither PEM nor base64: %w", err)
		}
		return decoded, nil
	}
	if path := os.Getenv("ASC_KEY_PATH"); path != "" {
		return os.ReadFile(expandHome(path))
	}
	return nil, fmt.Errorf("set ASC_KEY (inline key) or ASC_KEY_PATH (file)")
}

func makeJWT(keyID, issuer string, p8 []byte) (string, error) {
	// Accept PEM (the .p8 as-is) or raw DER (e.g. base64 of a DER key).
	der := p8
	if block, _ := pem.Decode(p8); block != nil {
		der = block.Bytes
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return "", fmt.Errorf("parsing PKCS8 key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return "", fmt.Errorf("key is not ECDSA")
	}

	header := map[string]string{"alg": "ES256", "kid": keyID, "typ": "JWT"}
	now := time.Now()
	payload := map[string]any{
		"iss": issuer,
		"iat": now.Unix(),
		"exp": now.Add(15 * time.Minute).Unix(),
		"aud": "appstoreconnect-v1",
	}

	signingInput := encodeSegment(header) + "." + encodeSegment(payload)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func encodeSegment(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

// do performs an API request and returns the decoded JSON body. It treats any
// status in okStatuses as success; other statuses return an error with the body.
func (c *client) do(method, path string, body any, okStatuses ...int) (map[string]any, int, error) {
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, apiBase+path, reader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)

	var decoded map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &decoded)
	}
	for _, ok := range okStatuses {
		if resp.StatusCode == ok {
			return decoded, resp.StatusCode, nil
		}
	}
	return decoded, resp.StatusCode, fmt.Errorf("%s %s: %d: %s", method, path, resp.StatusCode, raw)
}

// --- API operations ---

// certificates returns every certificate visible to the API key.
func (c *client) certificates() ([]map[string]any, error) {
	res, _, err := c.do("GET", "/v1/certificates?limit=200", nil, 200)
	if err != nil {
		return nil, err
	}
	return dataList(res), nil
}

// certIDsByPrefix returns the ids of certificates whose name starts with prefix.
// Matching is by name, not certificateType: the API mislabels newer (G2)
// Developer ID Application certs (e.g. as DEVELOPER_ID_KEXT_G2). All matches are
// included in the profile so signing can pick whichever cert's private key is in
// the local keychain.
func certIDsByPrefix(certs []map[string]any, prefix string) []string {
	var ids []string
	for _, d := range certs {
		if strings.HasPrefix(attrString(d, "name"), prefix) {
			ids = append(ids, stringField(d, "id"))
		}
	}
	return ids
}

// ensureDevice registers this Mac (by its provisioning UDID) and returns the ASC
// device id, reusing an existing registration. Development profiles must list a
// device; devices can't be deleted via the API, so we look one up before
// creating it.
func (c *client) ensureDevice() (string, error) {
	udid, err := provisioningUDID()
	if err != nil {
		return "", err
	}
	res, _, err := c.do("GET", "/v1/devices?filter[udid]="+udid+"&limit=200", nil, 200)
	if err != nil {
		return "", err
	}
	for _, d := range dataList(res) {
		if attrString(d, "udid") == udid {
			return stringField(d, "id"), nil
		}
	}

	name, _ := os.Hostname()
	if name == "" {
		name = "greywatch-dev-mac"
	}
	body := map[string]any{"data": map[string]any{
		"type": "devices",
		"attributes": map[string]any{
			"name":     name,
			"platform": "MAC_OS",
			"udid":     udid,
		},
	}}
	created, _, err := c.do("POST", "/v1/devices", body, 201)
	if err != nil {
		return "", err
	}
	d, ok := created["data"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("device create returned no data")
	}
	fmt.Printf("registered device %q (%s)\n", name, udid)
	return stringField(d, "id"), nil
}

// provisioningUDID reads this Mac's provisioning UDID from system_profiler
// (Apple Silicon), falling back to the Hardware UUID (Intel) — whichever the
// Developer Portal expects when registering a Mac.
func provisioningUDID() (string, error) {
	out, err := exec.Command("system_profiler", "SPHardwareDataType").Output()
	if err != nil {
		return "", fmt.Errorf("system_profiler: %w", err)
	}
	for _, key := range []string{"Provisioning UDID", "Hardware UUID"} {
		for _, line := range strings.Split(string(out), "\n") {
			if i := strings.Index(line, key+":"); i >= 0 {
				if v := strings.TrimSpace(line[i+len(key)+1:]); v != "" {
					return v, nil
				}
			}
		}
	}
	return "", fmt.Errorf("no Provisioning UDID or Hardware UUID in system_profiler output")
}

// writeProfile installs a provisioning profile under name into every dest dir.
func writeProfile(dests []string, name string, content []byte) error {
	for _, dest := range dests {
		out := filepath.Join(dest, name+".provisionprofile")
		if err := os.WriteFile(out, content, 0o644); err != nil {
			return err
		}
		fmt.Printf("installed %s -> %s\n", name, out)
	}
	return nil
}

func (c *client) ensureBundleID(identifier, name string) (string, error) {
	q := "/v1/bundleIds?filter[identifier]=" + identifier + "&limit=200"
	res, _, err := c.do("GET", q, nil, 200)
	if err != nil {
		return "", err
	}
	for _, d := range dataList(res) {
		if attrString(d, "identifier") == identifier {
			return stringField(d, "id"), nil
		}
	}

	// Not found; create it.
	body := map[string]any{"data": map[string]any{
		"type": "bundleIds",
		"attributes": map[string]any{
			"identifier": identifier,
			"name":       name,
			"platform":   "MAC_OS",
		},
	}}
	created, _, err := c.do("POST", "/v1/bundleIds", body, 201)
	if err != nil {
		return "", err
	}
	if d, ok := created["data"].(map[string]any); ok {
		fmt.Printf("created bundle id %s\n", identifier)
		return stringField(d, "id"), nil
	}
	return "", fmt.Errorf("bundle id create returned no data")
}

func (c *client) ensureCapability(bundleID, capabilityType string) error {
	body := map[string]any{"data": map[string]any{
		"type":       "bundleIdCapabilities",
		"attributes": map[string]any{"capabilityType": capabilityType},
		"relationships": map[string]any{
			"bundleId": map[string]any{"data": map[string]any{"type": "bundleIds", "id": bundleID}},
		},
	}}
	// 201 = enabled now, 409 = already enabled.
	_, status, err := c.do("POST", "/v1/bundleIdCapabilities", body, 201, 409)
	if err != nil {
		return err
	}
	if status == 201 {
		fmt.Printf("enabled %s capability\n", capabilityType)
	}
	return nil
}

// recreateProfile (re)creates a profile of profileType for bundleID, authorizing
// certIDs (and deviceIDs, for device-scoped MAC_APP_DEVELOPMENT profiles), and
// returns its bytes. profileType is MAC_APP_DIRECT (Developer ID) or
// MAC_APP_DEVELOPMENT (Apple Development).
func (c *client) recreateProfile(name, bundleID, profileType string, certIDs, deviceIDs []string) ([]byte, error) {
	// Delete any existing profile with this name so the run is idempotent.
	res, _, err := c.do("GET", "/v1/profiles?filter[name]="+name+"&limit=200", nil, 200)
	if err != nil {
		return nil, err
	}
	for _, d := range dataList(res) {
		if attrString(d, "name") == name {
			if _, _, err := c.do("DELETE", "/v1/profiles/"+stringField(d, "id"), nil, 204); err != nil {
				return nil, fmt.Errorf("deleting stale profile: %w", err)
			}
		}
	}

	certData := make([]any, 0, len(certIDs))
	for _, id := range certIDs {
		certData = append(certData, map[string]any{"type": "certificates", "id": id})
	}
	relationships := map[string]any{
		"bundleId":     map[string]any{"data": map[string]any{"type": "bundleIds", "id": bundleID}},
		"certificates": map[string]any{"data": certData},
	}
	if len(deviceIDs) > 0 {
		devData := make([]any, 0, len(deviceIDs))
		for _, id := range deviceIDs {
			devData = append(devData, map[string]any{"type": "devices", "id": id})
		}
		relationships["devices"] = map[string]any{"data": devData}
	}
	body := map[string]any{"data": map[string]any{
		"type": "profiles",
		"attributes": map[string]any{
			"name":        name,
			"profileType": profileType,
		},
		"relationships": relationships,
	}}
	created, _, err := c.do("POST", "/v1/profiles", body, 201)
	if err != nil {
		return nil, err
	}
	d, ok := created["data"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("profile create returned no data")
	}
	content := attrString(d, "profileContent")
	if content == "" {
		return nil, fmt.Errorf("profile create returned no profileContent")
	}
	return base64.StdEncoding.DecodeString(content)
}

// --- helpers ---

func expandHome(path string) string {
	if path == "~" || len(path) >= 2 && path[:2] == "~/" {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[1:])
		}
	}
	return path
}

// profileDirs returns every directory a provisioning profile must be installed
// into, creating each. Xcode 16+ reads from ~/Library/Developer/Xcode/UserData/
// Provisioning Profiles; older Xcode (and some other tooling) reads the legacy
// ~/Library/MobileDevice/Provisioning Profiles. Install into both so the build
// works regardless of Xcode version.
func profileDirs() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	dirs := []string{
		filepath.Join(home, "Library", "Developer", "Xcode", "UserData", "Provisioning Profiles"),
		filepath.Join(home, "Library", "MobileDevice", "Provisioning Profiles"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	return dirs, nil
}

func dataList(m map[string]any) []map[string]any {
	arr, _ := m["data"].([]any)
	out := make([]map[string]any, 0, len(arr))
	for _, v := range arr {
		if d, ok := v.(map[string]any); ok {
			out = append(out, d)
		}
	}
	return out
}

func stringField(d map[string]any, key string) string {
	s, _ := d[key].(string)
	return s
}

func attrString(d map[string]any, key string) string {
	attrs, _ := d["attributes"].(map[string]any)
	s, _ := attrs[key].(string)
	return s
}

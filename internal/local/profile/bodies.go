package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// Body capture settings: the desktop app turns body capture
// on for all hosts or for one program without JSON editing. The edits work
// on the file's JSON objects: keys keep their order and values the user
// wrote stay as they are; only the touched fields change (the whitespace
// is re-indented).

// BodiesPrefix starts the id of a profile added for body capture alone.
const BodiesPrefix = "bodies:"

// BodyApp is a user profile with body capture for all of its hosts
// (capture_bodies and no body_hosts). The match is its first rule.
type BodyApp struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	SigningID string `json:"signing_id,omitempty"`
	TeamID    string `json:"team_id,omitempty"`
	Path      string `json:"path,omitempty"`
	// Created: a bodies:<slug> profile added by the settings (removing the
	// app removes it).
	Created bool `json:"created"`
}

// BodyCapture is the capture state of a layer file that the settings
// switches change: body capture and the default profile's file reads.
type BodyCapture struct {
	// AllBodies is the default profile's capture_all_bodies.
	AllBodies bool `json:"all_bodies"`
	// AllReads is the default profile's fs_reads: reads of every file by
	// the programs that no user profile owns (off).
	AllReads bool `json:"all_reads"`
	// ReadsOff are the user profiles (names, else ids) without fs_reads
	// that the switch does not change: their programs keep their own
	// setting, so AllReads does not reach them. A bodies: profile that
	// follows the switch is not listed.
	ReadsOff []string `json:"reads_off"`
	// DefaultDisabled: the default profile is off (default_profile.disabled),
	// so AllReads and AllBodies have no effect.
	DefaultDisabled bool `json:"default_disabled,omitempty"`
	// MaxBodyBytes is the most that is kept of one body (File.BodyLimit). It is
	// always sent; omitempty makes it optional in the app, because a host from
	// before this setting does not send it.
	MaxBodyBytes int       `json:"max_body_bytes,omitempty"`
	Apps         []BodyApp `json:"apps"`
	// App (capture.get with a session): the id of the app in Apps whose
	// profile owns that process (first match), "" when none does.
	App string `json:"app,omitempty"`
	// Owner (capture.get with a session): who decides that process's
	// bodies, so the switch shows what capture really does.
	Owner *BodyOwner `json:"owner,omitempty"`
}

// BodyOwner is the profile that owns a program and what it captures.
type BodyOwner struct {
	// ID: the owning user profile, "" for the default profile.
	ID string `json:"id"`
	// Bodies: "all" (capture_bodies for all hosts), "hosts" (a body_hosts
	// list, set in Profiles), "default" (the default profile: AI hosts, or
	// every host with all_bodies), "none" (a user profile without bodies).
	Bodies string `json:"bodies" ts:"\"all\" | \"hosts\" | \"default\" | \"none\""`
	// Ambiguous: a profile that may own the program through a script rule
	// (the stored identity has no script): the switch cannot decide.
	Ambiguous string `json:"ambiguous,omitempty"`
}

// BodyCapturePut is capture.put: only the fields it carries change.
type BodyCapturePut struct {
	// AllBodies sets the default profile's capture_all_bodies (nil: as is).
	AllBodies *bool `json:"all_bodies,omitempty"`
	// AllReads sets the default profile's fs_reads (nil: as is).
	AllReads *bool `json:"all_reads,omitempty"`
	// MaxBodyBytes sets the most that is kept of one body (nil: as is).
	MaxBodyBytes *int `json:"max_body_bytes,omitempty"`
	// Remove turns these apps off (ids from BodyCapture.Apps).
	Remove []string `json:"remove,omitempty"`
}

// ErrNotEditable: the switch cannot make this change safely; the user
// edits the profiles file (Profiles) instead. The error says why.
var ErrNotEditable = errors.New("profile: change it in Profiles")

// createdKeys are the keys of a profile the switch adds (removing the app
// removes such a profile; one the user extended only loses its bodies).
var createdKeys = map[string]bool{
	"id": true, "name": true, "rules": true, "capture_bodies": true,
	"exclude_hosts": true, "exclude_paths": true, "fs_reads": true,
}

// editable refuses a file whose keys differ in case from the schema's
// (Parse accepts "Profiles", this editor would not see it).
func editable(top *jsonObject) error {
	check := func(o *jsonObject, where string) error {
		for _, k := range o.keys {
			if k != strings.ToLower(k) {
				return fmt.Errorf("%w: key %q in %s is not lower case", ErrNotEditable, k, where)
			}
		}
		return nil
	}
	if err := check(top, "the file"); err != nil {
		return err
	}
	if top.has("default_profile") {
		d, err := top.object("default_profile")
		if err != nil {
			return err
		}
		if err := check(d, "default_profile"); err != nil {
			return err
		}
	}
	ps, err := top.profiles()
	if err != nil {
		return err
	}
	for _, p := range ps {
		if err := check(p, "profile "+p.id()); err != nil {
			return err
		}
	}
	return nil
}

// ErrUnknownApp: a BodyCapture names an app that has no body capture now
// (SetBodyCapture only turns apps off; EnableAppBodies turns one on).
var ErrUnknownApp = errors.New("profile: app has no body capture (turn it on for a process)")

// emptyFile is the layer of a missing file.
var emptyFile = []byte(`{"version": 1}`)

// BodyCaptureOf reads the body capture state of a layer file (nil or
// empty: no file).
func BodyCaptureOf(data []byte) (BodyCapture, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = emptyFile
	}
	f, err := Parse(data)
	if err != nil {
		return BodyCapture{}, err
	}
	out := BodyCapture{
		AllBodies: f.Default.CaptureAllBodies, AllReads: f.Default.FsReads,
		DefaultDisabled: f.Default.Disabled, ReadsOff: []string{}, Apps: []BodyApp{},
		MaxBodyBytes: f.BodyLimit(),
	}
	follow := readsFollowers(data)
	for _, p := range f.Profiles {
		if !p.FsReads && !follow[p.ID] {
			n := p.Name
			if n == "" {
				n = p.ID
			}
			out.ReadsOff = append(out.ReadsOff, n)
		}
		if !p.CaptureBodies || len(p.BodyHosts) > 0 {
			continue
		}
		a := BodyApp{ID: p.ID, Name: p.Name, Created: strings.HasPrefix(p.ID, BodiesPrefix)}
		if a.Name == "" {
			a.Name = p.ID
		}
		if len(p.Rules) > 0 {
			r := p.Rules[0]
			a.SigningID, a.TeamID, a.Path = r.SigningID, r.TeamID, r.Path
		}
		out.Apps = append(out.Apps, a)
	}
	return out, nil
}

// readsFollowers are the ids of the bodies: profiles that the switch made
// and that hold only its keys: SetBodyCapture sets their fs_reads with the
// default profile's. A file the editor cannot read has none.
func readsFollowers(data []byte) map[string]bool {
	out := map[string]bool{}
	top, err := decodeLayer(data)
	if err != nil {
		return out
	}
	ps, err := top.profiles()
	if err != nil {
		return out
	}
	for _, p := range ps {
		if id := p.id(); strings.HasPrefix(id, BodiesPrefix) && onlyKeys(p, createdKeys) {
			out[id] = true
		}
	}
	return out
}

// SetBodyCapture returns data with put applied: all_bodies (when given)
// sets the default profile's capture_all_bodies, all_reads its fs_reads
// (and that of each bodies: profile the switch added), max_body_bytes the
// file's body size limit; each app in Remove is
// turned off: a bodies: profile that still holds only what the switch put
// in is removed, any other profile keeps everything with capture_bodies
// off. An app in Remove without body capture now is ErrUnknownApp. The
// result is validated.
func SetBodyCapture(data []byte, put BodyCapturePut) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = emptyFile
	}
	cur, err := BodyCaptureOf(data)
	if err != nil {
		return nil, err
	}
	off := map[string]bool{}
	for _, id := range put.Remove {
		found := false
		for _, c := range cur.Apps {
			found = found || c.ID == id
		}
		if !found {
			return nil, fmt.Errorf("%w: %q", ErrUnknownApp, id)
		}
		off[id] = true
	}
	top, err := decodeLayer(data)
	if err != nil {
		return nil, err
	}
	if err := editable(top); err != nil {
		return nil, err
	}
	if put.AllBodies != nil || put.AllReads != nil {
		def, err := top.object("default_profile")
		if err != nil {
			return nil, err
		}
		if put.AllBodies != nil {
			def.setFlag("capture_all_bodies", *put.AllBodies)
		}
		if put.AllReads != nil {
			def.setFlag("fs_reads", *put.AllReads)
		}
		if len(def.keys) > 0 || top.has("default_profile") {
			if err := top.setObject("default_profile", def); err != nil {
				return nil, err
			}
		}
	}
	if n := put.MaxBodyBytes; n != nil {
		// The default is not written, so a file without the setting stays so.
		if *n == DefaultMaxBodyBytes {
			top.del("max_body_bytes")
		} else {
			top.set("max_body_bytes", json.RawMessage(strconv.Itoa(*n)))
		}
	}
	profiles, err := top.profiles()
	if err != nil {
		return nil, err
	}
	kept := profiles[:0]
	for _, p := range profiles {
		id := p.id()
		// A profile the body switch added copies the default profile's
		// file-read setting (EnableAppBodies): it follows the switch.
		if put.AllReads != nil && strings.HasPrefix(id, BodiesPrefix) && onlyKeys(p, createdKeys) { // readsFollowers
			p.setFlag("fs_reads", *put.AllReads)
		}
		if !off[id] {
			kept = append(kept, p)
			continue
		}
		if strings.HasPrefix(id, BodiesPrefix) && onlyKeys(p, createdKeys) {
			continue
		}
		p.setFlag("capture_bodies", false)
		kept = append(kept, p)
	}
	if err := top.setProfiles(kept); err != nil {
		return nil, err
	}
	out, err := top.encode()
	if err != nil {
		return nil, err
	}
	if _, err := Parse(out); err != nil {
		return nil, err
	}
	return out, nil
}

// onlyKeys reports whether every key of o is in allowed.
func onlyKeys(o *jsonObject, allowed map[string]bool) bool {
	for _, k := range o.keys {
		if !allowed[k] {
			return false
		}
	}
	return true
}

// EnableAppBodies returns data with body capture on for the program id
// (from a process: signing id, team id, path; CDHash may be set) and the
// profile id that now has it. The first user profile whose rules match id
// gets capture_bodies (its body_hosts are cleared): a profile added after
// it would never match (first match wins). Else a profile
// "bodies:<slug>" matching the program is added: signing id (with the
// team id when known), else team id, else the path. name names the added
// profile. fold compares paths without case (as Options.FoldCase).
func EnableAppBodies(data []byte, id engine.Identity, name string, fold bool) ([]byte, string, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = emptyFile
	}
	f, err := Parse(data)
	if err != nil {
		return nil, "", err
	}
	top, err := decodeLayer(data)
	if err != nil {
		return nil, "", err
	}
	if err := editable(top); err != nil {
		return nil, "", err
	}
	profiles, err := top.profiles()
	if err != nil {
		return nil, "", err
	}
	i, amb := matchUserProfile(f, id, fold)
	if amb != "" {
		return nil, "", fmt.Errorf("%w: profile %q may own this program through its script rule", ErrNotEditable, amb)
	}
	if i >= 0 {
		if len(f.Profiles[i].BodyHosts) > 0 {
			// Clearing the list would widen capture to every host.
			return nil, "", fmt.Errorf("%w: profile %q keeps bodies for listed hosts (body_hosts)", ErrNotEditable, f.Profiles[i].ID)
		}
		p := profiles[i]
		p.setFlag("capture_bodies", true)
		if err := top.setProfiles(profiles); err != nil {
			return nil, "", err
		}
		out, err := top.encode()
		return out, f.Profiles[i].ID, err
	}
	var rule engine.MatchRule
	var slugFrom string
	switch {
	case id.SigningID != "":
		rule = engine.MatchRule{SigningID: id.SigningID, TeamID: id.TeamID}
		slugFrom = id.SigningID
	case id.TeamID != "":
		rule = engine.MatchRule{TeamID: id.TeamID}
		slugFrom = id.TeamID
	case id.Path != "":
		rule = engine.MatchRule{Path: escapeGlob(id.Path)}
		slugFrom = id.Path[strings.LastIndexByte(id.Path, '/')+1:]
	default:
		return nil, "", errors.New("profile: the process has no signing id, team id or path to match")
	}
	ids := map[string]bool{}
	for _, p := range f.Profiles {
		ids[p.ID] = true
	}
	pid := BodiesPrefix + slug(slugFrom)
	for n := 2; ids[pid]; n++ {
		pid = BodiesPrefix + slug(slugFrom) + "-" + strconv.Itoa(n)
	}
	if name == "" {
		name = slugFrom
	}
	// The new profile owns the program instead of the default profile: it
	// keeps the default's exclusions and file-read setting (an excluded host was then recorded with bodies).
	np := Profile{
		Application: engine.Application{
			ID: pid, Name: name, Rules: []engine.MatchRule{rule},
			ExcludeHosts: f.Default.ExcludeHosts, ExcludePaths: f.Default.ExcludePaths,
		},
		CaptureBodies: true, FsReads: f.Default.FsReads,
	}
	b, err := json.Marshal(np)
	if err != nil {
		return nil, "", err
	}
	var o jsonObject
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, "", err
	}
	// Only what the profile needs: the engine fields marshal their zero
	// values too.
	small := &jsonObject{}
	for _, k := range []string{"id", "name", "rules", "capture_bodies", "exclude_hosts", "exclude_paths", "fs_reads"} {
		if v, ok := o.vals[k]; ok {
			small.set(k, v)
		}
	}
	if err := top.setProfiles(append(profiles, small)); err != nil {
		return nil, "", err
	}
	out, err := top.encode()
	return out, pid, err
}

// UserProfileFor returns the id of the user profile that owns the program
// id (first match; the default profile is not considered), "" for none.
func (f *File) UserProfileFor(id engine.Identity, fold bool) string {
	if i, _ := matchUserProfile(f, id, fold); i >= 0 {
		return f.Profiles[i].ID
	}
	return ""
}

// BodyOwnerFor says who decides the bodies of the program id.
func (f *File) BodyOwnerFor(id engine.Identity, fold bool) BodyOwner {
	i, amb := matchUserProfile(f, id, fold)
	switch {
	case amb != "":
		return BodyOwner{Bodies: "none", Ambiguous: amb}
	case i < 0:
		return BodyOwner{Bodies: "default"}
	}
	p := f.Profiles[i]
	o := BodyOwner{ID: p.ID, Bodies: "none"}
	if p.CaptureBodies {
		o.Bodies = "all"
		if len(p.BodyHosts) > 0 {
			o.Bodies = "hosts"
		}
	}
	return o
}

// matchUserProfile is the index of the first user profile whose rules
// match id (engine first-match semantics), or -1. id has no script (a
// stored identity): a rule with a script glob that matches on everything
// else may own the program; amb names the first such profile before the
// match (then the owner is not known).
func matchUserProfile(f *File, id engine.Identity, fold bool) (i int, amb string) {
	if fold {
		id.Path, id.Script = strings.ToLower(id.Path), strings.ToLower(id.Script)
	}
	for i, p := range f.Profiles {
		for _, r := range lowerRules(p.Rules, fold) {
			if r.ScriptGlob != "" && id.Script == "" {
				r.ScriptGlob = ""
				if r.Matches(id) {
					return -1, p.ID
				}
				continue
			}
			if r.Matches(id) {
				return i, ""
			}
		}
	}
	return -1, ""
}

// escapeGlob quotes the glob characters of a literal path (rule paths are
// doublestar globs).
func escapeGlob(p string) string {
	var b strings.Builder
	for _, c := range p {
		if strings.ContainsRune(`\*?[]{}`, c) {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// slug is s lowercased with every run of other characters than a-z, 0-9,
// '.', '_' and '-' as one '-', at most 64 bytes ("app" when empty).
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(s) {
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		switch {
		case ok:
			b.WriteRune(c)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= 64 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 64 {
		out = out[:64]
	}
	if out == "" {
		return "app"
	}
	return out
}

// --- order-keeping JSON objects -------------------------------------------------

// jsonObject is a JSON object with its keys in file order and each value
// as written.
type jsonObject struct {
	keys []string
	vals map[string]json.RawMessage
}

func (o *jsonObject) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return errors.New("profile: not a JSON object")
	}
	o.keys, o.vals = nil, map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		k, _ := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if _, dup := o.vals[k]; !dup {
			o.keys = append(o.keys, k)
		}
		o.vals[k] = v
	}
	_, err = dec.Token()
	return err
}

func (o *jsonObject) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		b.WriteByte(':')
		b.Write(o.vals[k])
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func (o *jsonObject) has(k string) bool { _, ok := o.vals[k]; return ok }

func (o *jsonObject) set(k string, v json.RawMessage) {
	if o.vals == nil {
		o.vals = map[string]json.RawMessage{}
	}
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

func (o *jsonObject) del(k string) {
	if _, ok := o.vals[k]; !ok {
		return
	}
	delete(o.vals, k)
	for i, x := range o.keys {
		if x == k {
			o.keys = append(o.keys[:i:i], o.keys[i+1:]...)
			break
		}
	}
}

// setFlag sets k to true, or removes it for false (the fields are
// omitempty).
func (o *jsonObject) setFlag(k string, on bool) {
	if on {
		o.set(k, json.RawMessage("true"))
		return
	}
	o.del(k)
}

func (o *jsonObject) id() string {
	var s string
	_ = json.Unmarshal(o.vals["id"], &s)
	return s
}

// object returns the object at k (empty when absent or null).
func (o *jsonObject) object(k string) (*jsonObject, error) {
	out := &jsonObject{vals: map[string]json.RawMessage{}}
	v, ok := o.vals[k]
	if !ok || string(bytes.TrimSpace(v)) == "null" {
		return out, nil
	}
	if err := json.Unmarshal(v, out); err != nil {
		return nil, fmt.Errorf("profile: %s: %w", k, err)
	}
	return out, nil
}

func (o *jsonObject) setObject(k string, v *jsonObject) error {
	b, err := v.MarshalJSON()
	if err != nil {
		return err
	}
	o.set(k, b)
	return nil
}

func (o *jsonObject) profiles() ([]*jsonObject, error) {
	v, ok := o.vals["profiles"]
	if !ok || string(bytes.TrimSpace(v)) == "null" {
		return nil, nil
	}
	var out []*jsonObject
	if err := json.Unmarshal(v, &out); err != nil {
		return nil, fmt.Errorf("profile: profiles: %w", err)
	}
	return out, nil
}

func (o *jsonObject) setProfiles(ps []*jsonObject) error {
	if len(ps) == 0 {
		if o.has("profiles") {
			o.set("profiles", json.RawMessage("[]"))
		}
		return nil
	}
	b, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	o.set("profiles", b)
	return nil
}

func decodeLayer(data []byte) (*jsonObject, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = emptyFile
	}
	var o jsonObject
	if err := json.Unmarshal(data, &o); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	return &o, nil
}

// encode re-indents the object and validates it as a layer file.
func (o *jsonObject) encode() ([]byte, error) {
	b, err := o.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var compact, out bytes.Buffer
	if err := json.Compact(&compact, b); err != nil {
		return nil, err
	}
	if err := json.Indent(&out, compact.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	if _, err := Parse(out.Bytes()); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

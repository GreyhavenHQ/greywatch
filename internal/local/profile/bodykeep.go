package profile

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
)

// captured is what a layer file records for the programs of one profile that a
// body capture edit can change: bodies and reads of every file.
type captured struct {
	all   bool     // bodies of every host
	ai    bool     // bodies of the AI hosts (the default profile)
	hosts []string // bodies of these hosts too (body_hosts)
	reads bool     // fs_reads
}

func (c captured) bodiesKeep(ref captured) bool {
	if c.all {
		return true
	}
	return !ref.all && (!ref.ai || c.ai) &&
		!slices.ContainsFunc(ref.hosts, func(h string) bool { return !slices.Contains(c.hosts, h) })
}

func (c captured) readsKeep(ref captured) bool { return c.reads || !ref.reads }

func (f *File) defaultCaptured() captured {
	d := f.Default
	if d.Disabled {
		return captured{}
	}
	return captured{all: d.CaptureAllBodies, ai: true, hosts: d.BodyHosts, reads: d.FsReads}
}

// profile is the profile with that id, nil when there is none.
func (f *File) profile(id string) *Profile {
	for i := range f.Profiles {
		if f.Profiles[i].ID == id {
			return &f.Profiles[i]
		}
	}
	return nil
}

// captured is what f records for the programs that now belong to like. ok is
// false when f has that profile for other programs, so it says nothing about
// them. A bodies: profile that f does not have (yet, or no longer) was added
// behind the others: without it its program has the default profile.
func (f *File) captured(like *Profile) (c captured, ok bool) {
	p := f.profile(like.ID)
	if p == nil {
		return f.defaultCaptured(), strings.HasPrefix(like.ID, BodiesPrefix)
	}
	if !reflect.DeepEqual(p.Rules, like.Rules) {
		return captured{}, false
	}
	c.reads = p.FsReads
	if p.CaptureBodies {
		c.all, c.hosts = len(p.BodyHosts) == 0, p.BodyHosts
	}
	return c, true
}

// CaptureKeeps reports whether the layer file after, made from cur by a body
// capture edit (SetBodyCapture), still records at least what cur or one of
// refs records, for the default profile and for each other one, bodies and
// reads each on its own. false when a file does not parse.
func CaptureKeeps(after, cur []byte, refs [][]byte) bool {
	parse := func(b []byte) *File {
		if len(bytes.TrimSpace(b)) == 0 {
			b = emptyFile
		}
		f, err := Parse(b)
		if err != nil {
			return nil
		}
		return f
	}
	a, c := parse(after), parse(cur)
	if a == nil || c == nil {
		return false
	}
	all := []*File{c}
	for _, r := range refs {
		if f := parse(r); f != nil {
			all = append(all, f)
		}
	}
	// A smaller limit cuts bodies that were kept whole.
	if !slices.ContainsFunc(all, func(f *File) bool { return a.BodyLimit() >= f.BodyLimit() }) {
		return false
	}
	keeps := func(now captured, of func(*File) (captured, bool)) bool {
		var bodies, reads bool
		for _, f := range all {
			if ref, ok := of(f); ok {
				bodies = bodies || now.bodiesKeep(ref)
				reads = reads || now.readsKeep(ref)
			}
		}
		return bodies && reads
	}
	if !keeps(a.defaultCaptured(), func(f *File) (captured, bool) { return f.defaultCaptured(), true }) {
		return false
	}
	// The edit adds no profile, so the ones of cur are all.
	for i := range c.Profiles {
		p := &c.Profiles[i]
		now, ok := a.captured(p)
		if !ok || !keeps(now, func(f *File) (captured, bool) { return f.captured(p) }) {
			return false
		}
	}
	return true
}

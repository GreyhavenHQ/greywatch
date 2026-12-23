package profile

import (
	"fmt"
	"testing"
)

func TestCaptureKeeps(t *testing.T) {
	// layer is a file with a default profile and one or more others.
	layer := func(def string, profiles ...string) []byte {
		s := ""
		for i, p := range profiles {
			if i > 0 {
				s += ","
			}
			s += p
		}
		return []byte(fmt.Sprintf(`{"version":1,"default_profile":{%s},"profiles":[%s]}`, def, s))
	}
	prof := func(id, path, rest string) string {
		return fmt.Sprintf(`{"id":%q,"rules":[{"path":%q}]%s}`, id, path, rest)
	}
	const (
		all   = `,"capture_bodies":true`
		hostA = `,"capture_bodies":true,"body_hosts":["a.test"]`
		hosts = `,"capture_bodies":true,"body_hosts":["a.test","b.test"]`
		reads = `,"fs_reads":true`
	)
	none := layer("")
	for _, c := range []struct {
		name       string
		after, cur []byte
		refs       [][]byte
		want       bool
	}{
		{"nothing changed", none, none, nil, true},
		{"no file, default bodies on", layer(`"capture_all_bodies":true`), nil, nil, true},
		{"default bodies off", none, layer(`"capture_all_bodies":true`), nil, false},
		{"default bodies off, were off", none, layer(`"capture_all_bodies":true`), [][]byte{none}, true},
		{"default bodies off, no file before", none, layer(`"capture_all_bodies":true`), [][]byte{nil}, true},
		{"default reads off, were on", none, layer(`"fs_reads":true`), [][]byte{layer(`"fs_reads":true`)}, false},
		{"one back, one less", none, layer(`"fs_reads":true,"capture_all_bodies":true`), [][]byte{layer(`"fs_reads":true`)}, false},
		{"a disabled default does not count", layer(`"disabled":true`), layer(`"disabled":true,"fs_reads":true`), nil, true},

		{"a profile's reads go with the switch", layer("", prof("bodies:x", "/x", all)), layer("", prof("bodies:x", "/x", all+reads)), [][]byte{none}, true},
		{"and were on before", layer("", prof("bodies:x", "/x", all)), layer("", prof("bodies:x", "/x", all+reads)), [][]byte{layer("", prof("bodies:x", "/x", all+reads))}, false},

		{"an added app goes again", none, layer("", prof("bodies:x", "/x", all)), [][]byte{none}, true},
		{"an app that was there", none, layer("", prof("bodies:x", "/x", all)), [][]byte{layer("", prof("bodies:x", "/x", all))}, false},
		{"an added app, default bodies on", layer(`"capture_all_bodies":true`), layer(`"capture_all_bodies":true`, prof("bodies:x", "/x", all)), nil, true},

		{"a profile off, was off", layer("", prof("t", "/t", "")), layer("", prof("t", "/t", all)), [][]byte{layer("", prof("t", "/t", ""))}, true},
		{"a profile off, had a host", layer("", prof("t", "/t", "")), layer("", prof("t", "/t", all)), [][]byte{layer("", prof("t", "/t", hostA))}, false},
		{"back to its host", layer("", prof("t", "/t", hostA)), layer("", prof("t", "/t", all)), [][]byte{layer("", prof("t", "/t", hostA))}, true},
		{"fewer hosts", layer("", prof("t", "/t", hostA)), layer("", prof("t", "/t", hosts)), nil, false},
		{"more hosts", layer("", prof("t", "/t", hosts)), layer("", prof("t", "/t", hostA)), nil, true},

		{"the profile had other programs", layer("", prof("t", "/t", "")), layer("", prof("t", "/t", all)), [][]byte{layer("", prof("t", "/other", ""))}, false},
		{"a new profile that is not the switch's", layer("", prof("t", "/t", "")), layer("", prof("t", "/t", all)), [][]byte{none}, false},
		{"one of two profiles less", layer("", prof("t", "/t", all), prof("u", "/u", "")), layer("", prof("t", "/t", all), prof("u", "/u", all)), [][]byte{layer("", prof("t", "/t", ""), prof("u", "/u", all))}, false},

		{"a broken result", []byte("{"), none, nil, false},
		{"a broken reference is none", none, layer(`"fs_reads":true`), [][]byte{[]byte("{")}, false},
	} {
		if got := CaptureKeeps(c.after, c.cur, c.refs); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

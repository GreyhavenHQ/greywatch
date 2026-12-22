package keylogctl

import "testing"

func TestNodeOptions(t *testing.T) {
	const p = `/var/lib/greywatch/state/keylog/1000/keylog.txt`
	opt := NodeOption(p)
	if opt != "--tls-keylog="+p || NodeOption(`/home/First Last/k.txt`) != "" || NodeOption("") != "" {
		t.Fatalf("NodeOption: %q", opt)
	}
	for _, tc := range []struct{ cur, added string }{
		{"", opt},
		{"--max-old-space-size=4096", "--max-old-space-size=4096 " + opt},
		{"--max-old-space-size=4096 " + opt, "--max-old-space-size=4096 " + opt},
	} {
		got, _ := AddNodeOption(tc.cur, opt)
		if got != tc.added {
			t.Errorf("add to %q: %q", tc.cur, got)
		}
		back, changed := RemoveNodeOption(got, opt)
		want := tc.cur
		if tc.cur == tc.added { // ours was already there
			want = "--max-old-space-size=4096"
		}
		if !changed || back != want {
			t.Errorf("remove from %q: %q %v", got, back, changed)
		}
	}
	if s, changed := RemoveNodeOption("--inspect", opt); changed || s != "--inspect" {
		t.Errorf("remove absent: %q %v", s, changed)
	}
	if s, changed := AddNodeOption("--inspect", ""); changed || s != "--inspect" {
		t.Errorf("add empty: %q %v", s, changed)
	}
}

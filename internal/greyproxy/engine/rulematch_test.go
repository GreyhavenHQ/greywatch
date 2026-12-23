package engine

import "testing"

// The indexed matchers name the deciding rule and agree with the verdicts.
func TestRuleMatchIndexes(t *testing.T) {
	a := &Application{DefaultAction: ActionDeny, AccessRules: []AccessRule{
		{Action: ActionAllow, Hosts: []string{"api.example.com"}, Methods: []string{"GET"}},
		{Action: ActionAllow, Hosts: []string{"*.example.com"}},
	}}
	for _, c := range []struct {
		host string
		v    Verdict
		i    int
	}{{"api.example.com", VerdictNeedMITM, 0}, {"cdn.example.com", VerdictAllow, 1}, {"other.test", VerdictDeny, -1}} {
		if v, i := a.ConnRuleMatch(c.host); v != c.v || i != c.i {
			t.Errorf("ConnRuleMatch(%s) = %v %d, want %v %d", c.host, v, i, c.v, c.i)
		}
	}
	if v, i := a.HTTPRuleMatch("api.example.com", "GET", "/x"); v != VerdictAllow || i != 0 {
		t.Errorf("HTTPRuleMatch GET = %v %d", v, i)
	}
	if v, i := a.HTTPRuleMatch("api.example.com", "POST", "/x"); v != VerdictAllow || i != 1 {
		t.Errorf("HTTPRuleMatch POST = %v %d", v, i)
	}
	if v, i := a.HTTPRuleMatch("other.test", "GET", "/x"); v != VerdictDeny || i != -1 {
		t.Errorf("HTTPRuleMatch other = %v %d", v, i)
	}
	fs := []FsAccessRule{{Action: ActionAllow, Paths: []string{"/home/u/.ssh/known_hosts"}}, {Action: ActionDeny, Paths: []string{"/home/u/.ssh"}, Ops: []string{"read"}}}
	if v, i := FsRuleMatch(fs, "/home/u/.ssh/id_rsa", "readwrite"); v != VerdictDeny || i != 1 {
		t.Errorf("FsRuleMatch id_rsa = %v %d", v, i)
	}
	if v, i := FsRuleMatch(fs, "/home/u/.ssh/known_hosts", "read"); v != VerdictAllow || i != 0 {
		t.Errorf("FsRuleMatch known_hosts = %v %d", v, i)
	}
	if v, i := FsRuleMatch(fs, "/tmp/x", "read"); v != VerdictObserve || i != -1 {
		t.Errorf("FsRuleMatch /tmp = %v %d", v, i)
	}
}

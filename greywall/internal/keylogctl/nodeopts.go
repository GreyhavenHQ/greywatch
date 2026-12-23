package keylogctl

import "strings"

// NodeOption is our NODE_OPTIONS entry for the key file at path; "" when
// the path has whitespace (Node splits NODE_OPTIONS on it).
func NodeOption(path string) string {
	if path == "" || strings.ContainsAny(path, " \t\r\n") {
		return ""
	}
	return "--tls-keylog=" + path
}

// AddNodeOption returns cur with opt added (cur kept as the user set it),
// and whether it changed.
func AddNodeOption(cur, opt string) (string, bool) {
	if opt == "" {
		return cur, false
	}
	for _, f := range strings.Fields(cur) {
		if f == opt {
			return cur, false
		}
	}
	if strings.TrimSpace(cur) == "" {
		return opt, true
	}
	return strings.TrimRight(cur, " \t") + " " + opt, true
}

// RemoveNodeOption returns cur without opt, and whether it changed; ""
// means the variable can go.
func RemoveNodeOption(cur, opt string) (string, bool) {
	if opt == "" {
		return cur, false
	}
	fields := strings.Fields(cur)
	out := fields[:0]
	changed := false
	for _, f := range fields {
		if f == opt {
			changed = true
			continue
		}
		out = append(out, f)
	}
	if !changed {
		return cur, false
	}
	return strings.Join(out, " "), true
}

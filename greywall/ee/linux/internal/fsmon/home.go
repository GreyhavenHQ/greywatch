package fsmon

import (
	"context"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/childproc"
)

// homeForUID resolves a uid's home directory, cached. "" when the uid has no
// passwd entry.
func (m *Monitor) homeForUID(uid uint32) string {
	m.homeMu.Lock()
	if h, ok := m.homeByUID[uid]; ok {
		m.homeMu.Unlock()
		return h
	}
	m.homeMu.Unlock()
	home := m.lookupHome(uid)
	// Do not cache a missing passwd entry: a newly provisioned account must
	// be found on the next attempt.
	if home != "" {
		m.homeMu.Lock()
		m.homeByUID[uid] = home
		m.homeMu.Unlock()
	}
	return home
}

// The static build reads only /etc/passwd. Fall back to getent so NSS users
// (LDAP, sssd) resolve too.
func defaultHome(uid uint32) string {
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return u.HomeDir
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := childproc.Output(ctx, "getent", "passwd", id) // via the helper: see childproc
	if err != nil {
		return ""
	}
	fields := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(fields) < 7 || fields[2] != id || !strings.HasPrefix(fields[5], "/") {
		return ""
	}
	return fields[5]
}

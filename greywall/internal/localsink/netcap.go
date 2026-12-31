package localsink

import (
	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/netcap"
	"github.com/GreyhavenHQ/greywatch/internal/local/api"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/host"
)

// Bypass is the learned MITM bypass per user: each
// user's set lives in that user's store, and a newly learned entry is
// saved and sent to the user's app as a notice (notice may be nil).
func Bypass(users *host.Users, notice func(uid uint32, n api.Notice)) netcap.LocalBypass {
	return netcap.LocalBypass{
		For: func(uid uint32) *bypass.Learned {
			if u := users.Get(uid); u != nil {
				return u.Learned
			}
			return nil
		},
		OnLearned: func(uid uint32, e bypass.Entry) {
			u := users.Get(uid)
			if u == nil {
				return
			}
			if err := u.Learn(e); err != nil {
				logx.Logf(logx.Core, "learned bypass uid %d: %v", uid, err)
			}
			if notice != nil {
				notice(uid, api.Notice{TS: e.Since, Kind: "bypass_learned", Exe: e.Exe, Host: e.Host, Reason: string(e.Reason), Vars: e.Vars})
			}
		},
		OnRetried: func(uid uint32, e bypass.Entry) {
			if u := users.Get(uid); u != nil {
				if err := u.Learn(e); err != nil {
					logx.Logf(logx.Core, "learned bypass uid %d: %v", uid, err)
				}
			}
		},
		OnEnded: func(uid uint32, e bypass.Entry, at int64) {
			u := users.Get(uid)
			if u == nil {
				return
			}
			if err := u.Forget(e.Exe, e.Host, at); err != nil {
				logx.Logf(logx.Core, "learned bypass uid %d: %v", uid, err)
			}
		},
	}
}

// Audit stores a user's capture audit events in that user's store.
func Audit(users *host.Users) netcap.LocalAudit {
	return func(uid uint32, e audit.Event) {
		if u := users.Get(uid); u != nil {
			u.Writer.Audit(e)
		}
	}
}

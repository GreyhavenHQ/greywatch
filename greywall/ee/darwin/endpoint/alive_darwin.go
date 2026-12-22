package main

/*
#include <errno.h>
#include <libproc.h>
#include <mach/mach.h>
#include <sys/proc.h>
#include <sys/proc_info.h>

// gw_pid_incarnation reads pid's live pidversion into *pv. Returns 1 when
// set, 0 when there is no such process (ESRCH) or only a zombie, -1 when it
// cannot tell (another user's process, or any other failure: the writer
// stores an inferred exit on a 0). The audit token is read without libbsm
// (the host app does not link it): pidversion is val[7], as in
// audit_token_to_pidversion.
static int gw_pid_incarnation(pid_t pid, uint32_t *pv) {
    struct proc_bsdshortinfo si;
    // PROC_PIDT_SHORTBSDINFO works for any user's process.
    if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &si, sizeof(si)) != (int)sizeof(si)) return errno == ESRCH ? 0 : -1;
    if (si.pbsi_status == SZOMB) return 0;
    mach_port_name_t task = MACH_PORT_NULL;
    if (task_name_for_pid(mach_task_self(), pid, &task) != KERN_SUCCESS) return -1;
    audit_token_t tok;
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t kr = task_info(task, TASK_AUDIT_TOKEN, (task_info_t)&tok, &count);
    mach_port_deallocate(mach_task_self(), task);
    if (kr != KERN_SUCCESS) return -1;
    *pv = tok.val[7];
    return 1;
}
*/
import "C"

import (
	"strconv"
	"strings"
	"syscall"
)

// api.Config.Alive on macOS. A session is
// "<boot>:<pid>:<pidversion>" (esfcore's sessionID, the NE's net frames);
// its process runs iff this boot's pid has that pidversion now.

// bootSession is kern.bootsessionuuid, the boot part of this boot's sessions.
var bootSession = func() string {
	s, _ := syscall.Sysctl("kern.bootsessionuuid")
	return s
}()

// pidIncarnation reads a live pid's pidversion: state 1 = pv set, 0 = no
// such process, -1 = cannot tell (a variable so tests can stub it).
var pidIncarnation = func(pid int32) (pv uint32, state int) {
	var v C.uint32_t
	st := int(C.gw_pid_incarnation(C.pid_t(pid), &v))
	return uint32(v), st
}

// sessionAlive reports whether session's process runs now; known=false when
// the session cannot be read or the process cannot be checked.
func sessionAlive(session string) (alive, known bool) {
	j := strings.LastIndexByte(session, ':')
	if j < 0 {
		return false, false
	}
	i := strings.LastIndexByte(session[:j], ':')
	if i < 0 {
		return false, false
	}
	pid, err1 := strconv.ParseInt(session[i+1:j], 10, 32)
	pv, err2 := strconv.ParseUint(session[j+1:], 10, 32)
	if err1 != nil || err2 != nil || pid <= 0 {
		return false, false
	}
	if bootSession == "" {
		return false, false
	}
	if session[:i] != bootSession {
		return false, true // another boot: long gone
	}
	live, state := pidIncarnation(int32(pid))
	switch {
	case state == 0:
		return false, true
	case state < 0:
		return false, false
	case pv == 0:
		// A seeded frame session (pidversion unknown): the pid runs, but
		// maybe not as that process.
		return false, false
	default:
		return live == uint32(pv), true
	}
}

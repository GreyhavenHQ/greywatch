//go:build darwin && cgo

package usage

/*
#include <libproc.h>
#include <mach/mach_time.h>
#include <sys/resource.h>
#include <unistd.h>

// gw_usage_self reads this process's CPU time (ns) and physical footprint.
// ri_user_time and ri_system_time count mach ticks (not ns on Apple silicon).
static int gw_usage_self(unsigned long long *cpu_ns, unsigned long long *mem) {
    struct rusage_info_v4 ri;
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t *)&ri) != 0) return -1;
    mach_timebase_info_data_t tb;
    mach_timebase_info(&tb);
    unsigned long long ticks = ri.ri_user_time + ri.ri_system_time;
    *cpu_ns = (unsigned long long)((double)ticks * tb.numer / tb.denom);
    *mem = ri.ri_phys_footprint;
    return 0;
}
*/
import "C"

import (
	"errors"
	"os"
	"time"
)

// Self samples this process: CPU time and the physical footprint
// (proc_pid_rusage), as Activity Monitor shows them.
func Self(name string) (Sample, error) {
	var cpu, mem C.ulonglong
	if C.gw_usage_self(&cpu, &mem) != 0 {
		return Sample{}, errors.New("proc_pid_rusage failed")
	}
	return Sample{Name: name, PID: os.Getpid(), CPU: time.Duration(cpu), Mem: uint64(mem), At: time.Now()}, nil
}

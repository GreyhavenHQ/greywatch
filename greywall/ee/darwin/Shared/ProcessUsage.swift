import Darwin
import Foundation

/// This process's CPU time and memory, for
/// the app's sidebar. The system extensions run as root, so the host app (a
/// user process) cannot read their usage: each extension reports its own on
/// the host's poll, and the host passes it to the local API
/// (endpoint_ext_usage).
enum ProcessUsage {
    /// The names the app shows, one per extension.
    static let networkExtension = "Network extension"
    static let fileExtension = "File extension"

    /// `{"pid", "cpu_ns", "mem", "at_ns"}`: the CPU time (user and system)
    /// since the process started, its physical footprint (Activity Monitor's
    /// Memory), and when it was read on CLOCK_UPTIME_RAW (one clock for all
    /// processes: the host times the sample by it, not by when the reply
    /// came). Empty when proc_pid_rusage fails.
    static func selfReport() -> Data {
        var info = rusage_info_v4()
        let rc = withUnsafeMutablePointer(to: &info) { p in
            p.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) {
                proc_pid_rusage(getpid(), RUSAGE_INFO_V4, $0)
            }
        }
        guard rc == 0 else { return Data() }
        // The times count mach ticks, which are not nanoseconds on Apple silicon.
        var tb = mach_timebase_info_data_t()
        mach_timebase_info(&tb)
        let ticks = Double(info.ri_user_time) + Double(info.ri_system_time)
        let ns = UInt64(ticks * Double(tb.numer) / Double(tb.denom))
        let obj: [String: UInt64] = [
            "pid": UInt64(getpid()), "cpu_ns": ns, "mem": info.ri_phys_footprint,
            "at_ns": clock_gettime_nsec_np(CLOCK_UPTIME_RAW),
        ]
        return (try? JSONSerialization.data(withJSONObject: obj)) ?? Data()
    }

    /// Merge the self report into a JSON object as `"proc"` (the ES
    /// extension's fsStats). Returns `json` unchanged when it is not an object.
    static func addSelfReport(to json: Data) -> Data {
        let mine = selfReport()
        guard !mine.isEmpty, let me = try? JSONSerialization.jsonObject(with: mine) else { return json }
        var obj: [String: Any] = [:]
        if !json.isEmpty {
            guard let o = try? JSONSerialization.jsonObject(with: json) as? [String: Any] else { return json }
            obj = o
        }
        obj["proc"] = me
        return (try? JSONSerialization.data(withJSONObject: obj)) ?? json
    }
}

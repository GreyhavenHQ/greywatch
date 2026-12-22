//! CPU and memory of Greywatch's own processes, for the
//! sidebar. The host reports its processes (usage.get: on macOS also the
//! system extensions); this shell measures its own: the window process, its
//! web view processes and its children (greywatch-ai runs). The UI asks
//! about once a second.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// How long the host may take to answer: the UI asks again soon.
const HOST_TIMEOUT: Duration = Duration::from_secs(3);
/// A sample closer than this to the last one keeps the last rate.
const MIN_INTERVAL: Duration = Duration::from_millis(200);
/// A process not sampled for this long is forgotten (it exited).
const FORGET: Duration = Duration::from_secs(60);

/// One reading of one process.
#[derive(Debug, Clone)]
pub struct Sample {
    pub name: String,
    pub pid: u32,
    /// CPU time (user and system) since the process started.
    pub cpu: Duration,
    /// Bytes: physical footprint (macOS), resident set (Linux).
    pub mem: u64,
    pub at: Instant,
}

/// One process for the UI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Proc {
    pub name: String,
    pub pid: u32,
    /// Percent (see AppUsage.scale); absent until two samples.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cpu: Option<f64>,
    pub mem: u64,
    /// The host's process (false: this app's).
    #[serde(default)]
    pub host: bool,
}

/// app_usage's answer.
#[derive(Debug, Serialize)]
pub struct AppUsage {
    pub processes: Vec<Proc>,
    /// The sum of the known CPU rates and of the memory.
    pub cpu: f64,
    pub mem: u64,
    /// "core": 100 % is one core (Activity Monitor, top).
    pub scale: &'static str,
    /// Why the host's processes are missing, if they are.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_error: Option<String>,
}

#[derive(Deserialize)]
struct HostUsage {
    processes: Vec<Proc>,
}

struct State {
    cpu: Duration,
    at: Instant,
    rate: Option<f64>,
}

/// Turns samples into rates. Kept by the app (tauri::State).
#[derive(Default)]
pub struct Meter(Mutex<HashMap<(String, u32), State>>);

impl Meter {
    pub fn rates(&self, samples: Vec<Sample>) -> Vec<Proc> {
        let mut seen = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = samples.iter().map(|s| s.at).max();
        let out = samples
            .into_iter()
            .map(|s| {
                let st = seen.entry((s.name.clone(), s.pid)).or_insert(State {
                    cpu: s.cpu,
                    at: s.at,
                    rate: None,
                });
                let wall = s.at.saturating_duration_since(st.at);
                if wall >= MIN_INTERVAL {
                    // A counter that went back is a new process with a recycled pid.
                    st.rate = s
                        .cpu
                        .checked_sub(st.cpu)
                        .map(|d| d.as_secs_f64() / wall.as_secs_f64() * 100.0);
                    st.cpu = s.cpu;
                    st.at = s.at;
                }
                Proc {
                    name: s.name,
                    pid: s.pid,
                    cpu: st.rate,
                    mem: s.mem,
                    host: false,
                }
            })
            .collect();
        if let Some(now) = now {
            seen.retain(|_, st| now.saturating_duration_since(st.at) <= FORGET);
        }
        out
    }
}

/// The host's processes and this app's, with the totals.
#[tauri::command]
pub async fn app_usage(
    webview: tauri::Webview,
    meter: tauri::State<'_, Meter>,
) -> Result<AppUsage, String> {
    let named = webview_processes(&webview).await;
    let samples = tokio::task::spawn_blocking(move || os::sample_app(&named))
        .await
        .map_err(|e| e.to_string())?;
    let mut processes = meter.rates(samples);
    let mut host_error = None;
    match host_usage().await {
        Ok(mut h) => {
            for p in &mut h {
                p.host = true;
            }
            h.append(&mut processes);
            processes = h;
        }
        Err(e) => host_error = Some(e),
    }
    let scale = "core";
    Ok(AppUsage {
        cpu: processes.iter().filter_map(|p| p.cpu).sum(),
        mem: processes.iter().map(|p| p.mem).sum(),
        processes,
        scale,
        host_error,
    })
}

async fn host_usage() -> Result<Vec<Proc>, String> {
    let r = tokio::time::timeout(
        HOST_TIMEOUT,
        crate::api::shell_call("GET", "/v1/usage", None),
    )
    .await
    .map_err(|_| "the host did not answer in time".to_string())??;
    if r.status != 200 {
        return Err(format!("the host answered {}", r.status));
    }
    serde_json::from_str::<HostUsage>(&r.body)
        .map(|u| u.processes)
        .map_err(|e| e.to_string())
}

/// The web view's own processes that are not this process's children
/// (macOS: WebKit runs them as XPC services, children of launchd).
#[cfg(target_os = "macos")]
async fn webview_processes(webview: &tauri::Webview) -> Vec<(i32, &'static str)> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    if webview
        .with_webview(move |w| {
            let _ = tx.send(os::webkit_pids(w.inner()));
        })
        .is_err()
    {
        return Vec::new();
    }
    rx.await.unwrap_or_default()
}

#[cfg(not(target_os = "macos"))]
async fn webview_processes(_: &tauri::Webview) -> Vec<(i32, &'static str)> {
    // WebKitGTK runs its processes as this process's children.
    Vec::new()
}

/// The pids to measure: this process, its descendants and the named ones.
/// `procs` is every process as (pid, parent pid).
fn app_pids(me: u32, procs: &[(u32, u32)], named: &[(i32, &'static str)]) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for &(pid, ppid) in procs {
        if pid != ppid {
            children.entry(ppid).or_default().push(pid);
        }
    }
    let mut out = vec![me];
    let mut seen: HashSet<u32> = HashSet::from([me]);
    let mut i = 0;
    while i < out.len() {
        for &c in children.get(&out[i]).map(Vec::as_slice).unwrap_or_default() {
            if seen.insert(c) {
                out.push(c);
            }
        }
        i += 1;
    }
    for &(pid, _) in named {
        if pid > 0 && seen.insert(pid as u32) {
            out.push(pid as u32);
        }
    }
    out
}

/// The name the UI shows.
fn display_name(pid: u32, me: u32, named: &[(i32, &'static str)], exe: &str) -> String {
    if pid == me {
        return "App window".into();
    }
    if let Some((_, n)) = named.iter().find(|(p, _)| *p as u32 == pid) {
        return (*n).into();
    }
    exe.to_string()
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;
    use std::ffi::c_void;

    #[repr(C)]
    struct Timebase {
        numer: u32,
        denom: u32,
    }
    extern "C" {
        fn mach_timebase_info(info: *mut Timebase) -> i32;
    }

    /// The WKWebView's content, GPU and network processes, by private
    /// selectors (WKWebViewPrivate.h); one a WebKit lacks is skipped.
    pub fn webkit_pids(wk: *mut c_void) -> Vec<(i32, &'static str)> {
        use objc2::runtime::{AnyObject, Sel};
        use objc2::{msg_send, sel};
        let Some(wk) = (unsafe { (wk as *mut AnyObject).as_ref() }) else {
            return Vec::new();
        };
        let has = |s: Sel| -> bool { unsafe { msg_send![wk, respondsToSelector: s] } };
        let mut out = Vec::new();
        // Each returns pid_t.
        if has(sel!(_webProcessIdentifier)) {
            out.push((
                unsafe { msg_send![wk, _webProcessIdentifier] },
                "Web content",
            ));
        }
        if has(sel!(_gpuProcessIdentifier)) {
            out.push((
                unsafe { msg_send![wk, _gpuProcessIdentifier] },
                "Web graphics",
            ));
        }
        if has(sel!(_networkProcessIdentifier)) {
            out.push((
                unsafe { msg_send![wk, _networkProcessIdentifier] },
                "Web network",
            ));
        }
        out
    }

    fn all_procs(uid: u32) -> Vec<(u32, u32)> {
        let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if n <= 0 {
            return Vec::new();
        }
        let mut pids = vec![0i32; n as usize + 64];
        let bytes = (pids.len() * std::mem::size_of::<i32>()) as i32;
        let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        pids.truncate(n.max(0) as usize);
        pids.into_iter()
            .filter(|&p| p > 0)
            .filter_map(|p| {
                let mut bi: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
                let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
                let r = unsafe {
                    libc::proc_pidinfo(
                        p,
                        libc::PROC_PIDTBSDINFO,
                        0,
                        (&mut bi as *mut libc::proc_bsdinfo).cast(),
                        size,
                    )
                };
                (r == size && bi.pbi_uid == uid).then_some((p as u32, bi.pbi_ppid))
            })
            .collect()
    }

    pub fn sample_app(named: &[(i32, &'static str)]) -> Vec<Sample> {
        let me = std::process::id();
        let uid = unsafe { libc::getuid() };
        let mut tb = Timebase { numer: 1, denom: 1 };
        unsafe { mach_timebase_info(&mut tb) };
        app_pids(me, &all_procs(uid), named)
            .into_iter()
            .filter_map(|pid| {
                let mut ri: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
                let r = unsafe {
                    libc::proc_pid_rusage(
                        pid as i32,
                        libc::RUSAGE_INFO_V4,
                        (&mut ri as *mut libc::rusage_info_v4).cast(),
                    )
                };
                if r != 0 {
                    return None;
                }
                let at = Instant::now();
                // mach ticks, not nanoseconds on Apple silicon.
                let ticks = (ri.ri_user_time + ri.ri_system_time) as f64;
                let ns = ticks * tb.numer as f64 / tb.denom.max(1) as f64;
                let mut buf = [0u8; 256];
                let n = unsafe {
                    libc::proc_name(pid as i32, buf.as_mut_ptr().cast(), buf.len() as u32)
                };
                let exe = String::from_utf8_lossy(&buf[..n.max(0) as usize]).into_owned();
                Some(Sample {
                    name: display_name(pid, me, named, &exe),
                    pid,
                    cpu: Duration::from_nanos(ns as u64),
                    mem: ri.ri_phys_footprint,
                    at,
                })
            })
            .collect()
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod os {
    use super::*;

    /// /proc/<pid>/stat: (name, ppid, utime+stime ticks, rss pages).
    fn stat(pid: &str) -> Option<(String, u32, u64, u64)> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let open = s.find('(')?;
        let close = s.rfind(')')?;
        let name = s.get(open + 1..close)?.to_string();
        // After ") ": state(3) ppid(4) … utime(14) stime(15) … rss(24).
        let f: Vec<&str> = s.get(close + 2..)?.split_whitespace().collect();
        let num = |i: usize| f.get(i - 3).and_then(|v| v.parse::<u64>().ok());
        Some((name, num(4)? as u32, num(14)? + num(15)?, num(24)?))
    }

    pub fn sample_app(named: &[(i32, &'static str)]) -> Vec<Sample> {
        let me = std::process::id();
        let tick = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64;
        let mut stats = HashMap::new();
        for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let name = e.file_name();
            let Some(pid) = name
                .to_str()
                .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
            else {
                continue;
            };
            if let Some(st) = stat(pid) {
                stats.insert(pid.parse::<u32>().unwrap_or(0), st);
            }
        }
        let at = Instant::now();
        let procs: Vec<(u32, u32)> = stats.iter().map(|(&p, st)| (p, st.1)).collect();
        app_pids(me, &procs, named)
            .into_iter()
            .filter_map(|pid| {
                let (exe, _, ticks, rss) = stats.get(&pid)?;
                Some(Sample {
                    name: display_name(pid, me, named, exe),
                    pid,
                    cpu: Duration::from_nanos(ticks * 1_000_000_000 / tick),
                    mem: rss * page,
                    at,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates() {
        let m = Meter::default();
        let t0 = Instant::now();
        let s = |cpu_ms: u64, at_ms: u64| Sample {
            name: "a".into(),
            pid: 1,
            cpu: Duration::from_millis(cpu_ms),
            mem: 7,
            at: t0 + Duration::from_millis(at_ms),
        };
        assert_eq!(m.rates(vec![s(1000, 0)])[0].cpu, None);
        assert_eq!(m.rates(vec![s(1500, 1000)])[0].cpu, Some(50.0));
        // Asked again at once: the last rate.
        assert_eq!(m.rates(vec![s(1501, 1001)])[0].cpu, Some(50.0));
        // A recycled pid: no rate.
        assert_eq!(m.rates(vec![s(0, 2000)])[0].cpu, None);
        assert_eq!(m.rates(vec![s(2000, 3000)])[0].cpu, Some(200.0));
    }

    #[test]
    fn descendants() {
        let procs = [(10, 1), (11, 10), (12, 11), (13, 1), (14, 13), (15, 15)];
        let mut got = app_pids(10, &procs, &[(14, "Web content"), (-1, "Web network")]);
        got.sort();
        assert_eq!(got, vec![10, 11, 12, 14]);
    }

    #[test]
    fn samples_self() {
        // Use more than one clock tick (Linux counts 10 ms ticks).
        let end = Instant::now() + Duration::from_millis(50);
        while Instant::now() < end {
            std::hint::spin_loop();
        }
        let s = os::sample_app(&[]);
        let me = s
            .iter()
            .find(|p| p.pid == std::process::id())
            .expect("self sampled");
        assert_eq!(me.name, "App window");
        assert!(me.mem > 0 && me.cpu > Duration::ZERO, "{me:?}");
    }
}

//! The Linux tray: an icon with the capture's state, "Open
//! Greywatch" and "Quit Greywatch". macOS has the host app's menu-bar icon,
//! so this is Linux only.
//!
//! With the tray the app outlives its window: closing the window destroys
//! it and its web view (lib.rs keeps the app running), "Open Greywatch"
//! builds it again, and only "Quit Greywatch" ends the app. `--tray` (the
//! login autostart) starts with the tray only, no web view.
//!
//! The icon needs a tray host (a StatusNotifierWatcher on the session bus:
//! KDE, or GNOME with the AppIndicator extension, which Ubuntu ships but may
//! leave off). GNOME stops the extension while the screen is locked, so the
//! host comes and goes: the icon is made whenever the AppIndicator library
//! loads (it registers when a host appears), and the host is checked when it
//! matters. Closing the window keeps the app only if a host is there at that
//! moment; `--tray` waits for one (wait_for_host). So the app never runs
//! unseen for long.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::AppHandle;

use crate::api;
use crate::capture_watch::{CaptureWatch, Read};

/// Whether libayatana-appindicator3 (or the older libappindicator3) loads:
/// the tray loads it at run time and panics without it (the rpm only
/// recommends it).
pub fn library_loads() -> bool {
    ["libayatana-appindicator3.so.1", "libappindicator3.so.1"]
        .iter()
        .any(|name| {
            let Ok(c) = std::ffi::CString::new(*name) else {
                return false;
            };
            // SAFETY: dlopen with a valid C string; the handle is closed.
            unsafe {
                let h = libc::dlopen(c.as_ptr(), libc::RTLD_LAZY);
                if h.is_null() {
                    return false;
                }
                libc::dlclose(h);
                true
            }
        })
}

/// Whether the session bus has a tray host. False when it cannot tell.
pub fn host_available() -> bool {
    let Ok(conn) = zbus::blocking::Connection::session() else {
        return false;
    };
    let reply = conn.call_method(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        Some("org.freedesktop.DBus"),
        "NameHasOwner",
        &("org.kde.StatusNotifierWatcher",),
    );
    reply
        .ok()
        .and_then(|m| m.body().deserialize::<bool>().ok())
        .unwrap_or(false)
}

/// How long `--tray` waits for a tray host after start or unlock: the
/// login start can come before the shell's extension.
const HOST_WAIT: Duration = Duration::from_secs(120);

/// For `--tray`: waits until a tray host is there (true), while the screen
/// is locked and for HOST_WAIT after start or unlock; false when none came.
pub fn wait_for_host() -> bool {
    let mut until = Instant::now() + HOST_WAIT;
    loop {
        if host_available() {
            return true;
        }
        if screen_locked() {
            until = Instant::now() + HOST_WAIT;
        } else if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Whether the user's graphical session is locked (logind's LockedHint of
/// the user's display session). False when it cannot tell.
fn screen_locked() -> bool {
    let Ok(conn) = zbus::blocking::Connection::system() else {
        return false;
    };
    let prop = |path: &str, iface: &str, name: &str| {
        conn.call_method(
            Some("org.freedesktop.login1"),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(iface, name),
        )
        .ok()
        .and_then(|m| m.body().deserialize::<zbus::zvariant::OwnedValue>().ok())
    };
    // user/self's Display: the autostart may run outside the session scope.
    let Some(display) = prop(
        "/org/freedesktop/login1/user/self",
        "org.freedesktop.login1.User",
        "Display",
    ) else {
        return false;
    };
    let Ok((_, path)) = <(String, zbus::zvariant::OwnedObjectPath)>::try_from(display) else {
        return false;
    };
    prop(
        path.as_str(),
        "org.freedesktop.login1.Session",
        "LockedHint",
    )
    .and_then(|v| bool::try_from(v).ok())
    .unwrap_or(false)
}

/// How often the tray reads the capture's state.
const STATUS_EVERY: Duration = Duration::from_secs(10);

/// Adds the tray icon and starts its state updates.
pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    let status = MenuItem::with_id(app, "status", "Greywatch: connecting…", false, None::<&str>)?;
    let open = MenuItem::with_id(app, "open", "Open Greywatch", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Greywatch", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[&status, &PredefinedMenuItem::separator(app)?, &open, &quit],
    )?;
    let mut tray = TrayIconBuilder::with_id("main")
        .tooltip("Greywatch")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => crate::open_window(app),
            "quit" => app.exit(0),
            _ => {}
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    tauri::async_runtime::spawn(async move {
        let mut watch = CaptureWatch::default();
        let started = Instant::now();
        loop {
            // From /v1/status (not the live stream: a tray-only app has none).
            let body = match api::shell_call("GET", "/v1/status", None).await {
                Ok(r) if r.status == 200 => Some(r.body),
                _ => None,
            };
            let _ = status.set_text(match &body {
                Some(b) => recording_text(b),
                None => "Greywatch: the host is not reachable".into(),
            });
            // A restart from the notification's button ran (restart_service).
            let ran = RESTART_RAN.swap(0, Ordering::SeqCst);
            if ran != 0 {
                watch.restart_asked(ran - 1);
            }
            // A reply that does not say (not from this service's API) is no
            // news: the watch gets the service's answer or its silence.
            let state = match &body {
                Some(b) => recording_state(b),
                None => Some(State::NoAnswer),
            };
            if let Some(state) = state {
                if let Some(n) = watch.step(state.read(), started.elapsed()) {
                    // The bus call blocks: not on the async runtime's thread.
                    std::thread::spawn(move || notify(n.title, &n.body, n.restart));
                }
            }
            RESTART_MARK.store(watch.restart_mark(), Ordering::SeqCst);
            tokio::time::sleep(STATUS_EVERY).await;
        }
    });
    Ok(())
}

/// The capture's state from a /v1/status body (capture_watch::Read, with
/// the reason owned).
#[derive(Debug, PartialEq)]
enum State {
    On,
    Off(String),
    Starting,
    NoAnswer,
}

impl State {
    fn read(&self) -> Read<'_> {
        match self {
            State::On => Read::On,
            State::Off(reason) => Read::Off(reason),
            State::Starting => Read::Starting,
            State::NoAnswer => Read::NoAnswer,
        }
    }
}

/// None when the body does not say.
fn recording_state(body: &str) -> Option<State> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let rec = &v["recording"];
    if rec["recording"].as_bool()? {
        return Some(State::On);
    }
    if rec["starting"].as_bool() == Some(true) {
        return Some(State::Starting);
    }
    Some(State::Off(
        rec["reason"].as_str().unwrap_or_default().to_string(),
    ))
}

/// The service's unit: the notification's button restarts it.
const SERVICE_UNIT: &str = "greywatchd.service";
const RESTART_ACTION: &str = "restart";
/// The "off" notification on the screen (0 = none): it closes when the
/// capture runs again, so that its button does not stay.
static OFF_NOTIFICATION: AtomicU32 = AtomicU32::new(0);
/// The watch's restart mark (CaptureWatch::restart_mark), for the thread
/// that restarts the service.
static RESTART_MARK: AtomicU32 = AtomicU32::new(0);
/// A restart from the button ran: the mark from before it, plus 1 (0 =
/// none). The tray's loop tells the watch.
static RESTART_RAN: AtomicU32 = AtomicU32::new(0);

/// Shows a desktop notification (org.freedesktop.Notifications on the
/// session bus). With no notification service nothing shows; the tray's
/// state line has the same news. With `restart` the notification has a
/// "Restart Greywatch" button, and this call waits until the user clicks it
/// or the notification closes: call it on a thread of its own.
fn notify(title: &str, body: &str, restart: bool) {
    let Ok(conn) = zbus::blocking::Connection::session() else {
        return;
    };
    let Ok(proxy) = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications",
    ) else {
        return;
    };
    // Before the notification shows: a click must not come first.
    let signals = if restart {
        proxy.receive_all_signals().ok()
    } else {
        None
    };
    let actions: Vec<&str> = if restart {
        vec![RESTART_ACTION, "Restart Greywatch"]
    } else {
        Vec::new()
    };
    let hints: std::collections::HashMap<&str, zbus::zvariant::Value> =
        std::collections::HashMap::new();
    // app name, replaces id (0 = a new one), icon, title, body, actions,
    // hints, time to show (-1 = the service's default, 0 = no limit). The
    // "off" notification has no limit: it is the only place of the button,
    // and the user is not told a second time. A service can ignore this.
    let reply = proxy.call_method(
        "Notify",
        &(
            "Greywatch",
            0u32,
            "greywatch-app",
            title,
            body,
            actions,
            hints,
            if restart { 0i32 } else { -1i32 },
        ),
    );
    let Some(id) = reply.ok().and_then(|m| m.body().deserialize::<u32>().ok()) else {
        return;
    };
    let Some(signals) = signals else {
        // Not the "off" notification: the capture runs again, or the
        // restart failed. Close an "off" notification that still shows.
        let old = OFF_NOTIFICATION.swap(0, Ordering::SeqCst);
        if old != 0 {
            let _ = proxy.call_method("CloseNotification", &(old,));
        }
        return;
    };
    OFF_NOTIFICATION.store(id, Ordering::SeqCst);
    for msg in signals {
        // Another notification took its place (the service gives the close
        // of this one or not): stop to wait.
        if OFF_NOTIFICATION.load(Ordering::SeqCst) != id {
            return;
        }
        let header = msg.header();
        match header.member().map(|m| m.as_str()) {
            Some("ActionInvoked") => {
                if let Ok((n, key)) = msg.body().deserialize::<(u32, String)>() {
                    if n == id {
                        if key == RESTART_ACTION {
                            restart_service();
                        }
                        return;
                    }
                }
            }
            Some("NotificationClosed") => {
                if let Ok((n, _reason)) = msg.body().deserialize::<(u32, u32)>() {
                    if n == id {
                        return;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Restarts the service. systemd asks for the administrator's password
/// through the session's polkit agent. When it runs again, the tray tells
/// the user ("on again"). The watch hears of the restart only when it ran:
/// while the password prompt is open, and after a cancel, the capture is
/// still off and the user knows it.
fn restart_service() {
    let mark = RESTART_MARK.load(Ordering::SeqCst);
    let ok = std::process::Command::new("systemctl")
        .args(["restart", SERVICE_UNIT])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        RESTART_RAN.store(mark + 1, Ordering::SeqCst);
    } else {
        notify(
            "Greywatch did not restart",
            "Restart it with: sudo systemctl restart greywatchd",
            false,
        );
    }
}

/// The recording line from a /v1/status body.
fn recording_text(body: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let rec = &v["recording"];
    if rec["recording"].as_bool() == Some(true) {
        return "Greywatch: recording".into();
    }
    if rec["starting"].as_bool() == Some(true) {
        return "Greywatch: starting".into();
    }
    match rec["reason"].as_str() {
        Some(r) if !r.is_empty() => format!("Greywatch: not recording ({r})"),
        _ => "Greywatch: not recording".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::{recording_state, recording_text, State};

    #[test]
    fn recording_states() {
        assert_eq!(
            recording_state(r#"{"recording":{"recording":true}}"#),
            Some(State::On)
        );
        assert_eq!(
            recording_state(
                r#"{"recording":{"recording":false,"reason":"network capture failed"}}"#
            ),
            Some(State::Off("network capture failed".to_string()))
        );
        assert_eq!(
            recording_state(
                r#"{"recording":{"recording":false,"reason":"network capture is starting","starting":true}}"#
            ),
            Some(State::Starting)
        );
        assert_eq!(recording_state("{}"), None);
        assert_eq!(recording_state("not json"), None);
    }

    #[test]
    fn recording_lines() {
        assert_eq!(
            recording_text(r#"{"recording":{"recording":true,"reason":""}}"#),
            "Greywatch: recording"
        );
        assert_eq!(
            recording_text(r#"{"recording":{"recording":false,"reason":"capture is off"}}"#),
            "Greywatch: not recording (capture is off)"
        );
        assert_eq!(
            recording_text(
                r#"{"recording":{"recording":false,"reason":"network capture is starting","starting":true}}"#
            ),
            "Greywatch: starting"
        );
        assert_eq!(recording_text("{}"), "Greywatch: not recording");
        assert_eq!(recording_text("not json"), "Greywatch: not recording");
    }
}

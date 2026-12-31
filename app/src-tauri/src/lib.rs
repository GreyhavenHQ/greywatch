//! Greywatch desktop app shell. The React UI never sees the
//! socket: it calls the `api` command, and this shell forwards the request to
//! the host's local API over its Unix socket. The `ai_*` commands run the
//! greywatch-ai helper.

mod ai;
mod api;
// Linux only (tray.rs); also built for the tests on the other systems.
#[cfg(any(target_os = "linux", test))]
mod capture_watch;
#[cfg(target_os = "linux")]
mod tray;
mod usage;

use tauri::{AppHandle, Manager};

/// Opens the main window: shows and focuses it, or builds it again from its
/// config (it is not created at start, so `--tray` can start without it,
/// and on Linux closing it destroys it with its web view).
pub(crate) fn open_window(app: &AppHandle) {
    // The live stream feeds the web view, so it starts with the first
    // window (a tray-only app holds none).
    static STREAM: std::sync::Once = std::sync::Once::new();
    STREAM.call_once(|| api::spawn_stream(app.clone()));
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let Some(cfg) = app.config().app.windows.iter().find(|w| w.label == "main") else {
        return;
    };
    if let Ok(b) = tauri::WebviewWindowBuilder::from_config(app, cfg) {
        let _ = b.build();
    }
}

pub fn run() {
    // Linux: the tray when the AppIndicator library loads (tray.rs).
    // `--tray` (the login autostart) starts with the tray only, once a tray
    // host is there; without one it exits, so it never runs unseen.
    #[cfg(target_os = "linux")]
    let with_tray = tray::library_loads();
    #[cfg(not(target_os = "linux"))]
    let with_tray = false;
    let tray_only = cfg!(target_os = "linux") && std::env::args().any(|a| a == "--tray");
    #[cfg(target_os = "linux")]
    if tray_only && !(with_tray && tray::wait_for_host()) {
        return;
    }
    let builder = tauri::Builder::default();
    // Linux: one app per user; a second start (the menu) opens the
    // running app's window, a second `--tray` does nothing. macOS does
    // this itself. Registered first, as the plugin asks.
    #[cfg(target_os = "linux")]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
        if !argv.iter().any(|a| a == "--tray") {
            open_window(app);
        }
    }));
    builder
        .manage(ai::Runs::default())
        .manage(usage::Meter::default())
        .setup(move |app| {
            #[cfg(target_os = "linux")]
            if with_tray {
                tray::setup(app.handle())?;
            }
            if !tray_only {
                open_window(app.handle());
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            api::api,
            api::api_state,
            api::home_dir,
            usage::app_usage,
            api::save_audit_export,
            api::save_traffic_export,
            ai::ai_run,
            ai::ai_cancel,
            ai::ai_models,
            ai::ai_config_get,
            ai::ai_config_set,
            ai::ai_key_set,
            ai::ai_key_clear,
            ai::ai_key_present,
            ai::ai_mcp_command,
        ])
        .build(tauri::generate_context!())
        .expect("error while building the Greywatch app")
        .run(move |_app, event| {
            // The tray keeps the app when its last window closes (code
            // None), if a tray host shows it now; "Quit Greywatch" exits
            // with a code.
            if let tauri::RunEvent::ExitRequested {
                code: None, api, ..
            } = event
            {
                #[cfg(target_os = "linux")]
                if with_tray && tray::host_available() {
                    api.prevent_exit();
                }
                #[cfg(not(target_os = "linux"))]
                let _ = (with_tray, api);
            }
        });
}

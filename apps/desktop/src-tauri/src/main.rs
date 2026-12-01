// Prevents an extra console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backup_sync;
mod breach;
mod commands;
mod finance_cmds;
mod native;
mod p2p;
mod state;
mod system;
mod vaults;
mod winsec;

use tauri::Manager;

fn main() {
    // Windows sign-in entry for device sync: verify the bundled Syncthing's
    // hash, start it, and exit without opening a window.
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // Started by Chrome/Edge as the native-messaging host (decision D3):
    // relay to the running app over the pipe, no window.
    if let Some(origin) = native::host::launch_origin(&args) {
        native::host::run(origin);
        return;
    }
    if args.get(1).is_some_and(|a| a == p2p::START_SYNC_ARG) {
        if let Some(dir) = args.get(2).map(std::path::PathBuf::from).filter(|d| d.is_absolute()) {
            let _ = p2p::start(&dir);
        }
        return;
    }
    tauri::Builder::default()
        // Only one DuoVerrou at a time: a second launch focuses the existing
        // window. Two sessions on one vault could otherwise conflict (the
        // vault core also refuses stale writes: VaultError::ConcurrentModification).
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            #[allow(unused_mut)]
            let mut data_dir = app.path().app_data_dir().expect("app data dir");
            // Development builds only: isolate test vaults from the real one.
            #[cfg(debug_assertions)]
            if let Ok(dir) = std::env::var("DUOVERROU_DEV_DATA_DIR") {
                data_dir = std::path::PathBuf::from(dir);
            }
            std::fs::create_dir_all(&data_dir)?;
            // Best effort: owner-only permissions on the data folder (N-10).
            let _ = winsec::protect_dir(&data_dir);
            let shared = state::Shared::new(data_dir);
            // Device sync was turned on earlier: make sure it is running.
            if shared.lock_inner().settings.p2p_sync {
                let dir = shared.data_dir.clone();
                std::thread::spawn(move || {
                    // Also refreshes the sign-in entry to the verified
                    // `--start-sync` form (older versions ran syncthing.exe
                    // directly) and applies the current hardening (GUI password).
                    let _ = p2p::start(&dir);
                    let _ = p2p::set_autostart(&dir, true);
                });
            }
            system::spawn_monitor(app.handle().clone(), shared.clone());
            native::start(app.handle().clone(), shared.clone());
            app.manage(shared);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } | tauri::WindowEvent::Destroyed = event {
                // Lock on application termination.
                if let Some(shared) = window.try_state::<state::Shared>() {
                    shared.lock_now(None, "app_exit");
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_status,
            commands::list_drives,
            commands::create_vault,
            commands::unlock_usb,
            commands::unlock_recovery,
            commands::lock,
            commands::touch,
            commands::vault_info,
            commands::devices,
            commands::enroll_usb,
            commands::revoke_device,
            commands::list_entries,
            commands::entry_detail,
            commands::reveal_secret,
            commands::add_entry,
            commands::update_entry,
            commands::delete_entry,
            commands::generate_password,
            commands::password_strength,
            commands::security_report,
            commands::change_passphrase,
            commands::rotate_recovery_code,
            commands::write_backup,
            commands::restore_backup,
            commands::get_settings,
            commands::set_settings,
            commands::load_sample_entries,
            commands::email_overview,
            commands::backup_status,
            commands::sync_backups_now,
            commands::suggest_cloud_folders,
            commands::syncthing_installed,
            commands::add_backup_folder,
            commands::remove_backup_folder,
            commands::restore_from_folder,
            commands::keep_this_vault,
            commands::list_backup_copies,
            commands::use_backup_copy,
            commands::breach_status,
            commands::check_breaches,
            commands::check_password_breach,
            commands::sync_status,
            commands::sync_enable,
            commands::sync_add_device,
            commands::sync_remove_device,
            commands::sync_dismiss_pending,
            commands::list_vaults,
            commands::select_vault,
            finance_cmds::parse_amount,
            finance_cmds::list_subscriptions,
            finance_cmds::save_subscription,
            finance_cmds::delete_subscription,
            finance_cmds::list_payments,
            finance_cmds::save_payment,
            finance_cmds::delete_payment,
            finance_cmds::list_payment_methods,
            finance_cmds::save_payment_method,
            finance_cmds::delete_payment_method,
            finance_cmds::finance_overview,
            native::browser_status,
            native::browser_register,
            native::browser_revoke,
            native::browser_prompts,
            native::browser_answer,
            native::browser_suggestions,
            native::browser_save_suggestion,
            native::browser_dismiss_suggestion,
            native::browser_subscription_drafts,
        ])
        .run(tauri::generate_context!())
        .expect("error while running DuoVerrou");
}

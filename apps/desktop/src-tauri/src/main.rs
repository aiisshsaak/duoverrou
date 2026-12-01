// Prevents an extra console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backup_sync;
mod breach;
mod commands;
mod p2p;
mod state;
mod system;

use tauri::Manager;

fn main() {
    // Windows sign-in entry for device sync: verify the bundled Syncthing's
    // hash, start it, and exit without opening a window.
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == p2p::START_SYNC_ARG) {
        if let Some(dir) = args.get(2).map(std::path::PathBuf::from).filter(|d| d.is_absolute()) {
            let _ = p2p::start(&dir);
        }
        return;
    }
    tauri::Builder::default()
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
            let shared = state::Shared::new(data_dir);
            // Device sync was turned on earlier: make sure it is running.
            if shared.lock_inner().settings.p2p_sync {
                let dir = shared.data_dir.clone();
                std::thread::spawn(move || {
                    let _ = p2p::start(&dir);
                });
            }
            system::spawn_monitor(app.handle().clone(), shared.clone());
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running DuoVerrou");
}

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};
use tauri::{DragDropEvent, Emitter, Manager, State, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use veil_core::*;
mod prefs;
use prefs::Preferences;
#[derive(Default)]
struct Store {
    session: Mutex<Session>,
    cancel: AtomicBool,
    dropped: Mutex<Vec<PathBuf>>,
    prefs: Mutex<Preferences>,
    /// Set when saved preferences were unreadable or invalid and defaults were applied.
    notice: Mutex<bool>,
}
#[derive(Serialize)]
struct PreferencesState {
    preferences: Preferences,
    defaulted: bool,
}
#[derive(Serialize)]
struct Rescanned<'a> {
    session: &'a Session,
    summary: RescanSummary,
}
/// Checks that the limits are in range and the policy is a known profile.
fn validate_preferences(p: &Preferences) -> Result<()> {
    p.limits.validate()?;
    if !policies().contains_key(&p.policy) {
        return Err(Error::UnknownPolicy);
    }
    Ok(())
}
/// Validates `new`, saves it to `dir` and only then replaces `current`. On any
/// failure `current` and the saved file are left as they were.
fn apply_preferences(
    dir: &Path,
    current: &mut Preferences,
    new: Preferences,
) -> Result<Preferences> {
    let new = Preferences {
        version: Preferences::default().version,
        ..new
    };
    validate_preferences(&new)?;
    prefs::save(dir, &new)?;
    *current = new.clone();
    Ok(new)
}
/// Deletes the saved file and restores defaults in `current`.
fn reset_preferences(dir: &Path, current: &mut Preferences) -> Result<Preferences> {
    prefs::reset(dir)?;
    *current = Preferences::default();
    Ok(current.clone())
}
fn config_dir(app: &tauri::AppHandle) -> Result<PathBuf> {
    app.path()
        .app_config_dir()
        .map_err(|_| Error::PreferencesWrite)
}
#[tauri::command]
fn preferences_get(state: State<Store>) -> Result<PreferencesState> {
    Ok(PreferencesState {
        preferences: state.prefs.lock().unwrap().clone(),
        defaulted: *state.notice.lock().unwrap(),
    })
}
#[tauri::command]
fn preferences_set(
    app: tauri::AppHandle,
    state: State<Store>,
    preferences: Preferences,
) -> Result<Preferences> {
    let dir = config_dir(&app)?;
    let saved = apply_preferences(&dir, &mut state.prefs.lock().unwrap(), preferences)?;
    *state.notice.lock().unwrap() = false;
    Ok(saved)
}
#[tauri::command]
fn preferences_reset(app: tauri::AppHandle, state: State<Store>) -> Result<Preferences> {
    let dir = config_dir(&app)?;
    let defaults = reset_preferences(&dir, &mut state.prefs.lock().unwrap())?;
    *state.notice.lock().unwrap() = false;
    Ok(defaults)
}
#[tauri::command]
async fn rescan(app: tauri::AppHandle) -> Result<serde_json::Value> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Store>();
        let mut s = state.session.try_lock().map_err(|_| Error::Busy)?;
        if !s.can_rescan() {
            return Err(Error::NothingToRescan);
        }
        let limits = state.prefs.lock().unwrap().limits;
        s.set_limits(limits)?;
        state.cancel.store(false, Ordering::Relaxed);
        // `rescan` consumes the session. Its checks (roots, limits) have already
        // passed above, so an error after this point leaves an empty session.
        let (next, summary) = std::mem::take(&mut *s).rescan(&state.cancel, |n| {
            let _ = app.emit("progress", n);
        })?;
        *s = next;
        serde_json::to_value(Rescanned {
            session: &s,
            summary,
        })
        .map_err(|_| Error::SessionError)
    })
    .await
    .map_err(|_| Error::ScanFailed)?
}
#[tauri::command]
async fn scan(
    app: tauri::AppHandle,
    mode: String,
    policy: String,
) -> Result<Option<serde_json::Value>> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Store>();
        let mut s = state.session.try_lock().map_err(|_| Error::Busy)?;
        state.cancel.store(false, Ordering::Relaxed);
        let paths = match mode.as_str() {
            "drop" => std::mem::take(&mut *state.dropped.lock().unwrap()),
            "folder" => app
                .dialog()
                .file()
                .blocking_pick_folder()
                .into_iter()
                .filter_map(|p| p.into_path().ok())
                .collect(),
            _ => app
                .dialog()
                .file()
                .blocking_pick_files()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|p| p.into_path().ok())
                .collect(),
        };
        if paths.is_empty() {
            return Ok(None);
        }
        let limits = state.prefs.lock().unwrap().limits;
        *s = Session::scan(paths, limits, &state.cancel, |n| {
            let _ = app.emit("progress", n);
        })?;
        s.prioritize(&policy)?;
        serde_json::to_value(&*s)
            .map(Some)
            .map_err(|_| Error::SessionError)
    })
    .await
    .map_err(|_| Error::ScanFailed)?
}
#[tauri::command]
fn cancel(state: State<Store>) {
    state.cancel.store(true, Ordering::Relaxed)
}
#[tauri::command]
fn clear(state: State<Store>) -> Result<()> {
    *state.session.try_lock().map_err(|_| Error::Busy)? = Session::default();
    state.dropped.lock().unwrap().clear();
    Ok(())
}
#[tauri::command]
async fn preview(state: State<'_, Store>, index: usize) -> Result<String> {
    state
        .session
        .try_lock()
        .map_err(|_| Error::Busy)?
        .files
        .get(index)
        .ok_or(Error::UnknownFile)?
        .preview()
}
#[tauri::command]
async fn export(
    app: tauri::AppHandle,
    index: usize,
    ids: Vec<usize>,
    manual: Vec<Rect>,
) -> Result<Option<Receipt>> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Store>();
        let s = state.session.try_lock().map_err(|_| Error::Busy)?;
        let Some(dir) = app
            .dialog()
            .file()
            .set_title("Export verified copy here")
            .blocking_pick_folder()
        else {
            return Ok(None);
        };
        s.files
            .get(index)
            .ok_or(Error::UnknownFile)?
            .export(
                &ids,
                &manual,
                &dir.into_path().map_err(|_| Error::LocalFoldersOnly)?,
            )
            .map(Some)
    })
    .await
    .map_err(|_| Error::ExportFailed)?
}
#[tauri::command]
async fn report(app: tauri::AppHandle, format: String) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Store>();
        let s = state.session.try_lock().map_err(|_| Error::Busy)?;
        let path = app
            .dialog()
            .file()
            .set_file_name(format!("veil-report.{format}"))
            .blocking_save_file()
            .ok_or(Error::ReportCancelled)?
            .into_path()
            .map_err(|_| Error::LocalFilesOnly)?;
        s.save_report(&path, &format)
    })
    .await
    .map_err(|_| Error::ReportFailed)?
}
fn main() {
    tauri::Builder::default()
        .manage(Store::default())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let (loaded, defaulted) = match app.path().app_config_dir() {
                Ok(dir) => prefs::load(&dir),
                Err(_) => (Preferences::default(), true),
            };
            let store = app.state::<Store>();
            *store.prefs.lock().unwrap() = loaded;
            *store.notice.lock().unwrap() = defaulted;
            Ok(())
        })
        .on_window_event(|w, event| {
            if let WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) = event {
                *w.state::<Store>().dropped.lock().unwrap() = paths.clone();
                let _ = w.emit("import-drop", ());
            }
        })
        .invoke_handler(tauri::generate_handler![
            scan,
            rescan,
            preview,
            cancel,
            clear,
            export,
            report,
            preferences_get,
            preferences_set,
            preferences_reset
        ])
        .run(tauri::generate_context!())
        .expect("Desktop startup failed")
}
#[cfg(test)]
mod tests {
    use super::*;

    fn saved(dir: &Path) -> Vec<u8> {
        std::fs::read(dir.join(prefs::FILE)).unwrap()
    }

    #[test]
    fn invalid_preferences_leave_store_and_file_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let mut current = Preferences::default();
        current.limits.set("maxFindings", 7).unwrap();
        prefs::save(dir.path(), &current).unwrap();
        let before = saved(dir.path());
        let original = current.clone();

        let bad_policy = Preferences {
            policy: "no-such-policy".into(),
            ..Preferences::default()
        };
        let err = apply_preferences(dir.path(), &mut current, bad_policy).unwrap_err();
        assert_eq!(err, Error::UnknownPolicy);
        assert_eq!(err.class(), Class::Input);

        let mut bad_limits = Preferences::default();
        bad_limits.limits.max_files = 0;
        let err = apply_preferences(dir.path(), &mut current, bad_limits).unwrap_err();
        assert_eq!(err, Error::InvalidLimit { field: "maxFiles" });

        assert_eq!(current, original);
        assert_eq!(saved(dir.path()), before);
    }

    /// **Validates: Requirements 5.6**
    #[cfg(unix)]
    #[test]
    fn failed_save_leaves_store_and_file_unchanged() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut current = Preferences::default();
        current.limits.set("maxFindings", 7).unwrap();
        prefs::save(dir.path(), &current).unwrap();
        let before = saved(dir.path());
        let original = current.clone();

        let set_mode = |mode| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap()
        };
        set_mode(0o555);
        let probe = dir.path().join("probe");
        if std::fs::write(&probe, b"x").is_ok() {
            let _ = std::fs::remove_file(&probe);
            set_mode(0o755);
            eprintln!("skipped: permissions are not enforced for this user");
            return;
        }
        let mut new = Preferences::default();
        new.limits.set("maxFiles", 3).unwrap();
        let result = apply_preferences(dir.path(), &mut current, new);
        set_mode(0o755);

        assert_eq!(result, Err(Error::PreferencesWrite));
        assert_eq!(current, original);
        assert_eq!(saved(dir.path()), before);
    }

    #[test]
    fn valid_preferences_are_saved_then_applied() {
        let dir = tempfile::tempdir().unwrap();
        let mut current = Preferences::default();
        let mut new = Preferences {
            version: 0,
            ..Preferences::default()
        };
        new.limits.set("maxFiles", 3).unwrap();
        let result = apply_preferences(dir.path(), &mut current, new).unwrap();
        assert_eq!(result.version, Preferences::default().version);
        assert_eq!(current, result);
        assert_eq!(prefs::load(dir.path()), (result, false));

        assert_eq!(
            reset_preferences(dir.path(), &mut current).unwrap(),
            Preferences::default()
        );
        assert_eq!(current, Preferences::default());
        assert!(!dir.path().join(prefs::FILE).exists());
    }
}

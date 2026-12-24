#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};
use tauri::{DragDropEvent, Emitter, Manager, State, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use veil_core::*;
#[derive(Default)]
struct Store {
    session: Mutex<Session>,
    cancel: AtomicBool,
    dropped: Mutex<Vec<PathBuf>>,
}
#[tauri::command]
async fn scan(
    app: tauri::AppHandle,
    mode: String,
    policy: String,
) -> Result<Option<serde_json::Value>> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Store>();
        let mut s = state.session.try_lock().map_err(|_| "Busy")?;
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
        *s = Session::scan(paths, &state.cancel, |n| {
            let _ = app.emit("progress", n);
        });
        s.prioritize(&policy)?;
        serde_json::to_value(&*s)
            .map(Some)
            .map_err(|_| "Session error")
    })
    .await
    .map_err(|_| "Scan failed")?
}
#[tauri::command]
fn cancel(state: State<Store>) {
    state.cancel.store(true, Ordering::Relaxed)
}
#[tauri::command]
fn clear(state: State<Store>) -> Result<()> {
    *state.session.try_lock().map_err(|_| "Busy")? = Session::default();
    state.dropped.lock().unwrap().clear();
    Ok(())
}
#[tauri::command]
async fn preview(state: State<'_, Store>, index: usize) -> Result<String> {
    state
        .session
        .try_lock()
        .map_err(|_| "Busy")?
        .files
        .get(index)
        .ok_or("Unknown file")?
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
        let s = state.session.try_lock().map_err(|_| "Busy")?;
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
            .ok_or("Unknown file")?
            .export(
                &ids,
                &manual,
                &dir.into_path().map_err(|_| "Local folders only")?,
            )
            .map(Some)
    })
    .await
    .map_err(|_| "Export failed")?
}
#[tauri::command]
async fn report(app: tauri::AppHandle, format: String) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Store>();
        let s = state.session.try_lock().map_err(|_| "Busy")?;
        let path = app
            .dialog()
            .file()
            .set_file_name(format!("veil-report.{format}"))
            .blocking_save_file()
            .ok_or("Report cancelled")?
            .into_path()
            .map_err(|_| "Local files only")?;
        s.save_report(&path, &format)
    })
    .await
    .map_err(|_| "Report failed")?
}
fn main() {
    tauri::Builder::default()
        .manage(Store::default())
        .plugin(tauri_plugin_dialog::init())
        .on_window_event(|w, event| {
            if let WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) = event {
                *w.state::<Store>().dropped.lock().unwrap() = paths.clone();
                let _ = w.emit("import-drop", ());
            }
        })
        .invoke_handler(tauri::generate_handler![
            scan, preview, cancel, clear, export, report
        ])
        .run(tauri::generate_context!())
        .expect("Desktop startup failed")
}

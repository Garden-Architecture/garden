#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use serde_json::{json, Value};
use std::{collections::HashSet, sync::Mutex};
use std::io::Write;
use std::process::{Command, Stdio};
use tauri::webview::{NewWindowResponse, WebviewBuilder};
use tauri::{Emitter, LogicalPosition, LogicalSize, Manager, Webview, WebviewUrl};
#[derive(Default)]
struct Views(Mutex<HashSet<String>>);
fn guard(caller: &Webview) -> Result<(), String> {
    if caller.label() != "main" {
        return Err("Only Browser chrome may use native commands".into());
    }
    let u = caller.url().map_err(|e| e.to_string())?;
    let local = u.scheme() == "tauri"
        || u.host_str() == Some("tauri.localhost")
        || (cfg!(debug_assertions) && u.origin().ascii_serialization() == "http://127.0.0.1:1420");
    if !local {
        return Err("Untrusted caller origin".into());
    }
    Ok(())
}

#[tauri::command]
fn garden_runtime_info(caller: Webview) -> Result<Value, String> {
    guard(&caller)?;
    let tenant = std::env::var("GARDEN_TENANT").map_err(|_| "Runtime unavailable")?;
    if tenant.is_empty() || std::env::var_os("GARDEN_RUNTIME_ENTRY").is_none() { return Err("Runtime unavailable".into()); }
    Ok(json!({"tenant":tenant}))
}

// The local Browser chrome may ask a separately configured participant Runtime
// for bounded read-only context. Hosted webviews cannot invoke this command.
#[tauri::command]
async fn garden_runtime_request(caller: Webview, request: Value) -> Result<Value, String> {
    guard(&caller)?;
    let action = request.get("action").and_then(Value::as_str).unwrap_or("");
    let reference = request.get("reference").ok_or("Invalid Runtime request")?;
    let tenant = reference.get("tenant").and_then(Value::as_str).unwrap_or("");
    let id = reference.get("id").and_then(Value::as_str).unwrap_or("");
    let ledger = reference.get("ledger").and_then(Value::as_str).unwrap_or("");
    let purpose = request.get("purpose").and_then(Value::as_str).unwrap_or("");
    let allowed = match (action, ledger, purpose) {
        ("navigation", "product", "product-tree-navigation") => true,
        ("record", "product", "product-tree-navigation") => true,
        ("record", "organisation", "organisation-navigation") => true,
        ("organisation", "product", "organisation-navigation") => id == "organisation-perspective",
        _ => false,
    };
    if !allowed || tenant.is_empty()
        || std::env::var("GARDEN_TENANT").ok().as_deref() != Some(tenant)
        || id.is_empty() || id.len() > 512
    { return Err("Invalid Runtime request".into()); }
    let input = serde_json::to_vec(&request).map_err(|_| "Invalid Runtime request")?;
    if input.len() > 8192 { return Err("Invalid Runtime request".into()); }
    let node = std::env::var("GARDEN_RUNTIME_NODE").map_err(|_| "Runtime unavailable")?;
    let entry = std::env::var("GARDEN_RUNTIME_ENTRY").map_err(|_| "Runtime unavailable")?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut child = Command::new(node).arg(entry).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_| "Runtime unavailable")?;
        child.stdin.take().ok_or("Runtime unavailable")?.write_all(&input).map_err(|_| "Runtime unavailable")?;
        let result = child.wait_with_output().map_err(|_| "Runtime unavailable")?;
        if result.stdout.len() > 1_048_576 { return Err("Runtime response too large".to_string()); }
        serde_json::from_slice(&result.stdout).map_err(|_| "Runtime unavailable".to_string())
    }).await.map_err(|_| "Runtime unavailable".to_string())?
}
fn valid_url(raw: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(raw).map_err(|e| e.to_string())?;
    if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some()
    {
        return Err("Only HTTP(S) addresses without credentials are allowed".into());
    }
    Ok(u)
}
fn choose_download(filename: &str) -> Option<std::path::PathBuf> {
    #[cfg(feature = "smoke-test")]
    if std::env::var("GARDEN_SMOKE").as_deref() == Ok("1") {
        return Some(std::env::temp_dir().join("garden-browser-fixture-download.txt"));
    }
    rfd::FileDialog::new()
        .set_title("Save download")
        .set_file_name(filename)
        .save_file()
}
fn emit(app: &tauri::AppHandle, data: Value) {
    let _ = app.emit_to(tauri::EventTarget::webview("main"), "browser-page", data);
}
fn path(app: &tauri::AppHandle, name: &str) -> Result<std::path::PathBuf, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    #[cfg(feature = "smoke-test")]
    let mut dir = dir;
    #[cfg(feature = "smoke-test")]
    if std::env::var("GARDEN_SMOKE").as_deref() == Ok("1") {
        dir = std::env::temp_dir().join("garden-browser-smoke-profile");
    }
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join(name))
}
// macOS reserves a safe-area inset inside the shell WebView. CSS coordinates
// start below that inset, while native child-view coordinates include it.
fn content_bounds(shell: &Webview, viewport_height: f64) -> Result<tauri::Rect, String> {
    let scale = shell.window().scale_factor().map_err(|e| e.to_string())?;
    let size = shell
        .size()
        .map_err(|e| e.to_string())?
        .to_logical::<f64>(scale);
    let origin = shell
        .position()
        .map_err(|e| e.to_string())?
        .to_logical::<f64>(scale);
    if !viewport_height.is_finite() || viewport_height < 128. || viewport_height > size.height + 1.
    {
        return Err("Invalid Browser viewport height".into());
    }
    let top_inset = (size.height - viewport_height).max(0.);
    Ok(tauri::Rect {
        position: LogicalPosition::new(origin.x, origin.y + top_inset + 100.).into(),
        size: LogicalSize::new(size.width, (viewport_height - 128.).max(1.)).into(),
    })
}
#[tauri::command]
async fn open_view(
    caller: Webview,
    app: tauri::AppHandle,
    id: String,
    url: String,
    is_app: bool,
    viewport_height: f64,
) -> Result<(), String> {
    guard(&caller)?;
    if !id.starts_with("tab-")
        || id.len() > 100
        || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err("Invalid tab identifier".into());
    }
    if app.get_webview(&id).is_some() {
        return Ok(());
    }
    let target = if is_app
        && url == "garden-demo"
        && cfg!(debug_assertions)
        && !cfg!(feature = "custom-protocol")
    {
        WebviewUrl::External("http://127.0.0.1:1421".parse().unwrap())
    } else if is_app && url == "garden-demo" {
        WebviewUrl::App("demo/index.html".into())
    } else {
        WebviewUrl::External(valid_url(&url)?)
    };
    let app_nav = app.clone();
    let nav_id = id.clone();
    let app_load = app.clone();
    let load_id = id.clone();
    let app_title = app.clone();
    let title_id = id.clone();
    let app_new = app.clone();
    let new_id = id.clone();
    let app_dl = app.clone();
    let dl_id = id.clone();
    let bundled = is_app && url == "garden-demo";
    let app_origin = if is_app && !bundled {
        Some(valid_url(&url)?.origin())
    } else {
        None
    };
    let builder = WebviewBuilder::new(&id, target)
        .on_permission_request(|_, _| tauri::webview::PermissionResponse::Deny)
        .on_navigation(move |u| {
            let web = valid_url(u.as_str()).is_ok();
            let local_fixture = bundled && (u.scheme()=="tauri" || u.host_str()==Some("tauri.localhost") || (cfg!(debug_assertions)&&u.origin().ascii_serialization()=="http://127.0.0.1:1421"));
            if is_app && web && !local_fixture && (bundled || app_origin.as_ref()!=Some(&u.origin())) {
                emit(&app_nav,json!({"id":nav_id,"newUrl":u.as_str()}));
                return false;
            }
            let allowed=web || local_fixture;
            emit(&app_nav,json!({"id":nav_id,"url":u.as_str(),"error":if allowed{None}else{Some("Blocked non-web destination")}}));
            allowed
        })
        .on_page_load(move |_,p| {
            emit(&app_load,json!({"id":load_id,"url":p.url().as_str(),"loading":matches!(p.event(),tauri::webview::PageLoadEvent::Started)}));
        })
        .on_document_title_changed(move |_,title| {
            emit(&app_title,json!({"id":title_id,"title":title}));
        })
        .on_new_window(move |u,_| {
            if valid_url(u.as_str()).is_ok() {
                emit(&app_new,json!({"id":new_id,"newUrl":u.as_str()}));
            } else {
                emit(&app_new,json!({"id":new_id,"error":"External destination blocked; use a browser HTTP(S) address."}));
            }
            NewWindowResponse::Deny
        })
        .on_download(move |_,event| {
            match event {
                tauri::webview::DownloadEvent::Requested{url,destination} => {
                    let filename=destination.file_name().map(|s|s.to_string_lossy().to_string()).unwrap_or("download".into());
                    if let Some(p)=choose_download(&filename) {
                        *destination=p;
                        emit(&app_dl,json!({"id":dl_id,"download":format!("Saving {}",url.host_str().unwrap_or("download"))}));
                        true
                    } else {false}
                }
                tauri::webview::DownloadEvent::Finished{success,..} => {
                    emit(&app_dl,json!({"id":dl_id,"download":if success{"Download complete"}else{"Download failed or cancelled"}}));
                    true
                }
                _ => false
            }
        });
    let window = app.get_window("main").ok_or("Browser window unavailable")?;
    let bounds = content_bounds(&caller, viewport_height)?;
    let view = window
        .add_child(builder, bounds.position, bounds.size)
        .map_err(|e| e.to_string())?;
    view.hide().map_err(|e| e.to_string())?;
    app.state::<Views>().0.lock().unwrap().insert(id);
    Ok(())
}
#[tauri::command]
fn select_view(caller: Webview, app: tauri::AppHandle, id: String) -> Result<(), String> {
    guard(&caller)?;
    for label in app.state::<Views>().0.lock().unwrap().iter() {
        if let Some(v) = app.get_webview(label) {
            if *label == id {
                v.show().map_err(|e| e.to_string())?;
                v.set_focus().map_err(|e| e.to_string())?;
            } else {
                v.hide().map_err(|e| e.to_string())?;
            }
        }
    }
    if app.get_webview(&id).is_none() {
        caller.set_focus().map_err(|e| e.to_string())?;
    }
    Ok(())
}
#[tauri::command]
fn close_view(caller: Webview, app: tauri::AppHandle, id: String) -> Result<(), String> {
    guard(&caller)?;
    if !app.state::<Views>().0.lock().unwrap().remove(&id) {
        return Ok(());
    }
    if let Some(v) = app.get_webview(&id) {
        v.close().map_err(|e| e.to_string())?
    }
    Ok(())
}
fn page(app: &tauri::AppHandle, id: &str) -> Result<Webview, String> {
    if !app.state::<Views>().0.lock().unwrap().contains(id) {
        return Err("Unknown tab".into());
    }
    app.get_webview(id).ok_or("Tab unavailable".into())
}
#[tauri::command]
fn navigate_view(
    caller: Webview,
    app: tauri::AppHandle,
    id: String,
    url: String,
) -> Result<(), String> {
    guard(&caller)?;
    page(&app, &id)?
        .navigate(valid_url(&url)?)
        .map_err(|e| e.to_string())
}
#[tauri::command]
fn page_action(
    caller: Webview,
    app: tauri::AppHandle,
    id: String,
    action: String,
) -> Result<(), String> {
    guard(&caller)?;
    let script = match action.as_str() {
        "back" => "history.back()",
        "forward" => "history.forward()",
        "reload" => "location.reload()",
        "stop" => "window.stop()",
        _ => return Err("Unknown action".into()),
    };
    page(&app, &id)?.eval(script).map_err(|e| e.to_string())
}
#[tauri::command]
fn resize_views(
    caller: Webview,
    app: tauri::AppHandle,
    width: f64,
    height: f64,
) -> Result<(), String> {
    guard(&caller)?;
    if !width.is_finite() || !height.is_finite() || width < 1. || height < 1. {
        return Err("Invalid view size".into());
    }
    let bounds = content_bounds(&caller, height)?;
    for id in app.state::<Views>().0.lock().unwrap().iter() {
        if let Some(v) = app.get_webview(id) {
            // Apply the complete rectangle together so no intermediate frame can
            // cover Browser chrome during a resize.
            v.set_bounds(bounds.clone()).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
#[tauri::command]
fn load_workspace(caller: Webview, app: tauri::AppHandle) -> Result<Value, String> {
    guard(&caller)?;
    Ok(std::fs::read(path(&app, "workspace.json")?)
        .ok()
        .and_then(|s| serde_json::from_slice(&s).ok())
        .unwrap_or(Value::Null))
}
#[tauri::command]
fn save_workspace(caller: Webview, app: tauri::AppHandle, state: Value) -> Result<(), String> {
    guard(&caller)?;
    let mut state = state;
    if state.is_object() {
        if let Some(window) = app.get_window("main") {
            if let (Ok(size), Ok(scale)) = (window.inner_size(), window.scale_factor()) {
                let logical = size.to_logical::<f64>(scale);
                state["windowSize"] = json!({"width":logical.width,"height":logical.height});
            }
        }
    }
    if let Some(tabs) = state.get_mut("tabs").and_then(Value::as_array_mut) {
        for tab in tabs {
            if tab["kind"] == "web" {
                let clean = tab["url"]
                    .as_str()
                    .and_then(|s| valid_url(s).ok())
                    .map(|mut u| {
                        u.set_query(None);
                        u.set_fragment(None);
                        u.to_string()
                    })
                    .unwrap_or_default();
                tab["url"] = json!(clean);
                tab["title"] = json!("Website");
            }
            tab.as_object_mut().map(|t| {
                t.remove("error");
                t.remove("loading");
            });
        }
    }
    let data = serde_json::to_vec(&state).map_err(|e| e.to_string())?;
    if data.len() > 256_000 {
        return Err("Workspace too large".into());
    }
    let p = path(&app, "workspace.json")?;
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    std::fs::rename(tmp, p).map_err(|e| e.to_string())
}
#[tauri::command]
fn load_applications(caller: Webview, app: tauri::AppHandle) -> Result<Value, String> {
    guard(&caller)?;
    Ok(std::fs::read(path(&app, "applications.json")?)
        .ok()
        .and_then(|s| serde_json::from_slice(&s).ok())
        .unwrap_or(json!([])))
}
#[tauri::command]
async fn register_application(caller: Webview, app: tauri::AppHandle) -> Result<Value, String> {
    guard(&caller)?;
    let file = rfd::AsyncFileDialog::new()
        .add_filter("Application descriptor", &["json"])
        .pick_file()
        .await
        .ok_or("Registration cancelled")?;
    let bytes = file.read().await;
    if bytes.len() > 16384 {
        return Err("Descriptor too large".into());
    }
    let a: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let target = valid_url(a["launchTarget"].as_str().ok_or("Missing launch target")?)?;
    if target.query().is_some()
        || target.fragment().is_some()
        || (target.scheme() == "http"
            && !matches!(target.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
    {
        return Err("Use HTTPS or loopback HTTP without query parameters or fragments".into());
    }
    let id = a["id"].as_str().ok_or("Missing application identity")?;
    if !(3..=100).contains(&id.len())
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        || !a["name"]
            .as_str()
            .is_some_and(|n| !n.is_empty() && n.len() <= 100)
        || !a["icon"].as_str().is_some_and(|i| i.chars().count() <= 8)
        || !a["integrations"]
            .as_array()
            .is_some_and(|items| items.iter().all(|i| i == "tools" || i == "navigation"))
    {
        return Err("Invalid application descriptor".into());
    }
    let p = path(&app, "applications.json")?;
    let mut apps: Vec<Value> = std::fs::read(&p)
        .ok()
        .and_then(|s| serde_json::from_slice(&s).ok())
        .unwrap_or_default();
    apps.retain(|v| v["id"] != a["id"]);
    apps.push(a.clone());
    std::fs::write(p, serde_json::to_vec(&apps).unwrap()).map_err(|e| e.to_string())?;
    Ok(a)
}
#[cfg(feature = "smoke-test")]
mod smoke;
fn main() {
    tauri::Builder::default()
        .manage(Views::default())
        .setup(|app| {
            #[cfg(feature = "smoke-test")]
            if std::env::var("GARDEN_SMOKE").as_deref() == Ok("1")
                && std::env::var("GARDEN_SMOKE_RESTORE").as_deref() != Ok("1")
            {
                if let Ok(p) = path(app.handle(), "workspace.json") {
                    let _ = std::fs::remove_file(p);
                }
            }
            if let Ok(p) = path(app.handle(), "workspace.json") {
                if let Ok(bytes) = std::fs::read(p) {
                    if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                        if let (Some(w), Some(h)) = (
                            value["windowSize"]["width"].as_f64(),
                            value["windowSize"]["height"].as_f64(),
                        ) {
                            if (800.0..=5000.0).contains(&w) && (600.0..=3000.0).contains(&h) {
                                if let Some(window) = app.get_window("main") {
                                    let _ = window.set_size(LogicalSize::new(w, h));
                                }
                            }
                        }
                    }
                }
            }
            use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
            let items = [
                ("new", "New Tab", "CmdOrCtrl+T"),
                ("close", "Close Tab", "CmdOrCtrl+W"),
                ("address", "Open Location", "CmdOrCtrl+L"),
                ("next", "Next Tab", "Ctrl+Tab"),
                ("previous", "Previous Tab", "Ctrl+Shift+Tab"),
                ("reload", "Reload", "CmdOrCtrl+R"),
                ("back", "Back", "Alt+Left"),
                ("forward", "Forward", "Alt+Right"),
                ("stop", "Stop", "Escape"),
            ];
            let menu = Menu::new(app)?;
            #[cfg(target_os = "macos")]
            {
                let application = Submenu::with_items(
                    app,
                    "Garden Browser",
                    true,
                    &[
                        &PredefinedMenuItem::about(app, None, None)?,
                        &PredefinedMenuItem::separator(app)?,
                        &PredefinedMenuItem::quit(app, None)?,
                    ],
                )?;
                menu.append(&application)?;
            }
            let browser = Submenu::new(app, "Browser", true)?;
            for (id, title, shortcut) in items {
                browser.append(&MenuItem::with_id(app, id, title, true, Some(shortcut))?)?;
            }
            menu.append(&browser)?;
            let edit = Submenu::with_items(
                app,
                "Edit",
                true,
                &[
                    &PredefinedMenuItem::undo(app, None)?,
                    &PredefinedMenuItem::redo(app, None)?,
                    &PredefinedMenuItem::separator(app)?,
                    &PredefinedMenuItem::cut(app, None)?,
                    &PredefinedMenuItem::copy(app, None)?,
                    &PredefinedMenuItem::paste(app, None)?,
                    &PredefinedMenuItem::select_all(app, None)?,
                ],
            )?;
            menu.append(&edit)?;
            app.set_menu(menu)?;
            app.on_menu_event(|app, event| {
                let _ = app.emit_to(
                    tauri::EventTarget::webview("main"),
                    "browser-shortcut",
                    event.id().as_ref(),
                );
            });
            #[cfg(feature = "smoke-test")]
            if std::env::var("GARDEN_SMOKE").as_deref() == Ok("1") {
                smoke::start(app.handle().clone());
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            garden_runtime_info,
            garden_runtime_request,
            open_view,
            select_view,
            close_view,
            navigate_view,
            page_action,
            resize_views,
            load_workspace,
            save_workspace,
            load_applications,
            register_application
        ])
        .run(tauri::generate_context!())
        .expect("Garden Browser failed");
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_privileged_destinations() {
        for u in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "tauri://localhost",
            "https://user:secret@example.com",
        ] {
            assert!(valid_url(u).is_err())
        }
        assert!(valid_url("https://example.com").is_ok());
    }
}

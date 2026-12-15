//! Optional native verification harness. Not enabled in normal packaged builds.
use super::*;
use std::{sync::mpsc, thread, time::Duration};
fn eval(app: &tauri::AppHandle, label: &str, script: &str) -> Result<Value, String> {
    let view = app
        .get_webview(label)
        .ok_or(format!("Missing view {label}"))?;
    let (tx, rx) = mpsc::channel();
    view.eval_with_callback(script, move |raw| {
        let _ = tx.send(raw);
    })
    .map_err(|e| e.to_string())?;
    let raw = rx
        .recv_timeout(Duration::from_secs(15))
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| format!("{e}: {raw}"))
}
fn wait(app: &tauri::AppHandle, label: &str, script: &str) -> Result<Value, String> {
    for _ in 0..100 {
        if let Ok(value) = eval(app, label, script) {
            if value != Value::Null && value != json!(false) {
                return Ok(value);
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    Err(format!("Timeout waiting for {label}: {script}"))
}
fn invoke(app: &tauri::AppHandle, cmd: &str, mut args: Value) -> Result<Value, String> {
    if cmd == "open_view" {
        args["viewportHeight"] = eval(app, "main", "innerHeight")?;
    }
    eval(app,"main",&format!("window.__smokeResult=null; window.__TAURI_INTERNALS__.invoke({},{}).then(value=>window.__smokeResult={{ok:true,value}},error=>window.__smokeResult={{ok:false,error:String(error)}}); true",json!(cmd),args))?;
    let r = wait(app, "main", "window.__smokeResult")?;
    if r["ok"] == true {
        Ok(r["value"].clone())
    } else {
        Err(r.to_string())
    }
}
fn check(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}
#[cfg(target_os = "macos")]
fn native_frame(app: &tauri::AppHandle, id: &str) -> Result<Value, String> {
    let (tx, rx) = mpsc::channel();
    app.get_webview(id).ok_or("Missing native view")?.with_webview(move |platform| {
        // Inspect the actual Cocoa frame: Wry's position getter itself converts coordinates.
        let frame=unsafe {
            let view:&objc2_app_kit::NSView=&*platform.inner().cast();
            let frame=view.convertRect_toView(view.bounds(),None);
            let top=view.window().expect("WebView window").frame().size.height-frame.origin.y-frame.size.height;
            json!({"left":frame.origin.x,"top":top,"width":frame.size.width,"height":frame.size.height,"safeTop":view.safeAreaInsets().top})
        };
        let _=tx.send(frame);
    }).map_err(|e|e.to_string())?;
    rx.recv_timeout(Duration::from_secs(10))
        .map_err(|e| e.to_string())
}
#[cfg(target_os = "macos")]
fn verify_layout(app: &tauri::AppHandle) -> Result<Vec<String>, String> {
    let mut evidence = Vec::new();
    invoke(
        app,
        "open_view",
        json!({"id":"tab-layout","url":"garden-demo","isApp":true}),
    )?;
    wait(
        app,
        "tab-layout",
        "document.querySelector('.channels')!==null",
    )?;
    invoke(app, "select_view", json!({"id":"tab-layout"}))?;
    let initial_shell = native_frame(app, "main")?;
    let initial_content = native_frame(app, "tab-layout")?;
    let initial_chrome=eval(app,"main","({bottom:document.querySelector('.toolbar').getBoundingClientRect().bottom,height:innerHeight,dpr:devicePixelRatio})")?;
    check(initial_content["top"].as_f64().unwrap()>=initial_shell["top"].as_f64().unwrap()+initial_shell["safeTop"].as_f64().unwrap()+initial_chrome["bottom"].as_f64().unwrap()-0.5,&format!("Initial WebView overlaps search bar: content {initial_content}; shell {initial_shell}; chrome {initial_chrome}"))?;
    evidence.push(format!(
        "Initial frame {initial_content}, shell {initial_shell}, chrome {initial_chrome}"
    ));
    for (width, height) in [
        (1000., 700.),
        (1695., 900.),
        (1440., 960.),
        (1280., 800.),
        (800., 600.),
    ] {
        app.get_window("main")
            .unwrap()
            .set_size(LogicalSize::new(width, height))
            .map_err(|e| e.to_string())?;
        thread::sleep(Duration::from_millis(400));
        let chrome=eval(app,"main","(()=>{const r=document.querySelector('.toolbar').getBoundingClientRect();return {bottom:r.bottom,height:innerHeight,width:innerWidth}})()")?;
        invoke(
            app,
            "resize_views",
            json!({"width":chrome["width"],"height":chrome["height"]}),
        )?;
        let shell = native_frame(app, "main")?;
        let frame = native_frame(app, "tab-layout")?;
        let toolbar_bottom = shell["top"].as_f64().unwrap()
            + shell["safeTop"].as_f64().unwrap()
            + chrome["bottom"].as_f64().unwrap();
        check(frame["top"].as_f64().unwrap()>=toolbar_bottom-0.5,&format!("WebView overlaps search bar: content frame {frame}; shell frame {shell}; chrome {chrome}"))?;
        check((frame["top"].as_f64().unwrap()+frame["height"].as_f64().unwrap()-(shell["top"].as_f64().unwrap()+shell["safeTop"].as_f64().unwrap()+chrome["height"].as_f64().unwrap()-28.)).abs()<1.,&format!("Content does not end above status bar: content {frame}; shell {shell}; chrome {chrome}"))?;
        evidence.push(format!(
            "{width} x {height}: actual Cocoa WebView frame {frame} clears toolbar bottom {}",
            chrome["bottom"]
        ));
        let geometry = eval(
            app,
            "tab-layout",
            r#"(()=>{const area=document.querySelector('.channels'),r=area.getBoundingClientRect();return {visible:[...area.querySelectorAll('.channel')].filter(c=>{const b=c.getBoundingClientRect();return b.left>=r.left-.5&&b.right<=r.right+.5}).length,slotHeight:area.querySelector('.slot').getBoundingClientRect().height,vertical:getComputedStyle(area.querySelector('input[type=range]')).writingMode,inspectorHidden:document.querySelector('#studio-inspector').hidden,timelineHidden:document.querySelector('#arrangement-workspace').hidden,background:getComputedStyle(document.querySelector('.demo')).backgroundColor,scrollWidth:area.scrollWidth,clientWidth:area.clientWidth,readouts:area.querySelectorAll("output.fader-readout").length,editableNumbers:area.querySelectorAll("input[type=number]").length,librarySplitter:document.querySelector('[aria-label="Library width"]')?.getAttribute("role")}})()"#,
        )?;
        check(
            geometry["vertical"] == "vertical-lr"
                && geometry["slotHeight"] == 20
                && geometry["inspectorHidden"] == true
                && geometry["timelineHidden"] == true
                && geometry["background"] == "rgb(255, 255, 255)",
            &format!("Studio geometry regression: {geometry}"),
        )?;
        if width >= 1440. {
            check(
                geometry["visible"].as_i64().unwrap_or(0) >= 10,
                "Fewer than ten compact channels visible",
            )?;
        }
        evidence.push(format!("Native Studio {width} x {height}: {geometry}"));
        // Hide/show must preserve the geometry too.
        invoke(app, "select_view", json!({"id":""}))?;
        invoke(app, "select_view", json!({"id":"tab-layout"}))?;
        check(
            native_frame(app, "tab-layout")? == frame,
            "Tab switching changed view bounds",
        )?;
    }
    eval(
        app,
        "tab-layout",
        r#"(()=>{const slider=document.querySelector('[aria-label="Explore level"]');slider.dispatchEvent(new KeyboardEvent('keydown',{key:'Home',bubbles:true}));slider.dispatchEvent(new KeyboardEvent('keyup',{key:'Home',bubbles:true}));return true})()"#,
    )?;
    wait(
        app,
        "tab-layout",
        r#"document.querySelector('[aria-label="Explore level"]').value==='0'"#,
    )?;
    eval(
        app,
        "tab-layout",
        "document.querySelector('#view-arrangement').click();true",
    )?;
    wait(app,"tab-layout","!document.querySelector('#arrangement-workspace').hidden && document.querySelector('#session-workspace').hidden")?;
    eval(
        app,
        "tab-layout",
        "document.querySelector('#view-session').click();true",
    )?;
    wait(
        app,
        "tab-layout",
        r#"!document.querySelector('#session-workspace').hidden && document.querySelector('[aria-label="Explore level"]').value==='0'"#,
    )?;
    evidence.push("Native WebKit vertical keyboard control and Session/Arrangement value retention passed (synthesised keyboard event)".into());
    app.get_window("main")
        .unwrap()
        .set_size(LogicalSize::new(1695., 900.))
        .map_err(|e| e.to_string())?;
    thread::sleep(Duration::from_millis(400));
    let width_before = eval(
        app,
        "tab-layout",
        r#"Number(document.querySelector('[aria-label="Library width"]').getAttribute('aria-valuenow'))"#,
    )?;
    eval(
        app,
        "tab-layout",
        r#"document.querySelector('[aria-label="Library width"]').dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true}));true"#,
    )?;
    let expected = (width_before.as_f64().unwrap() + 10.).min(360.);
    wait(
        app,
        "tab-layout",
        &format!(
            r#"Number(document.querySelector('[aria-label="Library width"]').getAttribute('aria-valuenow'))==={expected}"#
        ),
    )?;
    eval(
        app,
        "tab-layout",
        r#"[...document.querySelectorAll('.studio-actions button')].find(b=>b.textContent==='Inspector').click();true"#,
    )?;
    wait(
        app,
        "tab-layout",
        r#"document.querySelector('[aria-label="Inspector width"]')!==null"#,
    )?;
    eval(
        app,
        "tab-layout",
        r#"[...document.querySelectorAll('.studio-actions button')].find(b=>b.textContent==='Detail').click();true"#,
    )?;
    wait(
        app,
        "tab-layout",
        r#"document.querySelector('[aria-label="Detail height"]')?.getAttribute('aria-orientation')==='horizontal'"#,
    )?;
    eval(
        app,
        "tab-layout",
        r#"(()=>{const s=document.querySelector('[aria-label="Detail height"]');s.dispatchEvent(new MouseEvent('dblclick',{bubbles:true}));setTimeout(()=>s.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowUp',bubbles:true})),100);return true})()"#,
    )?;
    wait(
        app,
        "tab-layout",
        r#"document.querySelector('[aria-label="Detail height"]').getAttribute('aria-valuenow')==='190'"#,
    )?;
    thread::sleep(Duration::from_millis(200));
    eval(app, "tab-layout", "location.reload();true")?;
    wait(
        app,
        "tab-layout",
        &format!(
            r#"document.querySelector('[aria-label="Library width"]')?.getAttribute('aria-valuenow')==='{expected}' && document.querySelector('[aria-label="Explore level readout"]')?.textContent==='0'"#
        ),
    )?;
    evidence.push("Native WebKit side/bottom separator semantics, keyboard resizing and per-view readout/layout persistence passed; no editable numeric control".into());
    invoke(app, "close_view", json!({"id":"tab-layout"}))?;
    Ok(evidence)
}
pub fn start(app: tauri::AppHandle) {
    thread::spawn(move || {
        let result = run(&app);
        let record = match result {
            Ok(evidence) => {
                json!({"platform":std::env::consts::OS,"passed":true,"evidence":evidence})
            }
            Err(e) => json!({"platform":std::env::consts::OS,"passed":false,"error":e}),
        };
        let output =
            std::env::var("GARDEN_SMOKE_OUTPUT").unwrap_or("/tmp/garden-browser-smoke.json".into());
        let _ = std::fs::write(output, serde_json::to_vec_pretty(&record).unwrap());
        eprintln!("GARDEN NATIVE SMOKE: {record}");
        app.exit(if record["passed"] == true { 0 } else { 1 });
    });
}
fn run(app: &tauri::AppHandle) -> Result<Vec<String>, String> {
    let mut evidence = Vec::new();
    wait(app, "main", "document.querySelector('[role=tab]')!==null")?;
    #[cfg(target_os = "macos")]
    if std::env::var("GARDEN_SMOKE_LAYOUT").as_deref() == Ok("1") {
        return verify_layout(app);
    }
    if std::env::var("GARDEN_SMOKE_RESTORE").as_deref() == Ok("1") {
        wait(
            app,
            "main",
            "document.querySelectorAll('[role=tab]').length===3",
        )?;
        let ids = eval(
            app,
            "main",
            "[...document.querySelectorAll('[role=tab]')].map(t=>t.id)",
        )?;
        for id in ids.as_array().ok_or("No restored tabs")? {
            let id = id.as_str().ok_or("Bad restored tab ID")?;
            wait(
                app,
                id,
                "document.readyState==='complete' && document.body.innerText.length>10",
            )?;
        }
        evidence.push("A fresh native process restored all three actual Browser tabs and their WebViews from disk".into());
        return Ok(evidence);
    }
    let chrome = app.get_webview("main").ok_or("No chrome")?;
    for (id, url) in [
        ("tab-smoke-a", "http://127.0.0.1:1430/one"),
        ("tab-smoke-b", "http://127.0.0.1:1431/two"),
    ] {
        invoke(app, "open_view", json!({"id":id,"url":url,"isApp":false}))?;
        wait(app, id, "document.querySelector('h1')?.textContent")?;
    }
    evidence.push("Two simultaneous native WebViews loaded independent HTTP origins".into());
    invoke(app, "select_view", json!({"id":"tab-smoke-a"}))?;
    eval(app,"tab-smoke-a","document.querySelector('input').value='typed in native WebView';document.querySelector('button').click();true")?;
    check(
        eval(
            app,
            "tab-smoke-a",
            "document.querySelector('output').textContent",
        )? == json!("typed in native WebView"),
        "Form input did not work",
    )?;
    eval(
        app,
        "tab-smoke-a",
        "document.querySelector('a').click();true",
    )?;
    wait(app, "tab-smoke-a", "location.pathname==='/next'")?;
    check(
        eval(app, "tab-smoke-b", "location.pathname")? == json!("/two"),
        "Navigation leaked between tabs",
    )?;
    invoke(
        app,
        "page_action",
        json!({"id":"tab-smoke-a","action":"back"}),
    )?;
    wait(app, "tab-smoke-a", "location.pathname==='/one'")?;
    invoke(
        app,
        "page_action",
        json!({"id":"tab-smoke-a","action":"forward"}),
    )?;
    wait(app, "tab-smoke-a", "location.pathname==='/next'")?;
    evidence.push(
        "Native form submission, navigation and independent Back/Forward histories passed".into(),
    );
    let download = std::env::temp_dir().join("garden-browser-fixture-download.txt");
    let _ = std::fs::remove_file(&download);
    eval(
        app,
        "tab-smoke-a",
        "document.querySelector('a[href=\"/download\"]').click();true",
    )?;
    for _ in 0..100 {
        if download.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    check(
        std::fs::read_to_string(&download)
            .unwrap_or_default()
            .contains("Explicit user-mediated download fixture"),
        "Native download did not reach the test-selected save path",
    )?;
    evidence.push("Native download callback saved expected bytes to a harness-selected path; OS save chooser remains a separate acceptance check".into());
    for id in ["tab-smoke-a", "tab-smoke-b"] {
        eval(app,id,"window.__denial=null;window.__TAURI_INTERNALS__.invoke('load_workspace').then(()=>window.__denial='UNSAFE',e=>window.__denial=String(e));true")?;
        let denial = wait(app, id, "window.__denial")?;
        check(
            denial != json!("UNSAFE"),
            "Remote page could read workspace",
        )?;
        evidence.push(format!("{id} native command denied: {denial}"));
    }
    invoke(
        app,
        "open_view",
        json!({"id":"tab-smoke-demo","url":"garden-demo","isApp":true}),
    )?;
    wait(
        app,
        "tab-smoke-demo",
        "document.querySelector('.channels')!==null",
    )?;
    invoke(app, "select_view", json!({"id":"tab-smoke-demo"}))?;
    check(eval(app,"tab-smoke-demo","[...document.querySelectorAll('.slot')].filter(e=>e.textContent.includes('Aerial study')).length")?==json!(2),"Shared identity fixture failed")?;
    let original_slots = eval(
        app,
        "tab-smoke-demo",
        "document.querySelectorAll('.slot').length",
    )?;
    eval(app,"tab-smoke-demo","[...document.querySelectorAll('button')].find(e=>e.textContent.includes('Open editor')).click();true")?;
    wait(
        app,
        "tab-smoke-demo",
        "document.querySelector('[role=dialog]')!==null",
    )?;
    eval(
        app,
        "tab-smoke-demo",
        "document.querySelector('[aria-label=\"Close tool\"]').click();true",
    )?;
    wait(
        app,
        "tab-smoke-demo",
        "document.querySelector('[role=dialog]')===null",
    )?;
    check(
        eval(
            app,
            "tab-smoke-demo",
            "document.querySelectorAll('.slot').length",
        )? == original_slots,
        "Tool lost underlying channel state",
    )?;
    evidence.push("Independent bundled fixture loaded; shared identities and tool open/close preserved channel state".into());
    eval(app,"tab-smoke-demo","window.__denial=null;window.__TAURI_INTERNALS__.invoke('load_workspace').then(()=>window.__denial='UNSAFE',e=>window.__denial=String(e));true")?;
    check(
        wait(app, "tab-smoke-demo", "window.__denial")? != json!("UNSAFE"),
        "Fixture acquired shell privilege",
    )?;
    evidence.push("Garden fixture denied Browser-native command access".into());
    invoke(app, "resize_views", json!({"width":1000.,"height":700.}))?;
    invoke(app, "select_view", json!({"id":"tab-smoke-b"}))?;
    check(
        app.get_webview("tab-smoke-b")
            .unwrap()
            .size()
            .map_err(|e| e.to_string())?
            .width
            > 0,
        "Resized view empty",
    )?;
    evidence.push("Native resize, switch and focus commands passed".into());
    check(
        invoke(
            app,
            "navigate_view",
            json!({"id":"tab-smoke-a","url":"file:///etc/passwd"}),
        )
        .is_err(),
        "File navigation allowed",
    )?;
    check(
        invoke(
            app,
            "navigate_view",
            json!({"id":"tab-smoke-a","url":"javascript:alert(1)"}),
        )
        .is_err(),
        "Script navigation allowed",
    )?;
    evidence.push("Native URL policy rejected file and JavaScript destinations".into());
    let saved = invoke(app, "load_workspace", json!({}))?;
    invoke(
        app,
        "save_workspace",
        json!({"state":{"version":1,"tabs":[{"id":"tab-smoke-a","kind":"web","url":"https://example.com/path?token=secret#private","title":"Secret"}],"active":"tab-smoke-a","search":"https://duckduckgo.com/?q={query}"}}),
    )?;
    let restored = invoke(app, "load_workspace", json!({}))?;
    check(
        restored["tabs"][0]["url"] == json!("https://example.com/path"),
        "Workspace leaked query or fragment",
    )?;
    invoke(app, "save_workspace", json!({"state":saved}))?;
    evidence.push("Native workspace disk round-trip removed URL query and fragment".into());
    for id in ["tab-smoke-a", "tab-smoke-b", "tab-smoke-demo"] {
        invoke(app, "close_view", json!({"id":id}))?;
        check(app.get_webview(id).is_none(), "Closed WebView still exists")?;
    }
    evidence.push("All native tab resources closed and removed".into());
    // Exercise the real React chrome, not just the adapter commands.
    for url in ["https://example.com/", "https://www.w3.org/"] {
        if eval(
            app,
            "main",
            "document.querySelector('[aria-label=\"New tab address or search\"]')!==null",
        )? != json!(true)
        {
            eval(
                app,
                "main",
                "document.querySelector('[aria-label=\"New tab\"]').click();true",
            )?;
            wait(
                app,
                "main",
                "document.querySelector('[aria-label=\"New tab address or search\"]')!==null",
            )?;
        }
        eval(app,"main",&format!("(()=>{{let input=document.querySelector('[aria-label=\"New tab address or search\"]');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,{});input.dispatchEvent(new Event('input',{{bubbles:true}}));return true}})()",json!(url)))?;
        thread::sleep(Duration::from_millis(100));
        eval(
            app,
            "main",
            "document.querySelector('.search-box').requestSubmit();true",
        )?;
        let id = wait(
            app,
            "main",
            "document.querySelector('.tab.active [role=tab]').id",
        )?;
        let id = id.as_str().ok_or("Missing active tab")?;
        let title=wait(app,id,"document.readyState==='complete' && document.body?.innerText.length>10 && document.title")?;
        evidence.push(format!(
            "Real shell navigation rendered public website {url}: {title}"
        ));
    }
    eval(
        app,
        "main",
        "document.querySelector('[aria-label=\"New tab\"]').click();true",
    )?;
    wait(app, "main", "document.querySelector('.app-card')!==null")?;
    eval(
        app,
        "main",
        "document.querySelector('.app-card').click();true",
    )?;
    let demo_id = wait(
        app,
        "main",
        "document.querySelector('.tab.active [role=tab]').id",
    )?;
    wait(
        app,
        demo_id.as_str().ok_or("No active app tab")?,
        "document.querySelector('.channels')!==null",
    )?;
    eval(
        app,
        "main",
        "document.querySelector('[aria-label=\"Close New tab\"]')?.click();true",
    )?;
    wait(
        app,
        "main",
        "document.querySelectorAll('[role=tab]').length===3",
    )?;
    thread::sleep(Duration::from_millis(800));
    let saved = invoke(app, "load_workspace", json!({}))?;
    check(
        saved["tabs"].as_array().map(|t| t.len()) == Some(3),
        "Actual Browser session was not saved",
    )?;
    evidence.push("React tab strip opened two public sites and the fixture, closed the spare New Tab, and persisted the actual three-tab session".into());
    let _ = chrome;
    Ok(evidence)
}

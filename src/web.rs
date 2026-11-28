//! Local web server + JSON API for `ipacli web`.
//! Runs on 127.0.0.1:<random-port>, opens in Open Minis's browser sheet
//! (`minis-open`), and streams uploaded IPAs directly to disk so memory stays
//! low on iOS.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use std::collections::HashMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex as AsyncMutex, Notify};

use crate::apple::gsa::{self, CodeKind};
use crate::apple::portal::{Portal, Team};
use crate::device::services;
use crate::device::session::{self, Session};
use crate::install::{self, Context, Installed, Options, Reuse};
use crate::pairing::flow::{self, Event};
use crate::{logf, minis, net, state};

const HTML: &str = include_str!("ui.html");

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CatalogApp {
    pub id: String,
    pub name: String,
    pub subtitle: String,
    pub version: String,
    pub category: String,
    pub download_url: String,
    pub icon_url: String,
    pub source_name: String,
    pub badge: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedSource {
    pub name: String,
    pub url: String,
}

#[derive(Clone, Default, Serialize)]
struct TaskState {
    title: String,
    step: String,
    progress: Option<u32>,
    error: String,
    done: bool,
}

#[derive(Clone, Serialize)]
struct QuestionState {
    id: u64,
    kind: String, // "code" | "choice"
    title: String,
    message: String,
    options: Vec<String>,
}

#[derive(Default)]
struct Inner {
    task: Option<TaskState>,
    question: Option<QuestionState>,
    answers: HashMap<u64, oneshot::Sender<Option<String>>>,
    next_q: u64,
    pairing_code: String,
    pairing_waiting: bool,
    catalog: Vec<CatalogApp>,
    sources: Vec<SavedSource>,
    vpn: Option<bool>,
}

#[derive(Clone)]
struct WebApp {
    token: String,
    inner: Arc<Mutex<Inner>>,
    busy: Arc<AsyncMutex<()>>,
    quit: Arc<Notify>,
}

fn featured_apps() -> Vec<CatalogApp> {
    vec![
        CatalogApp {
            id: "com.SideStore.SideStore".into(),
            name: "SideStore".into(),
            subtitle: "Bilgisayarsız uygulama mağazası ve otomatik yenileyici".into(),
            version: "Latest".into(),
            category: "Mağazalar".into(),
            download_url: "https://github.com/SideStore/SideStore/releases/latest/download/SideStore.ipa".into(),
            icon_url: "https://raw.githubusercontent.com/SideStore/SideStore/develop/AltStore/Resources/Icons.xcassets/AppIcon.appiconset/1024.png".into(),
            source_name: "Öne Çıkanlar".into(),
            badge: "Popüler".into(),
        },
        CatalogApp {
            id: "com.rileytestut.AltStore".into(),
            name: "AltStore Classic".into(),
            subtitle: "Klasik iOS sideload mağazası".into(),
            version: "2.3.3".into(),
            category: "Mağazalar".into(),
            download_url: "https://cdn.altstore.io/file/altstore/apps/altstore/2_3_3.ipa".into(),
            icon_url: "https://user-images.githubusercontent.com/705880/65270980-1eb96f80-dad1-11e9-9367-78ccd25ceb02.png".into(),
            source_name: "Öne Çıkanlar".into(),
            badge: "Klasik".into(),
        },
        CatalogApp {
            id: "com.kdt.livecontainer".into(),
            name: "LiveContainer".into(),
            subtitle: "3 uygulama limitini aş: tek slot içinde sınırsız IPA çalıştır".into(),
            version: "Latest".into(),
            category: "Araçlar".into(),
            download_url: "https://github.com/LiveContainer/LiveContainer/releases/latest/download/LiveContainer.ipa".into(),
            icon_url: "https://raw.githubusercontent.com/LiveContainer/LiveContainer/main/Resources/Assets.xcassets/AppIcon.appiconset/AppIcon1024.png".into(),
            source_name: "Öne Çıkanlar".into(),
            badge: "Önerilen".into(),
        },
        CatalogApp {
            id: "com.kdt.livecontainer.sidestore".into(),
            name: "LiveContainer + SideStore".into(),
            subtitle: "LiveContainer ve gömülü SideStore bir arada".into(),
            version: "Latest".into(),
            category: "Mağazalar".into(),
            download_url: "https://github.com/LiveContainer/LiveContainer/releases/latest/download/LiveContainer%2BSideStore.ipa".into(),
            icon_url: "https://raw.githubusercontent.com/LiveContainer/LiveContainer/main/Resources/Assets.xcassets/AppIcon.appiconset/AppIcon1024.png".into(),
            source_name: "Öne Çıkanlar".into(),
            badge: "Hepsi Bir Arada".into(),
        },
        CatalogApp {
            id: "com.stik.StikDebug".into(),
            name: "StikDebug".into(),
            subtitle: "Emülatörler için tek dokunuşla cihaz içi JIT etkinleştirici".into(),
            version: "3.2.2".into(),
            category: "Araçlar".into(),
            download_url: "https://github.com/StephenDev0/StikDebug/releases/download/3.2.2/StikDebug-3.2.2.ipa".into(),
            icon_url: "https://raw.githubusercontent.com/StephenDev0/StikDebug/main/assets/StikDebug_26.icon/Assets/STIKCOIN-10-removebg-preview.png".into(),
            source_name: "Öne Çıkanlar".into(),
            badge: "JIT".into(),
        },
    ]
}

fn default_sources() -> Vec<SavedSource> {
    vec![
        SavedSource {
            name: "SideStore Team Picks".into(),
            url: "https://community-apps.sidestore.io/sidecommunity.json".into(),
        },
        SavedSource {
            name: "AltStore Official".into(),
            url: "https://apps.altstore.io".into(),
        },
        SavedSource {
            name: "UTM Repository".into(),
            url: "https://alt.getutm.app".into(),
        },
        SavedSource {
            name: "Provenance Emulator".into(),
            url: "https://provenance-emu.com/apps.json".into(),
        },
        SavedSource {
            name: "Feather Repository".into(),
            url: "https://raw.githubusercontent.com/khcrysalis/Feather/main/app-repo.json".into(),
        },
    ]
}

fn load_sources() -> Vec<SavedSource> {
    let path = state::path("sources.json");
    if let Ok(bytes) = std::fs::read(&path) {
        if let Ok(list) = serde_json::from_slice::<Vec<SavedSource>>(&bytes) {
            if !list.is_empty() {
                return list;
            }
        }
    }
    let defaults = default_sources();
    save_sources(&defaults);
    defaults
}

fn save_sources(sources: &[SavedSource]) {
    if let Ok(b) = serde_json::to_vec_pretty(sources) {
        let _ = std::fs::write(state::path("sources.json"), b);
    }
}

async fn fetch_source_apps(url: &str) -> Result<(String, Vec<CatalogApp>), String> {
    let http = net::client();
    let val: Json = http
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("kaynak indirilemedi: {e}"))?
        .json()
        .await
        .map_err(|e| format!("gecersiz JSON kaynagi: {e}"))?;

    let source_name = val
        .get("name")
        .and_then(Json::as_str)
        .unwrap_or("Özel Kaynak")
        .to_string();

    let mut out = Vec::new();
    for app in val.get("apps").and_then(Json::as_array).into_iter().flatten() {
        let name = app.get("name").and_then(Json::as_str).unwrap_or("").trim();
        let id = app
            .get("bundleIdentifier")
            .and_then(Json::as_str)
            .unwrap_or("")
            .trim();
        if name.is_empty() || id.is_empty() {
            continue;
        }
        let versions = app.get("versions").and_then(Json::as_array);
        let latest = versions.and_then(|v| v.first());
        let download_url = latest
            .and_then(|v| v.get("downloadURL"))
            .and_then(Json::as_str)
            .or_else(|| app.get("downloadURL").and_then(Json::as_str))
            .unwrap_or("")
            .trim();
        if !download_url.starts_with("http://") && !download_url.starts_with("https://") {
            continue;
        }
        let version = latest
            .and_then(|v| v.get("version"))
            .and_then(Json::as_str)
            .or_else(|| app.get("version").and_then(Json::as_str))
            .unwrap_or("")
            .to_string();
        let subtitle = app
            .get("subtitle")
            .and_then(Json::as_str)
            .or_else(|| app.get("localizedDescription").and_then(Json::as_str))
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        let icon_url = app
            .get("iconURL")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        out.push(CatalogApp {
            id: id.to_string(),
            name: name.to_string(),
            subtitle,
            version,
            category: source_name.clone(),
            download_url: download_url.to_string(),
            icon_url,
            source_name: source_name.clone(),
            badge: String::new(),
        });
    }
    Ok((source_name, out))
}

impl WebApp {
    fn new() -> Self {
        let mut tok = [0u8; 16];
        for b in &mut tok {
            *b = rand::random();
        }
        let sources = load_sources();
        let inner = Inner {
            catalog: featured_apps(),
            sources,
            ..Default::default()
        };
        Self {
            token: hex::encode(tok),
            inner: Arc::new(Mutex::new(inner)),
            busy: Arc::new(AsyncMutex::new(())),
            quit: Arc::new(Notify::new()),
        }
    }

    fn set_task(&self, f: impl FnOnce(&mut TaskState)) {
        let mut i = self.inner.lock().unwrap();
        let t = i.task.get_or_insert_with(TaskState::default);
        f(t);
    }

    fn step(&self, text: impl Into<String>) {
        let text = text.into();
        logf!("web: {text}");
        self.set_task(|t| {
            t.step = text;
            t.progress = None;
        });
    }

    fn progress(&self, text: impl Into<String>, pct: u32) {
        let text = text.into();
        self.set_task(|t| {
            t.step = text;
            t.progress = Some(pct.min(100));
        });
    }

    async fn ask(&self, kind: &str, title: String, message: String, options: Vec<String>) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        {
            let mut i = self.inner.lock().unwrap();
            i.next_q += 1;
            let id = i.next_q;
            i.answers.insert(id, tx);
            i.question = Some(QuestionState {
                id,
                kind: kind.into(),
                title,
                message,
                options,
            });
        }
        let answer = rx.await.ok().flatten();
        self.inner.lock().unwrap().question = None;
        answer
    }

    fn answer(&self, id: u64, value: Option<String>) {
        if let Some(tx) = self.inner.lock().unwrap().answers.remove(&id) {
            let _ = tx.send(value);
        }
    }

    fn spawn_job<F, Fut>(&self, title: &str, job: F) -> Result<(), String>
    where
        F: FnOnce(WebApp) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<String, String>> + Send,
    {
        if self.busy.try_lock().is_err() {
            return Err("Şu an başka bir işlem çalışıyor, bitmesini bekleyin.".into());
        }
        let app = self.clone();
        let title = title.to_string();
        tokio::spawn(async move {
            let _guard = app.busy.lock().await;
            let _alive = minis::KeepAlive::speech();
            {
                let mut i = app.inner.lock().unwrap();
                i.task = Some(TaskState {
                    title: title.clone(),
                    step: "Başlatılıyor...".into(),
                    ..Default::default()
                });
            }
            let res = job(app.clone()).await;
            let mut i = app.inner.lock().unwrap();
            let t = i.task.get_or_insert_with(TaskState::default);
            t.done = true;
            t.progress = None;
            match res {
                Ok(msg) => t.step = msg,
                Err(err) => t.error = err,
            }
        });
        Ok(())
    }

    async fn reload_catalog(&self) {
        let sources = self.inner.lock().unwrap().sources.clone();
        let fetched = futures_util::future::join_all(
            sources.iter().map(|s| fetch_source_apps(&s.url)),
        )
        .await;
        let mut all = featured_apps();
        let mut seen = std::collections::HashSet::new();
        for a in &all {
            seen.insert(a.download_url.clone());
        }
        for res in fetched {
            if let Ok((_, apps)) = res {
                for a in apps {
                    if seen.insert(a.download_url.clone()) {
                        all.push(a);
                    }
                }
            }
        }
        self.inner.lock().unwrap().catalog = all;
    }

    fn snapshot(&self) -> Json {
        let i = self.inner.lock().unwrap();
        let record = flow::load_record();
        let account = gsa::Account::load();
        let team = crate::load_team();
        let installed = install::installed();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "setup": {
                "vpn": i.vpn,
                "paired": record.is_some(),
                "device_name": record.as_ref().map(|r| r.peer.name.as_str()).unwrap_or(""),
                "signed_in": account.is_some(),
                "email": account.as_ref().map(|a| a.email.as_str()).unwrap_or(""),
                "team_name": team.as_ref().map(|t| t.name.as_str()).unwrap_or(""),
                "free": team.as_ref().map(|t| t.free),
            },
            "pairing_waiting": i.pairing_waiting,
            "pairing_code": i.pairing_code,
            "task": i.task,
            "question": i.question,
            "catalog": i.catalog,
            "sources": i.sources,
            "installed": installed,
            "now": crate::unix_now(),
        })
    }
}

pub async fn serve(port_opt: Option<u16>) -> Result<(), String> {
    let bind_port = port_opt.unwrap_or(0);
    let listener = TcpListener::bind(("127.0.0.1", bind_port))
        .await
        .map_err(|e| format!("web sunucusu baslatilamadi: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let url = format!("http://127.0.0.1:{port}/");

    let app = WebApp::new();
    // Initial VPN & custom sources check in background
    {
        let app = app.clone();
        tokio::spawn(async move {
            let up = session::vpn_up().await;
            app.inner.lock().unwrap().vpn = Some(up);
            app.reload_catalog().await;
        });
    }

    println!("Pamir Web Arayüzü hazır: {url}");
    println!("Kapatmak için Ctrl-C veya arayüzden Ayarlar > Kapat'ı kullanın.");
    if !minis::open(&url) {
        println!("Open Minis tarayıcısında şu adresi açın: {url}");
    }

    loop {
        tokio::select! {
            _ = app.quit.notified() => {
                println!("Pamir web arayüzü kapatıldı.");
                return Ok(());
            }
            _ = tokio::signal::ctrl_c() => {
                println!("\nPamir web arayüzü kapatıldı.");
                return Ok(());
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let app = app.clone();
                tokio::spawn(async move {
                    let _ = handle_conn(stream, app).await;
                });
            }
        }
    }
}

async fn handle_conn(mut stream: TcpStream, app: WebApp) -> io::Result<()> {
    // Read HTTP headers (up to 64 KB)
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if buf.len() > 65536 {
            return Ok(());
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_path = parts.next().unwrap_or("/");
    let (path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));

    let mut content_length: usize = 0;
    let mut token = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("x-ipacli-token") {
                token = v.trim().to_string();
            }
        }
    }

    let already = &buf[header_end..];

    if method == "GET" && path == "/" {
        let html = HTML.replace("__IPACLI_TOKEN__", &app.token);
        send_response(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes()).await?;
        return Ok(());
    }

    if path.starts_with("/api/") && token != app.token {
        send_json(&mut stream, "403 Forbidden", &json!({"error": "yetkisiz istek"})).await?;
        return Ok(());
    }

    // Special streaming endpoint for IPA file uploads so we never buffer 500MB in RAM!
    if method == "POST" && path == "/api/upload-ipa" {
        let params = parse_query(query);
        let raw_name = params.get("name").cloned().unwrap_or_else(|| "uploaded.ipa".into());
        let safe_name: String = raw_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let ipa_dir = state::path("ipas");
        let _ = std::fs::create_dir_all(&ipa_dir);
        let dest = ipa_dir.join(format!("{}-{safe_name}", crate::unix_now()));

        let mut file = match std::fs::File::create(&dest) {
            Ok(f) => f,
            Err(e) => {
                send_json(&mut stream, "500 Internal Server Error", &json!({"error": e.to_string()})).await?;
                return Ok(());
            }
        };
        let mut remaining = content_length;
        let first_take = already.len().min(remaining);
        if first_take > 0 {
            let _ = file.write_all(&already[..first_take]);
            remaining -= first_take;
        }
        let mut chunk = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let to_read = remaining.min(chunk.len());
            let n = stream.read(&mut chunk[..to_read]).await?;
            if n == 0 {
                break;
            }
            let _ = file.write_all(&chunk[..n]);
            remaining -= n;
        }
        let _ = file.flush();
        drop(file);

        let opts = Options {
            remove_extensions: params.get("remove_extensions").is_some_and(|v| v == "1" || v == "true"),
            increased_memory: params.get("more_ram").is_some_and(|v| v == "1" || v == "true"),
            icon: String::new(),
        };
        let custom_id = params.get("bundle_id").cloned().filter(|s| !s.trim().is_empty());

        match start_install_job(&app, None, Some(dest), opts, custom_id, String::new()) {
            Ok(()) => send_json(&mut stream, "200 OK", &json!({"ok": true})).await?,
            Err(e) => send_json(&mut stream, "409 Conflict", &json!({"error": e})).await?,
        }
        return Ok(());
    }

    // Small JSON bodies (max 1 MB)
    let mut body = Vec::with_capacity(content_length.min(1 << 20));
    if content_length > 0 && content_length <= (1 << 20) {
        let take = already.len().min(content_length);
        body.extend_from_slice(&already[..take]);
        while body.len() < content_length {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            let need = content_length - body.len();
            body.extend_from_slice(&tmp[..n.min(need)]);
        }
    }
    let json_body: Json = serde_json::from_slice(&body).unwrap_or(Json::Null);

    match (method, path) {
        ("GET", "/api/state") => {
            send_json(&mut stream, "200 OK", &app.snapshot()).await?;
        }
        ("POST", "/api/check-vpn") => {
            let up = session::vpn_up().await;
            app.inner.lock().unwrap().vpn = Some(up);
            send_json(&mut stream, "200 OK", &json!({"vpn": up})).await?;
        }
        ("POST", "/api/pair") => {
            let use_player = json_body["player"].as_bool().unwrap_or(true);
            let res = app.spawn_job("Cihaz Eşleştirme", move |app| async move {
                app.inner.lock().unwrap().pairing_waiting = true;
                app.inner.lock().unwrap().pairing_code.clear();
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Event>();
                let app_ev = app.clone();
                let watcher = tokio::spawn(async move {
                    while let Some(ev) = rx.recv().await {
                        match ev {
                            Event::Waiting { .. } => {
                                app_ev.step("Ayarlar > Gizlilik ve Güvenlik > Geliştirici Modu > Pair with ipacli seçeneğine dokunun.");
                            }
                            Event::Code { code, .. } => {
                                let spaced = format!("{} {}", &code[..3], &code[3..]);
                                app_ev.inner.lock().unwrap().pairing_code = spaced.clone();
                                app_ev.step(format!("Eşleştirme kodu: {spaced} (Ayarlar'da girin)"));
                            }
                            Event::WrongCode { attempts_left } => {
                                app_ev.step(format!("Yanlış kod. Kalan deneme: {attempts_left}"));
                            }
                            Event::Paired { name } => {
                                app_ev.step(format!("'{name}' ile eşleştirildi!"));
                            }
                        }
                    }
                });
                let result = flow::run(tx, use_player).await;
                let _ = watcher.await;
                {
                    let mut i = app.inner.lock().unwrap();
                    i.pairing_waiting = false;
                    i.pairing_code.clear();
                }
                let rec = result?;
                Ok(format!("'{}' başarıyla eşleştirildi.", rec.peer.name))
            });
            match res {
                Ok(()) => send_json(&mut stream, "200 OK", &json!({"ok": true})).await?,
                Err(e) => send_json(&mut stream, "409 Conflict", &json!({"error": e})).await?,
            }
        }
        ("POST", "/api/login") => {
            let email = json_body["email"].as_str().unwrap_or("").trim().to_string();
            let password = json_body["password"].as_str().unwrap_or("").to_string();
            if email.is_empty() || password.is_empty() {
                send_json(&mut stream, "400 Bad Request", &json!({"error": "E-posta ve şifre gerekli."})).await?;
                return Ok(());
            }
            let res = app.spawn_job("Apple ID Girişi", move |app| async move {
                let app_ask = app.clone();
                let ask_code: Arc<gsa::CodeAsker> = Arc::new(move |kind: CodeKind, detail: Option<String>| {
                    let app_ask = app_ask.clone();
                    Box::pin(async move {
                        let msg = match kind {
                            CodeKind::TrustedDevice => "Güvenilir Apple cihazınıza gelen 6 haneli doğrulama kodunu girin:".to_string(),
                            CodeKind::Sms => format!(
                                "SMS ile gelen 6 haneli doğrulama kodunu girin{}:",
                                detail.map(|d| format!(" ({d})")).unwrap_or_default()
                            ),
                        };
                        app_ask.ask("code", "İki Faktörlü Doğrulama (2FA)".into(), msg, vec![]).await
                    })
                });
                let app_st = app.clone();
                let status = move |s: String| app_st.step(s);
                let (gs, account) = gsa::login(&email, &password, ask_code.as_ref(), &status)
                    .await
                    .map_err(|e| e.to_string())?;
                account.save().map_err(|e| format!("oturum kaydedilemedi: {e}"))?;
                app.step("Geliştirici takımı alınıyor...");
                let portal = Portal { gs: &gs, account: &account };
                let teams = portal.teams().await.map_err(|e| e.to_string())?;
                if let Some(team) = teams.into_iter().next() {
                    crate::save_team(&team);
                }
                Ok(format!("Giriş yapıldı: {}", account.email))
            });
            match res {
                Ok(()) => send_json(&mut stream, "200 OK", &json!({"ok": true})).await?,
                Err(e) => send_json(&mut stream, "409 Conflict", &json!({"error": e})).await?,
            }
        }
        ("POST", "/api/logout") => {
            let _ = crate::cmd_logout();
            send_json(&mut stream, "200 OK", &json!({"ok": true})).await?;
        }
        ("POST", "/api/install-url") => {
            let url = json_body["url"].as_str().unwrap_or("").trim().to_string();
            if !url.starts_with("http://") && !url.starts_with("https://") {
                send_json(&mut stream, "400 Bad Request", &json!({"error": "Geçerli bir http(s) IPA linki girin."})).await?;
                return Ok(());
            }
            let opts = Options {
                remove_extensions: json_body["remove_extensions"].as_bool().unwrap_or(false),
                increased_memory: json_body["more_ram"].as_bool().unwrap_or(false),
                icon: String::new(),
            };
            let custom_id = json_body["bundle_id"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
            let icon_url = json_body["icon_url"].as_str().unwrap_or("").trim().to_string();
            match start_install_job(&app, Some(url), None, opts, custom_id, icon_url) {
                Ok(()) => send_json(&mut stream, "200 OK", &json!({"ok": true})).await?,
                Err(e) => send_json(&mut stream, "409 Conflict", &json!({"error": e})).await?,
            }
        }
        ("POST", "/api/refresh") => {
            let target = json_body["bundle_id"].as_str().map(str::to_string);
            let res = app.spawn_job("Uygulamalar Yenileniyor", move |app| async move {
                let mut apps = install::installed();
                if apps.is_empty() {
                    return Ok("Yenilenecek uygulama yok.".into());
                }
                let indices: Vec<usize> = apps
                    .iter()
                    .enumerate()
                    .filter(|(_, a)| target.as_deref().is_none_or(|t| t.is_empty() || a.bundle_id == t))
                    .map(|(i, _)| i)
                    .collect();
                if indices.is_empty() {
                    return Err("Seçilen uygulama bulunamadı.".into());
                }
                app.step("Apple ve cihaz oturumu açılıyor...");
                let (gs, account, team) = crate::ensure_apple().await?;
                let (record, sess) = crate::ensure_device().await?;
                let portal = Portal { gs: &gs, account: &account };
                let ask = web_asker(app.clone());
                let shared = install::shared(&portal, &team.id, &record.peer.udid, &record.peer.name, &sess, ask.as_ref()).await?;
                let selected: Vec<Installed> = indices.iter().map(|&i| apps[i].clone()).collect();
                let app_st = app.clone();
                let results = install::refresh_profiles(&portal, &team.id, &sess, &selected, &shared, &move |s| app_st.step(s)).await;
                let mut ok_n = 0usize;
                for (&idx, r) in indices.iter().zip(results) {
                    if let Ok(done) = r {
                        apps[idx].expires = done.expires;
                        apps[idx].cert_serial = done.cert_serial;
                        ok_n += 1;
                    }
                }
                install::save_installed(&apps);
                Ok(format!("{ok_n}/{} uygulama yenilendi.", indices.len()))
            });
            match res {
                Ok(()) => send_json(&mut stream, "200 OK", &json!({"ok": true})).await?,
                Err(e) => send_json(&mut stream, "409 Conflict", &json!({"error": e})).await?,
            }
        }
        ("POST", "/api/delete") => {
            let bundle_id = json_body["bundle_id"].as_str().unwrap_or("").trim().to_string();
            if bundle_id.is_empty() {
                send_json(&mut stream, "400 Bad Request", &json!({"error": "bundle_id eksik"})).await?;
                return Ok(());
            }
            let res = app.spawn_job("Uygulama Kaldırılıyor", move |app| async move {
                app.step("Cihaza bağlanılıyor...");
                let (_, sess) = crate::ensure_device().await?;
                app.step(format!("Kaldırılıyor: {bundle_id}"));
                services::uninstall(&sess, &bundle_id).await?;
                let mut apps = install::installed();
                if let Some(pos) = apps.iter().position(|a| a.bundle_id == bundle_id) {
                    let removed = apps.remove(pos);
                    if !removed.ipa_path.is_empty() {
                        let _ = std::fs::remove_file(&removed.ipa_path);
                    }
                    install::save_installed(&apps);
                }
                Ok(format!("Kaldırıldı: {bundle_id}"))
            });
            match res {
                Ok(()) => send_json(&mut stream, "200 OK", &json!({"ok": true})).await?,
                Err(e) => send_json(&mut stream, "409 Conflict", &json!({"error": e})).await?,
            }
        }
        ("POST", "/api/source/add") => {
            let url = json_body["url"].as_str().unwrap_or("").trim().to_string();
            if !url.starts_with("http://") && !url.starts_with("https://") {
                send_json(&mut stream, "400 Bad Request", &json!({"error": "Geçerli bir JSON kaynak URL'si girin."})).await?;
                return Ok(());
            }
            match fetch_source_apps(&url).await {
                Ok((name, _)) => {
                    {
                        let mut i = app.inner.lock().unwrap();
                        if !i.sources.iter().any(|s| s.url == url) {
                            i.sources.push(SavedSource { name, url });
                            save_sources(&i.sources);
                        }
                    }
                    app.reload_catalog().await;
                    send_json(&mut stream, "200 OK", &json!({"ok": true})).await?;
                }
                Err(e) => {
                    send_json(&mut stream, "400 Bad Request", &json!({"error": e})).await?;
                }
            }
        }
        ("POST", "/api/source/remove") => {
            let url = json_body["url"].as_str().unwrap_or("").trim().to_string();
            {
                let mut i = app.inner.lock().unwrap();
                i.sources.retain(|s| s.url != url);
                save_sources(&i.sources);
            }
            app.reload_catalog().await;
            send_json(&mut stream, "200 OK", &json!({"ok": true})).await?;
        }
        ("POST", "/api/source/reload") => {
            app.reload_catalog().await;
            send_json(&mut stream, "200 OK", &json!({"ok": true})).await?;
        }
        ("POST", "/api/answer") => {
            let id = json_body["id"].as_u64().unwrap_or(0);
            let value = json_body["value"].as_str().map(str::to_string);
            app.answer(id, value);
            send_json(&mut stream, "200 OK", &json!({"ok": true})).await?;
        }
        ("POST", "/api/clear-task") => {
            app.inner.lock().unwrap().task = None;
            send_json(&mut stream, "200 OK", &json!({"ok": true})).await?;
        }
        ("POST", "/api/quit") => {
            send_json(&mut stream, "200 OK", &json!({"ok": true})).await?;
            app.quit.notify_one();
        }
        _ => {
            send_json(&mut stream, "404 Not Found", &json!({"error": "bulunamadi"})).await?;
        }
    }
    Ok(())
}

fn web_asker(app: WebApp) -> Arc<install::Asker> {
    Arc::new(move |title: String, message: String, options: Vec<String>| {
        let app = app.clone();
        Box::pin(async move { app.ask("choice", title, message, options).await })
    })
}

fn start_install_job(
    app: &WebApp,
    url: Option<String>,
    local_path: Option<PathBuf>,
    opts: Options,
    custom_bundle_id: Option<String>,
    icon_url: String,
) -> Result<(), String> {
    app.spawn_job("Uygulama Kuruluyor", move |app| async move {
        let (ipa_path, source_url) = if let Some(u) = url {
            let ipa_dir = state::path("ipas");
            std::fs::create_dir_all(&ipa_dir).map_err(|e| e.to_string())?;
            let fname = u
                .split('?')
                .next()
                .unwrap_or(&u)
                .rsplit('/')
                .next()
                .filter(|s| s.ends_with(".ipa"))
                .unwrap_or("app.ipa");
            let dest = ipa_dir.join(format!("{}-{fname}", crate::unix_now()));
            app.step("IPA indiriliyor...");
            let app_dl = app.clone();
            net::download_file(&u, &dest, &move |done, total| {
                let pct = if total > 0 { ((done * 100) / total).min(100) as u32 } else { 0 };
                let label = if total > 0 {
                    format!("İndiriliyor ({:.1} / {:.1} MB)", done as f64 / 1_048_576.0, total as f64 / 1_048_576.0)
                } else {
                    format!("İndiriliyor ({:.1} MB)", done as f64 / 1_048_576.0)
                };
                app_dl.progress(label, pct);
            })
            .await?;
            (dest, u)
        } else {
            (local_path.ok_or("IPA dosyası yok")?, String::new())
        };

        app.step("Apple ID ve cihaz bağlantısı açılıyor...");
        let (gs, account, team): (gsa::GrandSlam, gsa::Account, Team) = crate::ensure_apple().await?;
        let (record, sess): (crate::pairing::record::PairingRecord, Session) = crate::ensure_device().await?;

        let meta = crate::read_ipa_meta(&ipa_path)?;
        app.step(format!("Hazırlanıyor: {} {}", meta.name, meta.version));

        let reuse_pick = match custom_bundle_id {
            Some(typed) => Some(install::custom_identifier(&typed, &team.id)?),
            None => None,
        };

        let ask = web_asker(app.clone());
        let ctx = Context {
            gs: &gs,
            account: &account,
            team: &team,
            udid: &record.peer.udid,
            device_name: &record.peer.name,
            session: &sess,
            ask: ask.as_ref(),
            reuse: Reuse {
                pick: reuse_pick,
                extensions: false,
            },
            previous: None,
        };

        let mut shared = None;
        let app_s = app.clone();
        let app_p = app.clone();
        let prepared = install::prepare_and_sign(
            &ctx,
            &mut shared,
            ipa_path.clone(),
            &opts,
            &move |s| app_s.step(s),
            &move |s, p| app_p.progress(s, p),
        )
        .await?;

        let entry = Installed {
            bundle_id: prepared.main_id.clone(),
            original_id: meta.bundle_id,
            name: meta.name.clone(),
            version: prepared.version.clone(),
            source_url,
            ipa_path: ipa_path.to_string_lossy().into_owned(),
            team: team.id.clone(),
            expires: prepared.expires,
            installed_at: crate::unix_now(),
            options: opts,
            icon_url,
            ids: prepared.ids,
            increased_memory: prepared.increased_memory,
            kind: prepared.kind.to_string(),
            cert_serial: prepared.cert_serial,
            ..Default::default()
        };

        let app_i = app.clone();
        install::install_signed(&sess, &prepared.ipa, entry.clone(), &move |stage, pct| {
            app_i.progress(format!("Yükleniyor: {stage}"), pct);
        })
        .await?;

        if install::reads_pairing_file(&entry.kind) {
            let _ = install::place_pairing_file(&sess, &entry.bundle_id, &entry.kind, &record).await;
        }

        Ok(format!("{} {} başarıyla kuruldu!", entry.name, entry.version))
    })
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            Some((net::percent_decode(k), net::percent_decode(v)))
        })
        .collect()
}

async fn send_json(stream: &mut TcpStream, status: &str, val: &Json) -> io::Result<()> {
    let body = val.to_string();
    send_response(stream, status, "application/json; charset=utf-8", body.as_bytes()).await
}

async fn send_response(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

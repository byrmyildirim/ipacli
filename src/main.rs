mod apple;
mod der;
mod device;
mod doctor;
mod hash;
mod install;
mod log;
mod minis;
mod net;
mod pairing;
mod sign;
mod siphash;
mod srp;
mod state;
mod update;
mod web;

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::sync::mpsc;

use apple::gsa::{self, Account, CodeKind, GrandSlam};
use apple::portal::{Portal, Team};
use device::services;
use device::session::{self, Session};
use install::{Context, Installed, Options, Reuse};
use pairing::flow::{self, Event};

const USAGE: &str = "\
ipacli — iPhone/iPad (Open Minis + LocalDevVPN, iOS 27+) icin CLI IPA kurucu

Kullanim:
  ipacli web [--port <N>]                     Web arayuzunu ac (SideStore, AltStore, LiveContainer, IPA kur)
  ipacli pair [--player]                      Cihazi eslestir (Ayarlar > Gelistirici Modu)
  ipacli login                                Apple ID ile giris yap (sifre kaydedilmez)
  ipacli install <dosya.ipa | URL> [secenek]  IPA imzala ve cihaza kur
      --remove-extensions                     Uygulama eklentilerini kaldir (App ID tasarrufu)
      --more-ram                              Increased Memory Limit iste
      --bundle-id <com.ornek.app>             Ozel Bundle ID kullan
  ipacli list                                 Kurulu uygulamalari ve kalan sureyi goster
  ipacli refresh [bundle-id]                  Profilleri hizlica yenile (tumunu veya tekini)
  ipacli delete <bundle-id>                   Kurulu uygulamayi cihazdan kaldir
  ipacli status [--checks]                    Durumu ve baglantiyi kontrol et
  ipacli logout                               Apple ID oturumunu kapat
  ipacli update                               Yeni surume guncelle
  ipacli log                                  Son loglari yazdir
  ipacli --version                            Surumu goster
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let _ = std::fs::create_dir_all(state::home());

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    match runtime.block_on(run(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("ipacli: hata: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Vec<String>) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => web::serve(None).await,
        Some("web") | Some("ui") | Some("serve") => {
            let port = args
                .windows(2)
                .find(|w| w[0] == "--port" || w[0] == "-p")
                .and_then(|w| w[1].parse::<u16>().ok());
            web::serve(port).await
        }
        Some("pair") => cmd_pair(&args[1..]).await,
        Some("login") => cmd_login().await,
        Some("logout") => cmd_logout(),
        Some("install") | Some("i") => cmd_install(&args[1..]).await,
        Some("list") | Some("ls") => cmd_list(),
        Some("refresh") | Some("r") => cmd_refresh(&args[1..]).await,
        Some("delete") | Some("rm") | Some("uninstall") => cmd_delete(&args[1..]).await,
        Some("status") => cmd_status(&args[1..]).await,
        Some("update") => cmd_update().await,
        Some("log") => {
            println!("{}", doctor::report(false).await);
            Ok(())
        }
        Some("--version") | Some("-V") => {
            println!("ipacli {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--help") | Some("-h") | Some("help") => {
            print!("{USAGE}");
            Ok(())
        }
        Some(other) => {
            eprintln!("Bilinmeyen komut: {other}\n");
            print!("{USAGE}");
            Err(format!("bilinmeyen komut: {other}"))
        }
    }
}

// ---------------------------------------------------------------------------
// Terminal prompt helpers
// ---------------------------------------------------------------------------

fn prompt_line(label: &str) -> Result<String, String> {
    print!("{label}");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut buf = String::new();
    io::stdin()
        .lock()
        .read_line(&mut buf)
        .map_err(|e| format!("girdi okunamadi: {e}"))?;
    Ok(buf.trim().to_string())
}

/// Reads a password from stdin with terminal echo disabled (POSIX termios).
fn prompt_password(label: &str) -> Result<String, String> {
    print!("{label}");
    io::stdout().flush().map_err(|e| e.to_string())?;

    let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
    let is_tty = unsafe { libc::tcgetattr(libc::STDIN_FILENO, termios.as_mut_ptr()) } == 0;
    let orig = if is_tty {
        let orig = unsafe { termios.assume_init() };
        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &noecho) };
        Some(orig)
    } else {
        None
    };

    let mut buf = String::new();
    let read_res = io::stdin().lock().read_line(&mut buf);

    if let Some(orig) = orig {
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig) };
        println!();
    }

    read_res.map_err(|e| format!("sifre okunamadi: {e}"))?;
    Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn cli_asker() -> Arc<install::Asker> {
    Arc::new(|title: String, message: String, options: Vec<String>| {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                println!("\n=== {title} ===");
                println!("{message}");
                for (idx, opt) in options.iter().enumerate() {
                    println!("  [{}] {opt}", idx + 1);
                }
                loop {
                    let Ok(ans) = prompt_line("Seciminiz (numara): ") else {
                        return None;
                    };
                    if let Ok(n) = ans.parse::<usize>() {
                        if (1..=options.len()).contains(&n) {
                            return Some(options[n - 1].clone());
                        }
                    }
                    println!("Lutfen 1 ile {} arasinda bir sayi girin.", options.len());
                }
            })
            .await
            .ok()
            .flatten()
        })
    })
}

fn progress_printer() -> impl Fn(String, u32) + Send + Sync {
    move |step: String, pct: u32| {
        let mut out = io::stdout();
        let _ = write!(out, "\r{step} ({pct}%)\x1b[K");
        let _ = out.flush();
    }
}

// ---------------------------------------------------------------------------
// Team & Apple session helpers
// ---------------------------------------------------------------------------

pub(crate) fn save_team(team: &Team) {
    let kind = if team.free { "free" } else { "paid" };
    let text = format!("{}\n{}\n{kind}\n", team.id, team.name);
    let _ = state::write_private(&state::path("team"), text.as_bytes());
}

pub(crate) fn load_team() -> Option<Team> {
    let text = std::fs::read_to_string(state::path("team")).ok()?;
    let mut lines = text.lines();
    let id = lines.next()?.trim().to_string();
    if id.is_empty() {
        return None;
    }
    let name = lines.next().unwrap_or("").trim().to_string();
    let free = match lines.next().map(str::trim) {
        Some("paid") => false,
        _ => true,
    };
    Some(Team {
        id,
        name,
        kind: if free { "Individual".into() } else { "Paid".into() },
        free,
    })
}

pub(crate) async fn ensure_apple() -> Result<(GrandSlam, Account, Team), String> {
    let (gs, account) = gsa::resume()
        .await
        .map_err(|e| format!("Apple ID oturumu acilamadi ({e}). Once `ipacli login` calistirin."))?;
    let team = match load_team() {
        Some(t) => t,
        None => {
            let portal = Portal { gs: &gs, account: &account };
            let teams = portal.teams().await.map_err(|e| e.to_string())?;
            let team = teams
                .into_iter()
                .next()
                .ok_or("Apple ID hesabinda gelistirici takimi bulunamadi")?;
            save_team(&team);
            team
        }
    };
    Ok((gs, account, team))
}

pub(crate) async fn ensure_device() -> Result<(pairing::record::PairingRecord, Session), String> {
    let record = flow::load_record()
        .ok_or("Cihaz henuz eslestirilmemis. Once `ipacli pair` calistirin.")?;
    if !session::vpn_up().await {
        return Err(
            "LocalDevVPN baglantisi bulunamadi. Wi-Fi'ye baglanin ve LocalDevVPN'i acin.".into(),
        );
    }
    println!("Cihaza baglaniliyor...");
    let sess = Session::open(&record).await.map_err(|e| e.to_string())?;
    Ok((record, sess))
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

async fn cmd_pair(args: &[String]) -> Result<(), String> {
    let use_player = args.iter().any(|a| a == "--player");
    if !session::vpn_up().await {
        println!("Uyari: LocalDevVPN su an yanit vermiyor. Wi-Fi + LocalDevVPN acik oldugundan emin olun.");
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let printer = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match ev {
                Event::Waiting { keepalive } => {
                    println!("\nEslestirme yayini basladi (keep-alive: {}).", keepalive.unwrap_or("yok"));
                    println!("Simdi iPhone'da su adima gidin:");
                    println!("  Ayarlar > Gizlilik ve Guvenlik > Gelistirici Modu > Pair with ipacli");
                    println!("Parolanizi girdiginizde 6 haneli kod bildirim olarak gelecek.\n");
                }
                Event::Code { code, attempt, notification } => {
                    let spaced = format!("{} {}", &code[..3], &code[3..]);
                    println!("Eslestirme kodu (deneme {attempt}): {spaced}");
                    if !notification {
                        println!("(Bildirim gonderilemedi, kodu yukaridan kopyalayip Ayarlar'a girin.)");
                    }
                }
                Event::WrongCode { attempts_left } => {
                    println!("Kod yanlis girildi. Kalan deneme: {attempts_left}");
                }
                Event::Paired { name } => {
                    println!("\nBasarili! '{name}' cihazi ile eslestirildi.");
                }
            }
        }
    });

    let record = flow::run(tx, use_player).await?;
    let _ = printer.await;
    println!(
        "Kaydedildi: {} ({}) [UDID: {}]",
        record.peer.name,
        record.peer.model,
        &record.peer.udid[..record.peer.udid.len().min(10)]
    );
    println!("Sonraki adim: `ipacli login` ile Apple ID girisi yapin.");
    Ok(())
}

async fn cmd_login() -> Result<(), String> {
    let email = prompt_line("Apple ID (e-posta): ")?;
    if email.is_empty() {
        return Err("e-posta bos olamaz".into());
    }
    let password = prompt_password("Apple ID sifresi (kaydedilmez): ")?;
    if password.is_empty() {
        return Err("sifre bos olamaz".into());
    }

    let ask_code: Arc<gsa::CodeAsker> = Arc::new(|kind: CodeKind, detail: Option<String>| {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                match kind {
                    CodeKind::TrustedDevice => {
                        println!("\nGuvenilir Apple cihazina 6 haneli dogrulama kodu gonderildi.");
                    }
                    CodeKind::Sms => {
                        let extra = detail.map(|d| format!(" ({d})")).unwrap_or_default();
                        println!("\nSMS ile dogrulama kodu gonderildi{extra}.");
                    }
                }
                prompt_line("6 haneli 2FA kodu (iptal icin bos birakin): ")
                    .ok()
                    .filter(|s| !s.is_empty())
            })
            .await
            .ok()
            .flatten()
        })
    });

    let status = |msg: String| println!("  {msg}");
    let (gs, account) = gsa::login(&email, &password, ask_code.as_ref(), &status)
        .await
        .map_err(|e| e.to_string())?;
    account.save().map_err(|e| format!("oturum kaydedilemedi: {e}"))?;

    println!("Giris basarili: {}", account.email);
    let portal = Portal { gs: &gs, account: &account };
    let teams = portal.teams().await.map_err(|e| e.to_string())?;
    if let Some(team) = teams.into_iter().next() {
        let kind = if team.free { "Ucretsiz Apple ID" } else { "Ucretli Developer" };
        println!("Takim: {} ({}) — {kind}", team.name, team.id);
        save_team(&team);
    }
    println!("Hazir! Artik `ipacli install <dosya.ipa | URL>` ile uygulama kurabilirsiniz.");
    Ok(())
}

pub(crate) fn cmd_logout() -> Result<(), String> {
    for name in ["account.plist", "team"] {
        let p = state::path(name);
        if p.exists() {
            let _ = std::fs::remove_file(&p);
        }
    }
    println!("Apple ID oturumu kapatildi.");
    Ok(())
}

async fn cmd_install(args: &[String]) -> Result<(), String> {
    let mut source: Option<String> = None;
    let mut opts = Options::default();
    let mut custom_bundle_id: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--remove-extensions" => opts.remove_extensions = true,
            "--more-ram" | "--increased-memory" => opts.increased_memory = true,
            "--bundle-id" => {
                i += 1;
                custom_bundle_id = Some(
                    args.get(i)
                        .ok_or("--bundle-id bir deger gerektirir (orn. com.ornek.app)")?
                        .clone(),
                );
            }
            a if a.starts_with('-') => return Err(format!("bilinmeyen secenek: {a}")),
            a => {
                if source.is_some() {
                    return Err("yalnizca bir .ipa yolu veya URL verilebilir".into());
                }
                source = Some(a.to_string());
            }
        }
        i += 1;
    }

    let source = source.ok_or("Kullanim: ipacli install <dosya.ipa | URL> [--remove-extensions] [--more-ram] [--bundle-id <id>]")?;

    let _keepalive = minis::KeepAlive::speech();

    // 1. Resolve local IPA or download URL into ~/.ipacli/ipas/
    let ipa_dir = state::path("ipas");
    std::fs::create_dir_all(&ipa_dir).map_err(|e| e.to_string())?;

    let (ipa_path, source_url): (PathBuf, String) =
        if source.starts_with("http://") || source.starts_with("https://") {
            let file_name = source
                .split('?')
                .next()
                .unwrap_or(&source)
                .rsplit('/')
                .next()
                .filter(|s| s.ends_with(".ipa"))
                .unwrap_or("downloaded.ipa");
            let dest = ipa_dir.join(format!("{}-{file_name}", unix_now()));
            println!("Indiriliyor: {source}");
            net::download_file(&source, &dest, &|done, total| {
                let mut out = io::stdout();
                if total > 0 {
                    let pct = (done * 100 / total).min(100);
                    let _ = write!(
                        out,
                        "\rIndiriliyor: {:.1} / {:.1} MB ({pct}%)\x1b[K",
                        done as f64 / 1_048_576.0,
                        total as f64 / 1_048_576.0
                    );
                } else {
                    let _ = write!(out, "\rIndiriliyor: {:.1} MB\x1b[K", done as f64 / 1_048_576.0);
                }
                let _ = out.flush();
            })
            .await?;
            println!();
            (dest, source.clone())
        } else {
            let p = PathBuf::from(&source);
            if !p.is_file() {
                return Err(format!("IPA dosyasi bulunamadi: {}", p.display()));
            }
            // Copy into ~/.ipacli/ipas so future refreshes still have the original IPA.
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("app.ipa");
            let cached = ipa_dir.join(format!("{}-{fname}", unix_now()));
            std::fs::copy(&p, &cached).map_err(|e| format!("IPA kopyalanamadi: {e}"))?;
            (cached, String::new())
        };

    // 2. Connect to Apple & iPhone
    let (gs, account, team) = ensure_apple().await?;
    let (record, sess) = ensure_device().await?;

    // Check if an existing app with the same original ID should be updated in place.
    let meta = read_ipa_meta(&ipa_path)?;
    println!("Uygulama: {} {} ({})", meta.name, meta.version, meta.bundle_id);

    let reuse_pick = match custom_bundle_id {
        Some(typed) => Some(install::custom_identifier(&typed, &team.id)?),
        None => None,
    };

    let ask = cli_asker();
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
    let status_fn = |s: String| println!("\n-> {s}");
    let prog_fn = progress_printer();

    let prepared = install::prepare_and_sign(
        &ctx,
        &mut shared,
        ipa_path.clone(),
        &opts,
        &status_fn,
        &prog_fn,
    )
    .await?;
    println!();

    let entry = Installed {
        bundle_id: prepared.main_id.clone(),
        original_id: meta.bundle_id,
        name: meta.name.clone(),
        version: prepared.version.clone(),
        source_url,
        ipa_path: ipa_path.to_string_lossy().into_owned(),
        team: team.id.clone(),
        expires: prepared.expires,
        installed_at: unix_now(),
        options: opts,
        icon_url: String::new(),
        ids: prepared.ids,
        increased_memory: prepared.increased_memory,
        kind: prepared.kind.to_string(),
        cert_serial: prepared.cert_serial,
        ..Default::default()
    };

    println!("Cihaza yukleniyor ({:.1} MB)...", prepared.size as f64 / 1_048_576.0);
    install::install_signed(&sess, &prepared.ipa, entry.clone(), &|stage, pct| {
        let mut out = io::stdout();
        let _ = write!(out, "\rYukleniyor: {stage} ({pct}%)\x1b[K");
        let _ = out.flush();
    })
    .await?;
    println!();

    // If the installed app reads the pairing file (SideStore, AltStore, StikDebug, etc.), place it automatically.
    if install::reads_pairing_file(&entry.kind) {
        if let Err(e) = install::place_pairing_file(&sess, &entry.bundle_id, &entry.kind, &record).await {
            eprintln!("Uyari: eslestirme dosyasi uygulamaya yazilamadi: {e}");
        }
    }

    println!(
        "\nKurulum tamamlandi: {} {} ({})",
        entry.name, entry.version, entry.bundle_id
    );
    Ok(())
}

pub(crate) struct IpaMeta {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) bundle_id: String,
}

pub(crate) fn read_ipa_meta(path: &Path) -> Result<IpaMeta, String> {
    let ipa = sign::bundle::Ipa::read(path, &|_, _| {})?;
    let main = ipa.main_app()?;
    Ok(IpaMeta {
        name: main.name,
        version: main.version,
        bundle_id: main.id,
    })
}

fn cmd_list() -> Result<(), String> {
    let apps = install::installed();
    if apps.is_empty() {
        println!("Henuz ipacli ile kurulmus uygulama yok.");
        return Ok(());
    }
    let now = unix_now();
    println!("{:<22} {:<10} {:<16} {}", "UYGULAMA", "SURUM", "KALAN SURE", "BUNDLE ID");
    println!("{}", "-".repeat(78));
    for a in apps {
        let rem = if a.expires == 0 {
            "Sinirsiz".to_string()
        } else if a.expires <= now {
            "Suresi doldu!".to_string()
        } else {
            let secs = a.expires - now;
            let days = secs / 86400;
            let hours = (secs % 86400) / 3600;
            format!("{days}g {hours}s")
        };
        println!("{:<22} {:<10} {:<16} {}", truncate(&a.name, 21), truncate(&a.version, 9), rem, a.bundle_id);
    }
    Ok(())
}

async fn cmd_refresh(args: &[String]) -> Result<(), String> {
    let mut apps = install::installed();
    if apps.is_empty() {
        println!("Yenilenecek uygulama yok.");
        return Ok(());
    }

    let filter = args.first().filter(|a| a.as_str() != "--all");
    let indices: Vec<usize> = apps
        .iter()
        .enumerate()
        .filter(|(_, a)| {
            filter.is_none_or(|f| a.bundle_id == *f || a.name.eq_ignore_ascii_case(f))
        })
        .map(|(i, _)| i)
        .collect();

    if indices.is_empty() {
        return Err(format!("Eslesen uygulama bulunamadi: {}", filter.unwrap()));
    }

    let _keepalive = minis::KeepAlive::speech();
    let (gs, account, team) = ensure_apple().await?;
    let (record, sess) = ensure_device().await?;
    let portal = Portal { gs: &gs, account: &account };
    let ask = cli_asker();

    println!("Apple ve cihaz bilgileri aliniyor...");
    let mut shared = install::shared(
        &portal,
        &team.id,
        &record.peer.udid,
        &record.peer.name,
        &sess,
        ask.as_ref(),
    )
    .await?;

    let selected: Vec<Installed> = indices.iter().map(|&i| apps[i].clone()).collect();
    let status_fn = |s: String| println!("-> {s}");
    let results = install::refresh_profiles(&portal, &team.id, &sess, &selected, &shared, &status_fn).await;

    let mut refreshed_count = 0;
    for (&idx, res) in indices.iter().zip(results) {
        match res {
            Ok(done) => {
                apps[idx].expires = done.expires;
                apps[idx].cert_serial = done.cert_serial;
                println!("  [OK] {} yenilendi (hizli profil yenileme).", apps[idx].name);
                refreshed_count += 1;
            }
            Err(why) => {
                println!("  [!] {} hizli yenilenemedi ({why}); tam imzalama deneniyor...", apps[idx].name);
                let ipa_path = PathBuf::from(&apps[idx].ipa_path);
                if !ipa_path.is_file() {
                    eprintln!("  [HATA] {}: yerel IPA dosyasi bulunamadi ({}). Yeniden `ipacli install` yapin.", apps[idx].name, apps[idx].ipa_path);
                    continue;
                }
                let prev_ids = apps[idx].ids.clone();
                let prev_id = apps[idx].bundle_id.clone();
                let opts = apps[idx].signing_options();
                let ctx = Context {
                    gs: &gs,
                    account: &account,
                    team: &team,
                    udid: &record.peer.udid,
                    device_name: &record.peer.name,
                    session: &sess,
                    ask: ask.as_ref(),
                    reuse: Reuse::default(),
                    previous: Some((&prev_id, &prev_ids)),
                };
                let mut shared_opt = Some(shared);
                let prog_fn = progress_printer();
                match install::prepare_and_sign(&ctx, &mut shared_opt, ipa_path, &opts, &status_fn, &prog_fn).await {
                    Ok(prepared) => {
                        println!();
                        let updated = Installed {
                            expires: prepared.expires,
                            cert_serial: prepared.cert_serial,
                            ids: prepared.ids,
                            ..apps[idx].clone()
                        };
                        match install::install_signed(&sess, &prepared.ipa, updated.clone(), &|stage, pct| {
                            let mut out = io::stdout();
                            let _ = write!(out, "\rYukleniyor: {stage} ({pct}%)\x1b[K");
                            let _ = out.flush();
                        })
                        .await
                        {
                            Ok(()) => {
                                println!("\n  [OK] {} yeniden imzalandi ve kuruldu.", updated.name);
                                apps[idx] = updated;
                                refreshed_count += 1;
                            }
                            Err(e) => eprintln!("\n  [HATA] {}: kurulum basarisiz: {e}", apps[idx].name),
                        }
                    }
                    Err(e) => eprintln!("\n  [HATA] {}: imzalama basarisiz: {e}", apps[idx].name),
                }
                shared = shared_opt.unwrap();
            }
        }
    }

    install::save_installed(&apps);
    println!("\nTamamlandi: {refreshed_count}/{} uygulama yenilendi.", indices.len());
    Ok(())
}

async fn cmd_delete(args: &[String]) -> Result<(), String> {
    let target = args
        .first()
        .ok_or("Kullanim: ipacli delete <bundle-id veya uygulama adi>")?;

    let mut apps = install::installed();
    let bundle_id = apps
        .iter()
        .find(|a| a.bundle_id == *target || a.name.eq_ignore_ascii_case(target))
        .map(|a| a.bundle_id.clone())
        .unwrap_or_else(|| target.clone());

    let (_, sess) = ensure_device().await?;
    println!("Kaldiriliyor: {bundle_id}...");
    services::uninstall(&sess, &bundle_id).await?;

    if let Some(pos) = apps.iter().position(|a| a.bundle_id == bundle_id) {
        let removed = apps.remove(pos);
        if !removed.ipa_path.is_empty() {
            let _ = std::fs::remove_file(&removed.ipa_path);
        }
        install::save_installed(&apps);
    }

    println!("Kaldirildi: {bundle_id}");
    Ok(())
}

async fn cmd_status(args: &[String]) -> Result<(), String> {
    let checks = args.iter().any(|a| a == "--checks");
    println!("{}", doctor::report(checks).await);
    Ok(())
}

async fn cmd_update() -> Result<(), String> {
    let on_line = std::sync::atomic::AtomicBool::new(false);
    let show = |step: String| {
        let progress = step.starts_with("Downloading");
        let back = on_line.swap(progress, std::sync::atomic::Ordering::SeqCst);
        let mut out = io::stdout();
        let _ = match (back, progress) {
            (_, true) => write!(out, "\r{step}\x1b[K"),
            (true, false) => write!(out, "\n{step}\n"),
            (false, false) => writeln!(out, "{step}"),
        };
        let _ = out.flush();
    };
    let outcome = update::download_and_replace(&show).await;
    if on_line.load(std::sync::atomic::Ordering::SeqCst) {
        println!();
    }
    match outcome? {
        update::Outcome::UpToDate => println!("ipacli {} zaten en guncel surum.", env!("CARGO_PKG_VERSION")),
        update::Outcome::Updated(v) => println!("ipacli {v} surumune guncellendi."),
    }
    Ok(())
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

//! Shared HTTP client and file download helpers.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(format!("ipacli/{}", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(300))
        .build()
        .expect("HTTP client")
}

/// Downloads `url` to `dest` (atomically via a `.part` file), reporting progress.
pub async fn download_file(
    url: &str,
    dest: &Path,
    progress: &(dyn Fn(u64, u64) + Send + Sync),
) -> Result<u64, String> {
    let http = client();
    let mut resp = http
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("indirme hatasi ({url}): {e}"))?;
    let total = resp.content_length().unwrap_or(0);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = dest.with_extension("part");
    let mut file = std::fs::File::create(&tmp).map_err(|e| format!("dosya olusturulamadi: {e}"))?;
    let mut done: u64 = 0;
    let mut last_mb: u64 = 0;
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("indirme kesildi: {e}"))? {
        file.write_all(&chunk).map_err(|e| format!("yazma hatasi: {e}"))?;
        done += chunk.len() as u64;
        let mb = done / (512 * 1024);
        if mb != last_mb || done == total {
            last_mb = mb;
            progress(done, total);
        }
    }
    file.flush().map_err(|e| e.to_string())?;
    drop(file);
    std::fs::rename(&tmp, dest).map_err(|e| format!("dosya tasinamadi: {e}"))?;
    Ok(done)
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

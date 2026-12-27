//! Only verified bytes held by the Rust process can be installed.
use super::*;
use std::sync::Mutex;
use tauri_plugin_updater::{Update, UpdaterExt};

static READY: Mutex<Option<(Update, Vec<u8>)>> = Mutex::new(None);

fn validate_package(url: &str, version: &str) -> Result<(), String> {
    let prefix = format!("{ALLOWED_DOWNLOAD_PREFIX}v{version}/");
    let file = url.strip_prefix(&prefix).ok_or("更新包来源与版本不匹配")?;
    if !file.ends_with(".app.tar.gz") || file.contains(['/', '?', '#', '%']) {
        return Err("不支持的 Mac 更新包".into());
    }
    sanitize_asset_name(file)?;
    Ok(())
}

pub async fn prepare(app: tauri::AppHandle) -> Result<UpdateCheckResult, String> {
    let _guard = UpdateGuard::acquire()?;
    let updater = app
        .updater_builder()
        .timeout(Duration::from_secs(180))
        .build()
        .map_err(|e| e.to_string())?;
    let mut result = UpdateCheckResult {
        current_version: VERSION.into(),
        latest_version: VERSION.into(),
        has_update: false,
        release_name: String::new(),
        release_notes: String::new(),
        release_url: RELEASES_URL.into(),
        published_at: None,
        asset_name: None,
        download_url: None,
        asset_size: None,
        install_mode: "signed-mac".into(),
    };
    let Some(update) = updater
        .check()
        .await
        .map_err(|e| format!("检查签名更新失败：{e}"))?
    else {
        READY.lock().unwrap().take();
        return Ok(result);
    };
    validate_package(update.download_url.as_str(), &update.version)?;
    let mut count = 0u64;
    let mut tick = Instant::now();
    let bytes = update
        .download(
            |n, total| {
                count += n as u64;
                if tick.elapsed() >= Duration::from_millis(150) || count == n as u64 {
                    emit_progress(&app, "downloading", count, total, "正在下载更新…");
                    tick = Instant::now();
                }
            },
            || {},
        )
        .await
        .map_err(|e| format!("下载或签名验证失败：{e}"))?;
    result.latest_version = update.version.clone();
    result.has_update = true;
    result.release_notes = update.body.clone().unwrap_or_default();
    result.asset_size = Some(bytes.len() as u64);
    *READY.lock().unwrap() = Some((update, bytes));
    Ok(result)
}

pub fn install(app: &tauri::AppHandle, state: &Arc<AppState>, version: &str) -> Result<(), String> {
    let _guard = UpdateGuard::acquire()?;
    let mut pending = READY.lock().unwrap();
    let (update, bytes) = pending.as_ref().ok_or("请重新检查更新")?;
    if version != update.version {
        return Err("版本已变化，请重新检查更新".into());
    }
    let size = bytes.len() as u64;
    emit_progress(app, "installing", size, Some(size), "正在安装已验证的更新…");
    update
        .install(bytes)
        .map_err(|e| format!("安装失败：{e}"))?;
    pending.take();
    drop(pending);
    let resume = if state.tunnel_status() == "running" {
        "all"
    } else if state.server_running() {
        "local"
    } else {
        "off"
    };
    if let Err(e) = fs::write(
        state.data_dir.join("update-resume"),
        format!("{version}:{resume}"),
    ) {
        state.push_server_log(format!("Cannot save service state for update: {e}"));
    }
    tunnel::stop(state);
    state.server_shutdown();
    app.restart()
}

#[test]
fn accepts_only_versioned_airlock_bundles() {
    let good = format!("{ALLOWED_DOWNLOAD_PREFIX}v1.2.3/Airlock_aarch64.app.tar.gz");
    assert!(validate_package(&good, "1.2.3").is_ok());
    for bad in [
        good.replace("github.com", "example.com"),
        good.replace("v1.", "v2."),
        good.replace("app.tar.gz", "dmg"),
        good.replace("Airlock", "../Airlock"),
    ] {
        assert!(validate_package(&bad, "1.2.3").is_err());
    }
}

//! Terraform provider network mirror backed by provider registries.
//!
//! Clients speak the provider network mirror protocol; upstream is the provider
//! registry protocol. Registries publish no trustworthy publication time, so age
//! is measured from this proxy's durable first observation of each version.
use crate::{
    App, Capture, Piece,
    error::{Error, Result},
    json_response,
    registry::Ecosystem,
    stats::Identity,
};
use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode},
    response::Response,
    routing::get,
};
use chrono::Utc;
use futures_util::future::try_join_all;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Seek, Write},
    path::{Path as FsPath, PathBuf},
};

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/terraform/{host}/{namespace}/{kind}/{file}", get(listing))
        .route(
            "/terraform/{host}/{namespace}/{kind}/{version}/{platform}/{filename}",
            get(archive),
        )
}

/// A normalized provider source hostname, optionally with a port.
pub fn hostname(value: &str) -> bool {
    let (host, port) = value.split_once(':').unwrap_or((value, "443"));
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn platform_part(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

struct Provider {
    host: String,
    namespace: String,
    kind: String,
    base: String,
}

impl Provider {
    fn new(app: &App, host: &str, namespace: &str, kind: &str) -> Result<Self> {
        if !app.config.terraform.enabled {
            return Err(Error::missing("Terraform support is disabled"));
        }
        let (namespace, kind) = (namespace.to_ascii_lowercase(), kind.to_ascii_lowercase());
        if !name(&namespace) || !name(&kind) {
            return Err(Error::bad("invalid Terraform provider address"));
        }
        let base = app
            .config
            .terraform
            .registries
            .get(host)
            .ok_or_else(|| Error::missing("provider registry host is not configured"))?
            .trim_end_matches('/')
            .to_owned();
        Ok(Self {
            host: host.to_owned(),
            namespace,
            kind,
            base,
        })
    }
    fn address(&self) -> String {
        format!("{}/{}/{}", self.host, self.namespace, self.kind)
    }
    fn url(&self, rest: &str) -> String {
        format!("{}/{}/{}/{rest}", self.base, self.namespace, self.kind)
    }
}

#[derive(Debug, Deserialize)]
struct Listed {
    version: String,
    #[serde(default)]
    protocols: Vec<String>,
    #[serde(default)]
    platforms: Vec<Platform>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct Platform {
    os: String,
    arch: String,
}

impl Platform {
    fn tag(&self) -> String {
        format!("{}_{}", self.os, self.arch)
    }
}

#[derive(Debug, Deserialize)]
struct Download {
    os: String,
    arch: String,
    filename: String,
    download_url: String,
    shasum: String,
}

/// Versions whose listing identity was first observed at least the policy age ago.
async fn eligible(app: &App, provider: &Provider) -> Result<Vec<(String, Vec<Platform>)>> {
    let raw = app
        .metadata(provider.url("versions"), "application/json", false)
        .await?;
    let listed: Vec<Listed> = serde_json::from_value(raw["versions"].clone())
        .map_err(|_| Error::upstream("invalid Terraform provider version listing"))?;
    let mut versions = Vec::with_capacity(listed.len());
    for mut entry in listed {
        // Terraform itself rejects non-SemVer provider versions.
        if semver::Version::parse(&entry.version).is_err() {
            continue;
        }
        entry
            .platforms
            .retain(|p| platform_part(&p.os) && platform_part(&p.arch));
        entry.platforms.sort();
        entry.platforms.dedup();
        entry.protocols.sort();
        versions.push(entry);
    }
    // A changed platform or protocol set for a version restarts its waiting period.
    let keys = versions
        .iter()
        .map(|v| {
            let identity = json!([
                provider.base,
                provider.host,
                provider.namespace,
                provider.kind,
                v.version,
                v.protocols,
                v.platforms.iter().map(Platform::tag).collect::<Vec<_>>(),
            ]);
            format!(
                "terraform:{:x}",
                Sha256::digest(identity.to_string().as_bytes())
            )
        })
        .collect();
    let seen = app.store.observe(keys).await?;
    let now = Utc::now().timestamp();
    let policy = app.config.policy_for(Ecosystem::Terraform);
    Ok(versions
        .into_iter()
        .zip(seen)
        .filter(|(_, seen)| policy.allows_timestamp(*seen, now))
        .map(|(v, _)| (v.version, v.platforms))
        .collect())
}

async fn download(
    app: &App,
    provider: &Provider,
    version: &str,
    platform: &Platform,
) -> Result<(Download, String)> {
    let endpoint = provider.url(&format!(
        "{version}/download/{}/{}",
        platform.os, platform.arch
    ));
    let raw = app
        .metadata(endpoint.clone(), "application/json", false)
        .await?;
    let info: Download = serde_json::from_value((*raw).clone())
        .map_err(|_| Error::upstream("invalid Terraform provider download metadata"))?;
    if info.os != platform.os
        || info.arch != platform.arch
        || !crate::registry::component(&info.filename)
        || !info.filename.ends_with(".zip")
        || info.shasum.len() != 64
        || !info
            .shasum
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::upstream(
            "invalid Terraform provider download metadata",
        ));
    }
    // The registry protocol allows download URLs relative to the download endpoint.
    let url = url::Url::parse(&endpoint)
        .and_then(|base| base.join(&info.download_url))
        .map_err(|_| Error::upstream("invalid Terraform provider download URL"))?
        .to_string();
    Ok((info, url))
}

async fn listing(
    State(app): State<App>,
    Path((host, namespace, kind, file)): Path<(String, String, String, String)>,
) -> Result<Response> {
    let provider = Provider::new(&app, &host, &namespace, &kind)?;
    let versions = eligible(&app, &provider).await?;
    if file == "index.json" {
        if versions.is_empty() {
            return Err(Error::denied(
                "no Terraform provider versions meet the age policy",
            ));
        }
        let versions: Map<String, Value> =
            versions.into_iter().map(|(v, _)| (v, json!({}))).collect();
        return Ok(json_response(
            json!({ "versions": versions }),
            "application/json",
        ));
    }
    let version = file
        .strip_suffix(".json")
        .ok_or_else(|| Error::bad("expected index.json or {version}.json"))?;
    let platforms = versions
        .into_iter()
        .find(|(v, _)| v == version)
        .map(|(_, platforms)| platforms)
        .ok_or_else(|| Error::denied("Terraform provider version is unavailable under policy"))?;
    let downloads = try_join_all(platforms.iter().map(|platform| {
        let (app, provider) = (&app, &provider);
        async move {
            match download(app, provider, version, platform).await {
                Ok((info, _)) => Ok(Some((platform.tag(), info))),
                Err(Error(StatusCode::NOT_FOUND, _)) => Ok(None),
                Err(e) => Err(e),
            }
        }
    }))
    .await?;
    let archives: Map<String, Value> = downloads
        .into_iter()
        .flatten()
        .map(|(tag, info)| {
            // Relative to this document's URL: .../TYPE/VERSION/OS_ARCH/FILENAME
            let url = format!("{version}/{tag}/{}", info.filename);
            (
                tag,
                json!({"url": url, "hashes": [format!("zh:{}", info.shasum)]}),
            )
        })
        .collect();
    Ok(json_response(
        json!({ "archives": archives }),
        "application/json",
    ))
}

async fn archive(
    State(app): State<App>,
    Path((host, namespace, kind, version, platform, filename)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let provider = Provider::new(&app, &host, &namespace, &kind)?;
    let platform = platform
        .split_once('_')
        .map(|(os, arch)| Platform {
            os: os.to_owned(),
            arch: arch.to_owned(),
        })
        .filter(|p| platform_part(&p.os) && platform_part(&p.arch))
        .ok_or_else(|| Error::bad("invalid Terraform platform"))?;
    let listed = eligible(&app, &provider)
        .await?
        .into_iter()
        .any(|(v, platforms)| v == version && platforms.contains(&platform));
    if !listed {
        return Err(Error::denied(
            "Terraform provider archive is not eligible under policy",
        ));
    }
    let (info, url) = download(&app, &provider, &version, &platform).await?;
    if info.filename != filename {
        return Err(Error::missing("unknown Terraform provider archive"));
    }
    let head = method == Method::HEAD;
    let release = format!("{version}_{}", platform.tag());
    let identity =
        (!head).then(|| Identity::new(Ecosystem::Terraform, &provider.address(), &release));
    let capture = match (&app.config.terraform.plugin_cache_dir, head) {
        (Some(root), false) if !headers.contains_key("range") => {
            let target = root
                .join(&provider.host)
                .join(&provider.namespace)
                .join(&provider.kind)
                .join(&version)
                .join(platform.tag());
            (!target.exists()).then(|| {
                spawn_unpacker(
                    target,
                    info.shasum.clone(),
                    app.config.terraform.max_archive_mb * 1024 * 1024,
                )
            })
        }
        _ => None,
    };
    app.stream_download_capture(&url, headers, identity, head, capture)
        .await
}

/// Copies a streamed archive to disk, then unpacks it into `target` only if the
/// whole body arrived and matches the registry checksum.
fn spawn_unpacker(target: PathBuf, shasum: String, max_bytes: u64) -> Capture {
    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    tokio::task::spawn_blocking(move || {
        let result = (|| -> io::Result<Option<String>> {
            let parent = target.parent().expect("plugin cache target has a parent");
            fs::create_dir_all(parent)?;
            let mut file = tempfile::Builder::new()
                .prefix(".middles-")
                .suffix(".zip")
                .tempfile_in(parent)?;
            let mut digest = Sha256::new();
            let mut written = 0u64;
            loop {
                match receiver.blocking_recv() {
                    Some(Piece::Chunk(chunk)) => {
                        written = written.saturating_add(chunk.len() as u64);
                        if written > max_bytes {
                            return Ok(Some("archive exceeds max_archive_mb".into()));
                        }
                        digest.update(&chunk);
                        file.write_all(&chunk)?;
                    }
                    Some(Piece::Done) => break,
                    // Client disconnect or upstream failure: nothing complete to keep.
                    None => return Ok(None),
                }
            }
            if format!("{:x}", digest.finalize()) != shasum {
                return Ok(Some("archive does not match the registry checksum".into()));
            }
            if target.exists() {
                return Ok(None);
            }
            file.rewind()?;
            unpack(file.as_file_mut(), parent, &target, max_bytes).map(|()| None)
        })();
        match result {
            Ok(None) => {}
            Ok(Some(reason)) => {
                tracing::warn!(target = %target.display(), reason, "not caching Terraform provider")
            }
            Err(error) => {
                tracing::warn!(target = %target.display(), %error, "could not cache Terraform provider")
            }
        }
    });
    sender
}

fn unpack(
    archive: &mut fs::File,
    parent: &FsPath,
    target: &FsPath,
    max_bytes: u64,
) -> io::Result<()> {
    let mut zip = zip::ZipArchive::new(archive).map_err(io::Error::other)?;
    if zip.len() > 10_000 {
        return Err(io::Error::other("archive has too many entries"));
    }
    let staging = tempfile::Builder::new()
        .prefix(".middles-")
        .tempdir_in(parent)?;
    let mut remaining = max_bytes;
    for index in 0..zip.len() {
        let mut entry = zip.by_index(index).map_err(io::Error::other)?;
        let relative = entry
            .enclosed_name()
            .ok_or_else(|| io::Error::other("archive entry escapes its directory"))?;
        let path = staging.path().join(relative);
        let mode = entry.unix_mode();
        if entry.is_dir() {
            fs::create_dir_all(&path)?;
            continue;
        }
        if mode.is_some_and(|m| m & 0o170000 == 0o120000) {
            return Err(io::Error::other("archive contains a symbolic link"));
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut out = fs::File::create(&path)?;
        let copied = io::copy(&mut (&mut entry).take(remaining + 1), &mut out)?;
        if copied > remaining {
            return Err(io::Error::other("unpacked archive exceeds max_archive_mb"));
        }
        remaining -= copied;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(mode.unwrap_or(0o644) & 0o777),
            )?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o755))?;
    }
    let staged = staging.keep();
    // A concurrent transfer may have finished first; its copy is equivalent.
    if let Err(error) = fs::rename(&staged, target) {
        let _ = fs::remove_dir_all(&staged);
        if !target.exists() {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames_are_normalized_names() {
        assert!(hostname("registry.terraform.io"));
        assert!(hostname("127.0.0.1:8443"));
        assert!(!hostname("Registry.terraform.io"));
        assert!(!hostname("registry..io"));
        assert!(!hostname("-bad.example"));
        assert!(!hostname("host:0"));
        assert!(!hostname("../etc"));
    }

    #[test]
    fn unpacks_into_target_and_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let mut buffer = io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buffer);
            let options = zip::write::SimpleFileOptions::default().unix_permissions(0o755);
            zip.start_file("terraform-provider-demo_v1.0.0", options)
                .unwrap();
            zip.write_all(b"binary").unwrap();
            zip.finish().unwrap();
        }
        let path = dir.path().join("good.zip");
        fs::write(&path, buffer.get_ref()).unwrap();
        let target = dir.path().join("darwin_arm64");
        unpack(
            &mut fs::File::open(&path).unwrap(),
            dir.path(),
            &target,
            1024,
        )
        .unwrap();
        let binary = target.join("terraform-provider-demo_v1.0.0");
        assert_eq!(fs::read(&binary).unwrap(), b"binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&binary).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }

        let mut buffer = io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buffer);
            zip.start_file("../escape", zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"x").unwrap();
            zip.finish().unwrap();
        }
        fs::write(&path, buffer.get_ref()).unwrap();
        let target = dir.path().join("linux_amd64");
        assert!(
            unpack(
                &mut fs::File::open(&path).unwrap(),
                dir.path(),
                &target,
                1024
            )
            .is_err()
        );
        assert!(!target.exists());
        assert!(!dir.path().join("escape").exists());
        // Failed staging directories are cleaned up.
        assert_eq!(
            fs::read_dir(dir.path())
                .unwrap()
                .filter(|e| e
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".middles-"))
                .count(),
            0
        );
    }
}

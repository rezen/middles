use axum::{
    Router,
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    response::IntoResponse,
    routing::get,
};
use http_body_util::BodyExt;
use middles::{App, config::Config};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io::Write, path::Path, time::Duration};
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "registry.terraform.io";

#[derive(Clone)]
struct Mock {
    origin: String,
    zip: Vec<u8>,
    shasum: String,
}

struct Fixture {
    app: App,
    router: Router,
    zip: Vec<u8>,
    cache: TempDir,
    _dir: TempDir,
    server: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn provider_zip() -> Vec<u8> {
    let mut buffer = std::io::Cursor::new(Vec::new());
    let mut zip = zip::ZipWriter::new(&mut buffer);
    let options = zip::write::SimpleFileOptions::default().unix_permissions(0o755);
    zip.start_file("terraform-provider-demo_v1.0.0_x5", options)
        .unwrap();
    zip.write_all(b"#!/bin/sh\nexit 1\n").unwrap();
    zip.start_file(
        "LICENSE",
        zip::write::SimpleFileOptions::default().unix_permissions(0o644),
    )
    .unwrap();
    zip.write_all(b"license").unwrap();
    zip.finish().unwrap();
    buffer.into_inner()
}

async fn fixture(enabled: bool, days: u32, shasum: Option<&str>) -> Fixture {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let zip = provider_zip();
    let mock = Mock {
        origin: origin.clone(),
        shasum: shasum
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{:x}", Sha256::digest(&zip))),
        zip: zip.clone(),
    };
    let upstream = Router::new().fallback(get(registry)).with_state(mock);
    let server = tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.cache.path = dir.path().join("cache.sqlite3");
    config.terraform.enabled = enabled;
    config.terraform.policy.min_age_days = Some(days);
    config.terraform.registries = [(HOST.to_owned(), format!("{origin}/v1/providers/"))].into();
    config.terraform.plugin_cache_dir = Some(cache.path().into());
    config.upstream.allow_http = true;
    config.upstream.artifact_hosts = vec!["127.0.0.1".into()];
    let app = App::new(config).await.unwrap();
    let router = app.clone().router();
    Fixture {
        app,
        router,
        zip,
        cache,
        _dir: dir,
        server,
    }
}

async fn registry(State(m): State<Mock>, request: Request<Body>) -> axum::response::Response {
    let path = request.uri().path();
    let value = match path {
        "/v1/providers/acme/demo/versions" => json!({"id": "acme/demo", "versions": [
            {"version": "1.0.0", "protocols": ["5.0"], "platforms": [
                {"os": "linux", "arch": "amd64"}, {"os": "darwin", "arch": "arm64"}]},
            {"version": "not-semver", "protocols": ["5.0"], "platforms": []}]}),
        "/v1/providers/acme/demo/1.0.0/download/darwin/arm64"
        | "/v1/providers/acme/demo/1.0.0/download/linux/amd64" => {
            let mut parts = path.rsplit('/');
            let (arch, os) = (parts.next().unwrap(), parts.next().unwrap());
            let filename = format!("terraform-provider-demo_1.0.0_{os}_{arch}.zip");
            json!({"protocols": ["5.0"], "os": os, "arch": arch, "filename": filename,
                "download_url": format!("{}/releases/{filename}", m.origin),
                "shasums_url": "", "shasums_signature_url": "", "shasum": m.shasum})
        }
        _ if path.starts_with("/releases/") => {
            if request.headers().contains_key("range") {
                return (
                    StatusCode::PARTIAL_CONTENT,
                    [("content-range", "bytes 0-1/2")],
                    m.zip[..2].to_vec(),
                )
                    .into_response();
            }
            return ([("content-type", "application/zip")], m.zip).into_response();
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    axum::Json(value).into_response()
}

async fn get_raw(router: &Router, path: &str, range: bool) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder().uri(path);
    if range {
        request = request.header("range", "bytes=0-1");
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, bytes.to_vec())
}

async fn get_json(router: &Router, path: &str) -> (StatusCode, Value) {
    let (status, bytes) = get_raw(router, path, false).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn backdate(app: &App, days: i64) {
    let db = rusqlite::Connection::open(&app.config.cache.path).unwrap();
    db.execute(
        "UPDATE first_seen SET timestamp = timestamp - ?1 WHERE key LIKE 'terraform:%'",
        [days * 86_400],
    )
    .unwrap();
}

fn wait_for(path: &Path) -> bool {
    for _ in 0..100 {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

const BASE: &str = "/terraform/registry.terraform.io/acme/demo";

#[tokio::test]
async fn disabled_adapter_serves_nothing() {
    let f = fixture(false, 0, None).await;
    let (status, _) = get_json(&f.router, &format!("{BASE}/index.json")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn versions_wait_from_first_observation() {
    let f = fixture(true, 7, None).await;
    let (status, _) = get_json(&f.router, &format!("{BASE}/index.json")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get_json(&f.router, &format!("{BASE}/1.0.0.json")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let archive =
        format!("{BASE}/1.0.0/darwin_arm64/terraform-provider-demo_1.0.0_darwin_arm64.zip");
    let (status, _) = get_raw(&f.router, &archive, false).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    backdate(&f.app, 7);
    let (status, index) = get_json(&f.router, &format!("{BASE}/index.json")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(index, json!({"versions": {"1.0.0": {}}}));
    let (status, _) = get_raw(&f.router, &archive, false).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn mirror_protocol_streams_and_fills_plugin_cache() {
    let f = fixture(true, 0, None).await;
    let shasum = format!("{:x}", Sha256::digest(&f.zip));
    let (status, doc) = get_json(&f.router, &format!("{BASE}/1.0.0.json")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        doc["archives"]["darwin_arm64"],
        json!({"url": "1.0.0/darwin_arm64/terraform-provider-demo_1.0.0_darwin_arm64.zip",
               "hashes": [format!("zh:{shasum}")]})
    );
    assert!(doc["archives"]["linux_amd64"].is_object());
    let (status, _) = get_json(&f.router, &format!("{BASE}/9.9.9.json")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Uppercase addresses normalize; the URL resolves relative to the version document.
    let archive = "/terraform/registry.terraform.io/Acme/demo/1.0.0/darwin_arm64/terraform-provider-demo_1.0.0_darwin_arm64.zip";
    let (status, ranged) = get_raw(&f.router, archive, true).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(ranged, f.zip[..2]);
    let target = f
        .cache
        .path()
        .join("registry.terraform.io/acme/demo/1.0.0/darwin_arm64");
    std::thread::sleep(Duration::from_millis(100));
    assert!(!target.exists(), "a partial transfer must not be unpacked");

    let (status, body) = get_raw(&f.router, archive, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, f.zip);
    assert!(wait_for(&target.join("terraform-provider-demo_v1.0.0_x5")));
    assert_eq!(std::fs::read(target.join("LICENSE")).unwrap(), b"license");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(target.join("terraform-provider-demo_v1.0.0_x5"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
    }
    // Only the unpacked layout remains: no staging files or archives.
    let version_dir = target.parent().unwrap();
    let entries: Vec<_> = std::fs::read_dir(version_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(entries, ["darwin_arm64"]);

    let (status, stats) = get_json(&f.router, "/stats?ecosystem=terraform").await;
    assert_eq!(status, StatusCode::OK);
    let release = &stats["releases"][0];
    assert_eq!(release["package"], "registry.terraform.io/acme/demo");
    assert_eq!(release["release"], "1.0.0_darwin_arm64");
    assert_eq!(release["full_downloads"], 1);
    assert_eq!(release["range_transfers"], 1);

    for (path, expected) in [
        (
            format!("{BASE}/1.0.0/darwin_arm64/other.zip"),
            StatusCode::NOT_FOUND,
        ),
        (
            format!("{BASE}/1.0.0/windows_amd64/terraform-provider-demo_1.0.0_windows_amd64.zip"),
            StatusCode::FORBIDDEN,
        ),
        (
            "/terraform/example.com/acme/demo/index.json".to_owned(),
            StatusCode::NOT_FOUND,
        ),
        (
            "/terraform/registry.terraform.io/acme/de..mo/index.json".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("{BASE}/1.0.0/darwin/x.zip"),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, _) = get_raw(&f.router, &path, false).await;
        assert_eq!(status, expected, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn checksum_mismatch_is_not_cached() {
    let f = fixture(true, 0, Some(&"0".repeat(64))).await;
    let archive = format!("{BASE}/1.0.0/linux_amd64/terraform-provider-demo_1.0.0_linux_amd64.zip");
    let (status, body) = get_raw(&f.router, &archive, false).await;
    // The client verifies the advertised hash; the proxy only refuses to cache.
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, f.zip);
    let version_dir = f.cache.path().join("registry.terraform.io/acme/demo/1.0.0");
    std::thread::sleep(Duration::from_millis(200));
    assert!(!version_dir.join("linux_amd64").exists());
    let leftovers = std::fs::read_dir(&version_dir)
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(leftovers, 0);
}

#[test]
fn validation_rejects_unsupported_policies_when_enabled() {
    let mut config = Config::default();
    config.terraform.enabled = true;
    assert!(config.validate().is_ok());
    config.policy.advisories = middles::policy::AdvisoryPolicy::Deny;
    config.homebrew.policy.advisories = Some(middles::policy::AdvisoryPolicy::Off);
    assert!(config.validate().is_err());
    config.terraform.policy.advisories = Some(middles::policy::AdvisoryPolicy::Report);
    assert!(config.validate().is_ok());
    config.terraform.policy.min_monthly_downloads = Some(10);
    assert!(config.validate().is_err());
    config.terraform.policy.min_monthly_downloads = None;
    config.terraform.registries.insert(
        "Upper.Example".into(),
        "https://upper.example/v1/providers/".into(),
    );
    assert!(config.validate().is_err());
    config.terraform.registries.remove("Upper.Example");
    config.terraform.registries.insert(
        "plain.example".into(),
        "http://plain.example/v1/providers/".into(),
    );
    assert!(config.validate().is_err());
    config.terraform.enabled = false;
    assert!(config.validate().is_ok());
}

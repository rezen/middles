//! HTTPS listener support: a managed local CA, short-lived server
//! certificates issued from it, and system trust-store installation.
//!
//! The CA is persisted in `tls.dir` and constrained (RFC 5280 name
//! constraints) to the configured hostnames, so a leaked CA key cannot be used
//! to impersonate other sites. Server certificates are issued in memory at
//! start-up and renewed daily; only the CA needs to be trusted.
use crate::config::Tls;
use crate::setup::Os;
use anyhow::{Context, bail};
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints,
};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use time::OffsetDateTime;
use x509_parser::extensions::GeneralName;

const CA_FILE: &str = "ca.pem";
const CA_KEY_FILE: &str = "ca-key.pem";
const CA_DAYS: i64 = 3650;
const LEAF_DAYS: i64 = 30;
/// Name of the CA copy placed in Linux trust anchor directories.
const ANCHOR_NAME: &str = "middles-local-ca.crt";
const MACOS_KEYCHAIN: &str = "/Library/Keychains/System.keychain";

/// A lowercase DNS name or an IP address.
pub fn hostname(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
        || (!value.is_empty()
            && value.len() <= 253
            && value.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            }))
}

/// A URL's host as it appears in `tls.hostnames` (IPv6 without brackets).
pub fn url_host(url: &url::Url) -> String {
    match url.host() {
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        Some(host) => host.to_string(),
        None => String::new(),
    }
}

pub fn ca_path(tls: &Tls) -> PathBuf {
    tls.dir.join(CA_FILE)
}

/// Creates the managed CA unless it exists. Returns whether one was created.
pub fn init(tls: &Tls, force: bool) -> anyhow::Result<bool> {
    let (cert, key) = (tls.dir.join(CA_FILE), tls.dir.join(CA_KEY_FILE));
    if !force && cert.exists() && key.exists() {
        return Ok(false);
    }
    if !force && (cert.exists() || key.exists()) {
        bail!(
            "{} holds only half of a CA; remove it or run `middles tls init --force`",
            tls.dir.display()
        );
    }
    let (cert_pem, key_pem) = generate_ca(&tls.hostnames)?;
    create_dir_private(&tls.dir)?;
    write_file(&key, key_pem.as_bytes(), 0o600)?;
    write_file(&cert, cert_pem.as_bytes(), 0o644)?;
    Ok(true)
}

fn generate_ca(hostnames: &[String]) -> anyhow::Result<(String, String)> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    let suffix = &format!("{:x}", Sha256::digest(key.public_key_pem()))[..12];
    let mut name = DistinguishedName::new();
    name.push(DnType::OrganizationName, "middles");
    name.push(DnType::CommonName, format!("middles local CA {suffix}"));
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(CA_DAYS);
    let mut permitted = Vec::new();
    let (mut v4, mut v6) = (false, false);
    for host in hostnames {
        match host.parse::<IpAddr>() {
            Ok(ip) => {
                v4 |= ip.is_ipv4();
                v6 |= ip.is_ipv6();
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                permitted.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                    ip, prefix,
                )));
            }
            Err(_) => permitted.push(GeneralSubtree::DnsName(host.clone())),
        }
    }
    // A name type without a permitted subtree is unconstrained, so close
    // each IP family that has none.
    let mut excluded = Vec::new();
    if !v4 {
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
            IpAddr::from([0, 0, 0, 0]),
            0,
        )));
    }
    if !v6 {
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
            IpAddr::from([0u16; 8]),
            0,
        )));
    }
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: permitted,
        excluded_subtrees: excluded,
    });
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Facts read back from a CA certificate.
pub struct CaInfo {
    pub common_name: String,
    pub fingerprint: String,
    pub not_after: i64,
    permitted_dns: Vec<String>,
    permitted_ips: Vec<Vec<u8>>,
}

impl CaInfo {
    pub fn parse(pem: &str) -> anyhow::Result<Self> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
            .map_err(|_| anyhow::anyhow!("CA certificate is not PEM"))?;
        let cert = pem.parse_x509().context("invalid CA certificate")?;
        let common_name = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .unwrap_or_default()
            .to_owned();
        let (mut permitted_dns, mut permitted_ips) = (Vec::new(), Vec::new());
        if let Ok(Some(constraints)) = cert.name_constraints() {
            for subtree in constraints.value.permitted_subtrees.iter().flatten() {
                match subtree.base {
                    GeneralName::DNSName(name) => permitted_dns.push(name.to_ascii_lowercase()),
                    GeneralName::IPAddress(bytes) => permitted_ips.push(bytes.to_vec()),
                    _ => {}
                }
            }
        }
        let fingerprint = Sha256::digest(&pem.contents)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        Ok(Self {
            common_name,
            fingerprint,
            not_after: cert.validity().not_after.timestamp(),
            permitted_dns,
            permitted_ips,
        })
    }

    /// Whether this CA's name constraints let it certify `host`.
    pub fn permits(&self, host: &str) -> bool {
        match host.parse::<IpAddr>() {
            Ok(ip) => {
                let (bytes, mask): (Vec<u8>, Vec<u8>) = match ip {
                    IpAddr::V4(v4) => (v4.octets().to_vec(), vec![0xff; 4]),
                    IpAddr::V6(v6) => (v6.octets().to_vec(), vec![0xff; 16]),
                };
                let wanted = [bytes, mask].concat();
                self.permitted_ips.contains(&wanted)
            }
            Err(_) => self
                .permitted_dns
                .iter()
                .any(|c| host == c || host.ends_with(&format!(".{c}"))),
        }
    }
}

/// Issues a server certificate for `tls.hostnames` from the managed CA,
/// creating the CA on first use. Returns `(certificate chain PEM, key PEM)`.
pub fn issue(tls: &Tls) -> anyhow::Result<(String, String)> {
    init(tls, false)?;
    let ca_pem = fs::read_to_string(tls.dir.join(CA_FILE)).context("read CA certificate")?;
    let ca_key =
        KeyPair::from_pem(&fs::read_to_string(tls.dir.join(CA_KEY_FILE)).context("read CA key")?)
            .context("invalid CA key")?;
    let info = CaInfo::parse(&ca_pem)?;
    if let Some(host) = tls.hostnames.iter().find(|h| !info.permits(h)) {
        bail!(
            "the managed CA in {} does not cover {host:?}; run `middles tls init --force` and reinstall it with `middles tls install`",
            tls.dir.display()
        );
    }
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key).context("load CA")?;
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(tls.hostnames.clone())?;
    let mut name = DistinguishedName::new();
    name.push(DnType::OrganizationName, "middles");
    name.push(
        DnType::CommonName,
        tls.hostnames
            .iter()
            .find(|h| h.parse::<IpAddr>().is_err())
            .cloned()
            .unwrap_or_default(),
    );
    params.distinguished_name = name;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = (now + time::Duration::days(LEAF_DAYS))
        .min(OffsetDateTime::from_unix_timestamp(info.not_after)?);
    let cert = params.signed_by(&key, &issuer)?;
    Ok((format!("{}{ca_pem}", cert.pem()), key.serialize_pem()))
}

/// The HTTPS listener's configuration, and whether its certificate is managed.
pub async fn server_config(
    tls: &Tls,
) -> anyhow::Result<(axum_server::tls_rustls::RustlsConfig, bool)> {
    use axum_server::tls_rustls::RustlsConfig;
    if let (Some(cert), Some(key)) = (&tls.cert, &tls.key) {
        let config = RustlsConfig::from_pem_file(cert, key)
            .await
            .context("load tls.cert and tls.key")?;
        return Ok((config, false));
    }
    let (cert, key) = issue(tls)?;
    let config = RustlsConfig::from_pem(cert.into_bytes(), key.into_bytes()).await?;
    Ok((config, true))
}

/// Replaces the managed server certificate daily, well before it expires.
pub fn spawn_renewal(config: axum_server::tls_rustls::RustlsConfig, tls: Tls) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(86_400));
        interval.tick().await;
        loop {
            interval.tick().await;
            let renewed = match issue(&tls) {
                Ok((cert, key)) => config
                    .reload_from_pem(cert.into_bytes(), key.into_bytes())
                    .await
                    .map_err(anyhow::Error::from),
                Err(error) => Err(error),
            };
            if let Err(error) = renewed {
                tracing::warn!(%error, "could not renew the TLS certificate");
            }
        }
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    Install,
    Uninstall,
}

/// A Linux trust anchor directory and the command that rebuilds the bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorStore {
    pub dir: PathBuf,
    pub update: Vec<String>,
}

/// Known anchor directories, most specific first: Fedora/RHEL, Arch,
/// openSUSE, then Debian/Ubuntu/Alpine.
pub fn detect_anchor_store() -> Option<AnchorStore> {
    [
        (
            "/etc/pki/ca-trust/source/anchors",
            &["update-ca-trust", "extract"][..],
        ),
        (
            "/etc/ca-certificates/trust-source/anchors",
            &["trust", "extract-compat"][..],
        ),
        (
            "/usr/share/pki/trust/anchors",
            &["update-ca-certificates"][..],
        ),
        (
            "/usr/local/share/ca-certificates",
            &["update-ca-certificates"][..],
        ),
    ]
    .into_iter()
    .find(|(dir, _)| Path::new(dir).is_dir())
    .map(|(dir, update)| AnchorStore {
        dir: dir.into(),
        update: update.iter().map(|s| (*s).to_owned()).collect(),
    })
}

/// The commands that add or remove the CA from the system trust store.
/// `root` says whether they can run without `sudo`.
pub fn trust_commands(
    action: Trust,
    ca: &Path,
    common_name: &str,
    os: Os,
    root: bool,
    anchors: Option<&AnchorStore>,
) -> anyhow::Result<Vec<Vec<String>>> {
    let ca = ca.display().to_string();
    let strings = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let commands = match (os, action) {
        (Os::Macos, Trust::Install) => vec![strings(&[
            "security",
            "add-trusted-cert",
            "-d",
            "-r",
            "trustRoot",
            "-k",
            MACOS_KEYCHAIN,
            &ca,
        ])],
        (Os::Macos, Trust::Uninstall) => vec![
            strings(&["security", "remove-trusted-cert", "-d", &ca]),
            strings(&[
                "security",
                "delete-certificate",
                "-c",
                common_name,
                MACOS_KEYCHAIN,
            ]),
        ],
        (Os::Linux, action) => {
            let store = anchors.context(
                "no supported trust anchor directory found; add the CA to your system trust store by hand",
            )?;
            let anchor = store.dir.join(ANCHOR_NAME).display().to_string();
            let first = match action {
                Trust::Install => strings(&["install", "-m", "0644", &ca, &anchor]),
                Trust::Uninstall => strings(&["rm", "-f", &anchor]),
            };
            vec![first, store.update.clone()]
        }
    };
    Ok(commands
        .into_iter()
        .map(|command| {
            if root {
                command
            } else {
                std::iter::once("sudo".to_owned()).chain(command).collect()
            }
        })
        .collect())
}

/// `middles tls install|uninstall`: prints and (unless `dry_run`) runs the
/// trust-store commands for the managed CA.
pub fn trust(tls: &Tls, action: Trust, dry_run: bool, out: &mut impl Write) -> anyhow::Result<()> {
    if tls.cert.is_some() {
        bail!("tls.cert is set; middles only installs its own managed CA");
    }
    let os = if cfg!(target_os = "macos") {
        Os::Macos
    } else if cfg!(target_os = "linux") {
        Os::Linux
    } else {
        bail!("trust-store installation is supported on macOS and Linux only");
    };
    let ca = ca_path(tls);
    if action == Trust::Install && init(tls, false)? {
        writeln!(out, "created local CA {}", ca.display())?;
    }
    let pem = fs::read_to_string(&ca).with_context(|| format!("read {}", ca.display()))?;
    let info = CaInfo::parse(&pem)?;
    let ca = fs::canonicalize(&ca)?;
    writeln!(out, "CA: {} ({})", info.common_name, ca.display())?;
    writeln!(out, "SHA-256: {}", info.fingerprint)?;
    let root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| o.stdout.trim_ascii() == b"0");
    let commands = trust_commands(
        action,
        &ca,
        &info.common_name,
        os,
        root,
        detect_anchor_store().as_ref(),
    )?;
    for command in &commands {
        writeln!(
            out,
            "{} {}",
            if dry_run { "would run:" } else { "running:" },
            command.join(" ")
        )?;
        if dry_run {
            continue;
        }
        out.flush()?;
        let status = std::process::Command::new(&command[0])
            .args(&command[1..])
            .status()
            .with_context(|| format!("run {}", command[0]))?;
        if !status.success() {
            bail!("`{}` failed with {status}", command.join(" "));
        }
    }
    if !dry_run {
        writeln!(
            out,
            "{}",
            match action {
                Trust::Install =>
                    "installed; Terraform and other clients using the system trust store now accept the HTTPS listener",
                Trust::Uninstall => "removed from the system trust store",
            }
        )?;
    }
    Ok(())
}

fn create_dir_private(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_file(path: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    let tmp = path.with_extension("pem.middles-tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let result = (|| {
        let mut file = options.open(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls(dir: &Path) -> Tls {
        Tls {
            dir: dir.into(),
            ..Tls::default()
        }
    }

    #[test]
    fn ca_is_created_once_and_constrained() {
        let dir = tempfile::tempdir().unwrap();
        let tls = tls(&dir.path().join("tls"));
        assert!(init(&tls, false).unwrap());
        assert!(!init(&tls, false).unwrap());
        let pem = fs::read_to_string(ca_path(&tls)).unwrap();
        let info = CaInfo::parse(&pem).unwrap();
        assert!(info.common_name.starts_with("middles local CA "));
        assert!(info.permits("localhost"));
        assert!(info.permits("api.localhost"));
        assert!(info.permits("127.0.0.1"));
        assert!(info.permits("::1"));
        assert!(!info.permits("example.com"));
        assert!(!info.permits("127.0.0.2"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(tls.dir.join(CA_KEY_FILE)), 0o600);
            assert_eq!(mode(tls.dir.clone()), 0o700);
        }
        assert!(init(&tls, true).unwrap());
        let replaced = CaInfo::parse(&fs::read_to_string(ca_path(&tls)).unwrap()).unwrap();
        assert_ne!(replaced.fingerprint, info.fingerprint);
    }

    #[test]
    fn leaf_chains_to_ca_and_rejects_uncovered_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let mut tls = tls(dir.path());
        let (chain, key) = issue(&tls).unwrap();
        assert_eq!(chain.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(key.contains("PRIVATE KEY"));
        let (_, leaf) = x509_parser::pem::parse_x509_pem(chain.as_bytes()).unwrap();
        let leaf = leaf.parse_x509().unwrap();
        assert!(!leaf.is_ca());
        let sans = leaf.subject_alternative_name().unwrap().unwrap();
        assert_eq!(sans.value.general_names.len(), 3);
        let days = (leaf.validity().not_after.timestamp() - leaf.validity().not_before.timestamp())
            / 86_400;
        assert!(days <= LEAF_DAYS);

        tls.hostnames.push("middles.example.com".into());
        let error = issue(&tls).unwrap_err().to_string();
        assert!(error.contains("middles.example.com"), "{error}");
    }

    #[test]
    fn half_a_ca_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let tls = tls(dir.path());
        fs::write(dir.path().join(CA_FILE), "x").unwrap();
        assert!(init(&tls, false).is_err());
    }

    #[test]
    fn trust_commands_per_platform() {
        let ca = Path::new("/data/tls/ca.pem");
        let mac = trust_commands(Trust::Install, ca, "cn", Os::Macos, false, None).unwrap();
        assert_eq!(
            mac,
            [[
                "sudo",
                "security",
                "add-trusted-cert",
                "-d",
                "-r",
                "trustRoot",
                "-k",
                MACOS_KEYCHAIN,
                "/data/tls/ca.pem"
            ]]
        );
        let removed = trust_commands(
            Trust::Uninstall,
            ca,
            "middles local CA 1",
            Os::Macos,
            true,
            None,
        )
        .unwrap();
        assert_eq!(removed[1][3], "middles local CA 1");
        assert!(trust_commands(Trust::Install, ca, "cn", Os::Linux, true, None).is_err());
        let store = AnchorStore {
            dir: "/usr/local/share/ca-certificates".into(),
            update: vec!["update-ca-certificates".into()],
        };
        let linux =
            trust_commands(Trust::Install, ca, "cn", Os::Linux, true, Some(&store)).unwrap();
        assert_eq!(
            linux,
            [
                vec![
                    "install",
                    "-m",
                    "0644",
                    "/data/tls/ca.pem",
                    "/usr/local/share/ca-certificates/middles-local-ca.crt"
                ],
                vec!["update-ca-certificates"]
            ]
        );
        let linux =
            trust_commands(Trust::Uninstall, ca, "cn", Os::Linux, false, Some(&store)).unwrap();
        assert_eq!(linux[0][..3], ["sudo", "rm", "-f"]);
    }

    #[test]
    fn hostnames() {
        assert!(hostname("localhost"));
        assert!(hostname("::1"));
        assert!(hostname("10.0.0.1"));
        assert!(!hostname("Upper.example"));
        assert!(!hostname("*.example.com"));
        assert!(!hostname(""));
    }
}

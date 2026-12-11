use clap::{Parser, Subcommand};
use middles::{
    App,
    config::Config,
    osv_sync,
    setup::{self, Client},
    tls::{self, Trust},
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// TOML configuration (omitting this uses safe local defaults)
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    /// Validate configuration and exit
    #[arg(long)]
    check: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Point local package managers (npm, pnpm, Yarn, Bun, pip, uv, Composer, Bundler, Homebrew, APT, Terraform) at this proxy
    Configure(Configure),
    /// Manage the local CA behind the HTTPS listener ([tls])
    #[command(subcommand)]
    Tls(TlsCommand),
    /// Import OSV dump archives into the local advisory mirror
    OsvSync(OsvSync),
}

#[derive(Subcommand)]
enum TlsCommand {
    /// Create the local CA in tls.dir if it does not exist
    Init {
        /// Replace an existing CA; clients must trust the new one again
        #[arg(long)]
        force: bool,
    },
    /// Add the local CA to the system trust store (uses sudo when not root)
    Install {
        /// Show the commands without running them
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove the local CA from the system trust store
    Uninstall {
        /// Show the commands without running them
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(clap::Args)]
struct OsvSync {
    /// SQLite mirror path (default: cache.path from configuration)
    #[arg(long)]
    database: Option<PathBuf>,
    /// Ecosystems to import [npm, PyPI, Packagist, RubyGems, Debian, Ubuntu]
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    ecosystems: Vec<String>,
    /// Read <ecosystem>.zip files from a directory instead of downloading them
    #[arg(long)]
    source_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
struct Configure {
    /// Proxy base URL for clients (default: public_url from the configuration)
    #[arg(long)]
    url: Option<String>,
    /// Configure only these clients, comma-separated [possible: npm (also pnpm, yarn1), yarn, bun, pip, uv, composer, bundler, homebrew, apt, terraform (also tofu)]
    #[arg(long, value_delimiter = ',', value_parser = Client::parse)]
    only: Vec<Client>,
    /// Leave these clients alone, comma-separated
    #[arg(long, value_delimiter = ',', value_parser = Client::parse)]
    skip: Vec<Client>,
    /// Shell profile that receives environment variables (default: derived from $SHELL)
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Show the planned changes without writing anything
    #[arg(long)]
    dry_run: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "middles=info,tower_http=info".into()),
        )
        .init();
    let args = Args::parse();
    let config: Config = match args.config {
        Some(path) => toml::from_str(&std::fs::read_to_string(path)?)?,
        None => Config::default(),
    };
    config.validate()?;
    match args.command {
        Some(Command::Configure(options)) => return configure(&config, options),
        Some(Command::Tls(command)) => return tls_command(&config, command),
        Some(Command::OsvSync(options)) => {
            let ecosystems = if options.ecosystems.is_empty() {
                osv_sync::DEFAULT_ECOSYSTEMS
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect()
            } else {
                options.ecosystems
            };
            let database = options.database.as_deref().unwrap_or(&config.cache.path);
            for imported in
                osv_sync::sync(database, &ecosystems, options.source_dir.as_deref()).await?
            {
                println!(
                    "{}: imported {} package advisories",
                    imported.ecosystem, imported.records
                );
            }
            return Ok(());
        }
        None => {}
    }
    if args.check {
        println!("Configuration valid");
        return Ok(());
    }
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %listener.local_addr()?, public_url = %config.public_url, "middles listening");
    let tls_config = config.tls.clone();
    let app = App::new(config).await?;
    let router = app.router();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown().await;
        let _ = stop.send(true);
    });
    let mut http_stopped = stopped.clone();
    let http = axum::serve(listener, router.clone()).with_graceful_shutdown(async move {
        let _ = http_stopped.wait_for(|s| *s).await;
    });
    if !tls_config.enabled {
        http.await?;
        return Ok(());
    }
    let (rustls, managed) = tls::server_config(&tls_config).await?;
    if managed {
        let pem = std::fs::read_to_string(tls::ca_path(&tls_config))?;
        let ca = tls::CaInfo::parse(&pem)?;
        tracing::info!(
            ca = %tls::ca_path(&tls_config).display(),
            fingerprint = %ca.fingerprint,
            "serving a certificate from the local CA; run `middles tls install` once so clients trust it"
        );
        tls::spawn_renewal(rustls.clone(), tls_config.clone());
    }
    let handle = axum_server::Handle::new();
    let graceful = handle.clone();
    let mut tls_stopped = stopped;
    tokio::spawn(async move {
        let _ = tls_stopped.wait_for(|s| *s).await;
        graceful.graceful_shutdown(Some(std::time::Duration::from_secs(30)));
    });
    let https = axum_server::bind_rustls(tls_config.listen, rustls)
        .handle(handle)
        .serve(router.into_make_service());
    tracing::info!(listen = %tls_config.listen, public_url = %tls_config.public_url, "middles listening with TLS");
    let (http, https) = tokio::join!(http, https);
    http?;
    https?;
    Ok(())
}

fn tls_command(config: &Config, command: TlsCommand) -> anyhow::Result<()> {
    let out = &mut std::io::stdout().lock();
    match command {
        TlsCommand::Init { force } => {
            let path = tls::ca_path(&config.tls);
            if tls::init(&config.tls, force)? {
                println!("created local CA {}", path.display());
            } else {
                println!("local CA already exists: {}", path.display());
            }
            let ca = tls::CaInfo::parse(&std::fs::read_to_string(&path)?)?;
            println!("SHA-256: {}", ca.fingerprint);
            println!("trust it with: middles tls install");
            Ok(())
        }
        TlsCommand::Install { dry_run } => tls::trust(&config.tls, Trust::Install, dry_run, out),
        TlsCommand::Uninstall { dry_run } => {
            tls::trust(&config.tls, Trust::Uninstall, dry_run, out)
        }
    }
}

fn configure(config: &Config, options: Configure) -> anyhow::Result<()> {
    let env = setup::Environment::detect(options.profile)?;
    let url = setup::base_url(options.url.as_deref().unwrap_or(&config.public_url))?;
    let mut changes = setup::plan(config, &url, &options.only, &options.skip, &env)?;
    if !options.dry_run {
        setup::apply(&mut changes)?;
    }
    setup::report(
        &mut std::io::stdout().lock(),
        &changes,
        &env,
        options.dry_run,
    )?;
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

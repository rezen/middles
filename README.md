# middles

A focused Rust registry proxy for npm (also serving pnpm, Yarn and Bun), pip/PyPI, Composer 2, RubyGems through Bundler, opt-in official Homebrew bottles, opt-in APT repositories, and opt-in Terraform/OpenTofu providers. It filters out releases younger than your policy allows, optionally requires a minimum monthly download count where evidence is available, and rechecks policy when serving package archives. A [Docker registry proxy](docs/plans/docker-registry-proxy.md) is planned.

Homebrew support is disabled by default and enforces policy on official stable bottle requests that reach middles. Source downloads and client caches can bypass it; see the [Homebrew guide](docs/homebrew/README.md) and [recorded compatibility checks](docs/homebrew/compatibility.md).

Terraform support is disabled by default. It serves the provider network mirror protocol from provider registries, gates versions by durable local first observation, and can unpack verified archives into a directory with Terraform's plugin cache layout; see [Terraform providers](#terraform-providers).

APT support is disabled by default. It passes signed repository indexes through unchanged and gates configured binary `.deb` downloads by durable local first observation of each checksum; see the [APT guide](docs/apt/README.md) and [client compatibility record](docs/apt/compatibility.md).

One binary, no external database or background registry crawl. Tokio + Axum serve requests, reqwest pools upstream connections, Moka holds hot metadata, and SQLite persists metadata and download statistics locally. Archives stream with backpressure and are not stored or buffered in full.

## Run

Requires current stable Rust and a C toolchain to build bundled SQLite and the xz decoder.

### Install with Homebrew

The [Homebrew tap](https://github.com/rezen/homebrew-tap) contains a formula
that builds middles from source:

```sh
brew install rezen/tap/middles
middles --version
```

The formula builds from source and installs the example configuration at
`$(brew --prefix)/share/middles/middles.example.toml`. Copy it to a writable
location before customizing it; the default configuration also works without a
file. Formula updates and Homebrew CI live in the tap repository.

```sh
cargo build --release --locked
cp middles.example.toml middles.toml
./target/release/middles --config middles.toml --check
./target/release/middles --config middles.toml
```

Without `--config`, it listens on `127.0.0.1:6280`, requires seven days of age, disables download thresholds, and uses `data/cache.sqlite3`. `GET /healthz` reports process health, and `GET /ui` serves a built-in statistics dashboard. Set `RUST_LOG=middles=debug,tower_http=debug` for request logging. SIGINT and SIGTERM initiate graceful shutdown.

Set `public_url` to the address clients can reach. All rewritten archive URLs use this configured value, never the request's Host header. A reverse proxy may mount the service under a prefix if it strips that prefix before forwarding. Restart to apply configuration changes; cached raw metadata is evaluated using the new policy immediately.

## Run with Docker

Build and start with Docker Compose v2:

```sh
docker compose up --build --detach --wait
curl --fail http://127.0.0.1:6280/healthz
docker compose logs --follow
docker compose down
```

The container listens on `0.0.0.0:6280`; Compose publishes it only on the host's
`127.0.0.1:6280`. It runs as UID/GID `10001:10001` with a read-only root filesystem.
The named `middles-data` volume stores SQLite and its WAL files at `/var/lib/middles`.
`docker compose down` preserves that volume. **Do not use `down --volumes` unless
you intend to delete cached data and restart Composer's first-observation waiting periods.**

The image includes [middles.docker.toml](middles.docker.toml), and Compose mounts
that file read-only by default. To customize policy or the client-visible URL:

```sh
cp middles.docker.toml middles.local.toml
# Edit middles.local.toml; add policy/upstream settings from middles.example.toml.
MIDDLES_CONFIG=./middles.local.toml docker compose up --detach --force-recreate --wait
```

Keep `listen = "0.0.0.0:6280"` and `cache.path = "/var/lib/middles/cache.sqlite3"`
when using this setup. Set `public_url` to the address clients actually use:
`http://127.0.0.1:6280` for host clients, a reachable service hostname for clients
in another container, or your external HTTPS URL behind ingress. Other containers'
loopback addresses refer to themselves. If you change the published host port,
update `public_url` too. For shared access, configure authenticated HTTPS ingress
as described under Deployment boundary. Configuration is TOML; `MIDDLES_CONFIG`
selects the Compose mount, and `RUST_LOG` controls logging. There are no implicit
environment overrides for policy settings. Recreate the container to apply edits.

Validate your mounted configuration without starting the service:

```sh
docker compose run --rm middles --config /etc/middles/middles.toml --check
```

Plain Docker works too:

```sh
docker build --tag middles:local .
docker volume create middles-data
docker run --detach --name middles \
  --publish 127.0.0.1:6280:6280 \
  --mount type=volume,src=middles-data,dst=/var/lib/middles \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  middles:local
```

To override configuration with plain Docker, add
`--mount type=bind,src="$PWD/middles.local.toml",dst=/etc/middles/middles.toml,readonly`
before the image name. Passing CLI arguments replaces the image's default
arguments, so include `--config /etc/middles/middles.toml` when adding `--check`.
The image health check probes `/healthz` on port 6280; override it if you change
the internal listening address. This endpoint reports process health, not upstream
registry availability.

Fresh named volumes inherit the image's writable data-directory ownership. If
you use a host directory instead, create it with ownership `10001:10001` and ensure
the mounted configuration is readable by that user. Keep one service instance
per data volume. To back up, stop the service and copy the **entire** data directory
(including any `-wal` and `-shm` files), then start it again. Restore into an empty
volume while the service is stopped and preserve UID/GID `10001:10001`.

After updating the source, rebuild and recreate with
`docker compose up --build --detach --wait`; keep the same Compose project name
and volume to preserve history. Images are built locally; no published image is
required. The builder pins Rust to a patch version and builds the locked Cargo
dependencies; update the builder tag deliberately when upgrading Rust.

`just docker-build`, `just docker-up`, and `just docker-down` wrap these commands.
Run `just docker-test` to build and check configuration validation, non-root
execution, health, graceful shutdown, and durable SQLite/Composer history. These
checks require Python 3 and a local Docker daemon and use a temporary local HTTP
fixture, container, and volume. Building the image downloads base images and build
dependencies; the smoke checks do not contact public package registries.

## Client setup

### Configure clients automatically

`middles configure` edits each supported client's user-level configuration so it resolves through the proxy. It reads `public_url`, the `[tls]` listener and the Homebrew, APT and Terraform `enabled` flags from the same `--config` file the server uses; without one it targets `http://127.0.0.1:6280`. Run it with `--dry-run` first: it prints every planned edit, including the full contents of files it would create.

```sh
middles configure --config middles.toml --dry-run
middles configure --config middles.toml
middles configure --url https://middles.example.com --only npm,pip,uv --profile ~/.zprofile
middles configure --only pnpm,yarn,bun
```

| Client | File | Change |
| --- | --- | --- |
| npm, pnpm, Yarn 1 | `~/.npmrc` (`NPM_CONFIG_USERCONFIG`) | `registry`, `audit=false` |
| Yarn 2+ | `~/.yarnrc.yml` (`YARN_RC_FILENAME`) | `npmRegistryServer`, plus `unsafeHttpWhitelist` for a plain-HTTP proxy URL |
| Bun | `~/.bunfig.toml`, or `$XDG_CONFIG_HOME/.bunfig.toml` when only that exists | `[install] registry` |
| pip | `pip.conf` in pip's user configuration directory (`PIP_CONFIG_FILE`) | `[global] index-url` |
| uv | `~/.config/uv/uv.toml` (`UV_CONFIG_FILE`) | a default `[[index]]` |
| Composer | `config.json` in Composer's home (`COMPOSER_HOME`) | `middles` repository first, `packagist.org` disabled, `secure-http` off for plain HTTP |
| Bundler | `~/.bundle/config` (`BUNDLE_USER_CONFIG`) | mirror for `https://rubygems.org`, so Gemfiles and lockfiles keep the upstream source |
| Homebrew | shell profile chosen from `$SHELL`, or `--profile` | `HOMEBREW_ARTIFACT_DOMAIN` and `HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK=1` exports |
| APT | `/etc/apt/sources.list.d/middles.sources` | one deb822 stanza per `[[apt.repos]]` |
| Terraform, OpenTofu | `~/.terraformrc` (`TF_CLI_CONFIG_FILE`) | `provider_installation` with a `network_mirror` at the HTTPS listener |

Existing files are edited in place: the first live assignment of each key is replaced, and comments, other keys and other sections stay as they are. A value that already matches leaves the file untouched, so a second run reports every client as unchanged. Shell profiles only ever receive appended lines: a Homebrew variable that the profile or the current environment already sets to the target value is left alone, and one set to a different value skips the Homebrew step with a message instead of being rewritten. Variables that would override an edited file, such as `NPM_CONFIG_REGISTRY`, `YARN_NPM_REGISTRY_SERVER`, `YARN_REGISTRY`, `PIP_INDEX_URL` or `UV_DEFAULT_INDEX`, are reported. `--only`/`--skip` accept `pnpm` and `yarn1` as names for the npm step, since those clients read the same file; `yarn` means Yarn 2+. Existing `.yarnrc.yml` and `bunfig.toml` files are edited line by line, so comments and other keys stay. Homebrew, APT and Terraform follow their `enabled` flags unless named in `--only`, and `--skip` excludes clients. Terraform (`--only terraform` or `tofu`) needs an HTTPS URL: a `--url`/`public_url` that is already `https://`, otherwise `[tls] public_url` when the listener is enabled; with neither it is skipped. An existing `provider_installation` block is updated only when it holds a single `network_mirror`, whose `url` is replaced in place; a block using other methods (`direct`, `filesystem_mirror`, `dev_overrides`) is left alone with a message, as is a file with heredocs or more than one such block. OpenTofu reads `~/.terraformrc` unless `~/.tofurc` exists, which is reported. APT sources are written only when that directory exists and is writable; otherwise the stanzas are printed together with numbered client steps (save the file, disable the direct entries, keep the signing keys, run `apt-get update`), which the [APT guide](docs/apt/README.md#client-setup) also lists. A `uv.toml` that already declares another default index is rewritten without its comments. The command does not touch project files, scoped registries (npm `@scope:registry`, Yarn `npmScopes`, Bun `[install.scopes]`), extra indexes, existing lockfiles or client caches, which remain outside the proxy as described under Deployment boundary. The Bundler mirror was checked with the inert local fixture on Bundler 1.17.2; the direct-source setup below remains the configuration verified on 2.4.22.

### npm

```sh
npm install --registry=http://127.0.0.1:6280/npm/ --no-audit
```

Or add to the project's `.npmrc`:

```ini
registry=http://127.0.0.1:6280/npm/
audit=false
```

Scoped packages, exact versions, distribution tags, and conventional npm tarball paths are supported. If `latest` is too young, it resolves to the highest eligible stable version no newer than upstream `latest`. Other blocked tags are removed. Publishing, login, search, npm audit, and private registry authentication are outside this initial scope. Published advisory lookup is available as described below; it does not replace archive scanning or npm audit's other behavior.

### Yarn, pnpm, and Bun

These clients speak the npm registry protocol and use the same `/npm/` endpoint. Yarn 1, pnpm, and Bun also read `registry` from `.npmrc` files, so the npm setup above covers them; Yarn 2+ reads only its own file.

Yarn 1 (`.yarnrc`; a `registry` in `.npmrc` takes precedence over this file):

```
registry "http://127.0.0.1:6280/npm/"
```

Yarn 2+ (`.yarnrc.yml`; plain HTTP must be whitelisted, which an HTTPS proxy URL does not need):

```yaml
npmRegistryServer: "http://127.0.0.1:6280/npm"
unsafeHttpWhitelist:
  - "127.0.0.1"
```

pnpm (`.npmrc`):

```ini
registry=http://127.0.0.1:6280/npm/
```

Bun (`bunfig.toml`; this takes precedence over `.npmrc`):

```toml
[install]
registry = "http://127.0.0.1:6280/npm/"
```

Checked on 2026-10-01 with Yarn 1.22.22, Yarn 4.10.3, pnpm 10.17.1, and Bun 1.4.2: adding a plain and a scoped package, then reinstalling from the lockfile with an empty cache (`--frozen-lockfile` or `--immutable`), and version lookups (`yarn info`, `yarn npm info`, `pnpm view`, `bun info`). Tarball URLs follow the registry convention under the proxy (`http://127.0.0.1:6280/npm/<name>/-/<unscoped-name>-<version>.tgz`; lockfile behaviour re-checked on 2026-10-06 with the same client versions), so lockfile portability depends on the client. npm, Yarn 1, and Bun pin that URL, which differs from a public-registry lockfile only by the registry prefix; replacing one prefix with the other moves a lockfile in either direction. pnpm and Yarn 2+ recognise it as the configured registry's own path and record no URL at all, so their lockfiles are identical to ones made against the public registry and need no change. A `package-lock.json` that pins `https://registry.npmjs.org/` tarballs also installs through the proxy without edits, because npm's default `replace-registry-host` setting redirects those to the configured registry. Lockfiles written by earlier releases pin opaque `/artifacts/npm/` URLs, which the proxy keeps serving; regenerate them through the proxy to get portable ones. Yarn 2+ also caches registry metadata under its global folder (`~/.yarn/berry/metadata/npm`) keyed by the registry hostname alone and serves exact-version resolutions from that cache without contacting the registry; if the proxy shares a hostname with a registry Yarn used before, such as another local server on 127.0.0.1, remove that directory or set `globalFolder` before switching. `yarn audit`, `pnpm audit`, and `bun audit` post to audit endpoints the proxy does not serve, like `npm audit`. `NPM_CONFIG_REGISTRY` overrides the files for npm, pnpm, and Bun; `YARN_REGISTRY` for Yarn 1; `YARN_NPM_REGISTRY_SERVER` for Yarn 2+. The proxy keeps the `time` entries of eligible versions, so client-side age gates such as pnpm's `minimumReleaseAge` still have their input.

### pip

```sh
python -m pip install --index-url http://127.0.0.1:6280/pip/simple/ requests
```

Or set `PIP_INDEX_URL=http://127.0.0.1:6280/pip/simple/`. Use this as the sole index; an extra index is another resolution source. Modern JSON Simple API and HTML clients are supported, including hashes, `requires-python`, yanked flags, and PEP 658 core metadata. Policy applies to each individual uploaded file, including new wheels added to an older release. Files without upload times are hidden.

uv works against the same Simple API. For the pip-compatible interface:

```sh
uv pip install --index-url http://127.0.0.1:6280/pip/simple/ requests
```

For project workflows (`uv add`, `uv lock`, `uv sync`), make the proxy the default index in `pyproject.toml`:

```toml
[[tool.uv.index]]
name = "middles"
url = "http://127.0.0.1:6280/pip/simple/"
default = true
```

Keep `default = true` so the proxy replaces PyPI rather than becoming one more resolution source, and avoid extra `[[tool.uv.index]]` entries that resolve upstream directly. `UV_DEFAULT_INDEX=http://127.0.0.1:6280/pip/simple/` sets the same default for all uv commands (`UV_INDEX_URL` is its deprecated spelling). The per-file policy above applies unchanged; note that uv's local cache serves previously downloaded files without contacting the proxy, and existing `uv.lock` files pin the index URLs recorded at lock time, so regenerate lockfiles through the proxy.

### Composer 2

Merge this into `composer.json`:

```json
{
  "repositories": [
    {"type": "composer", "url": "http://127.0.0.1:6280/composer/"},
    {"packagist.org": false}
  ],
  "config": {"secure-http": false, "preferred-install": "dist"}
}
```

`secure-http: false` is only for the localhost example. Use HTTPS and retain Composer's secure HTTP default for a shared deployment. Disable the default Packagist repository as shown. Distribution archives and metapackages are supported. Source-only packages and mutable development branches are excluded. Source fallback and dist mirrors are removed from emitted metadata so a fresh resolution uses the proxy's archive endpoints.

**Composer has an initial waiting period.** Packagist's `time` is VCS-derived, not a trustworthy publication timestamp. A release must satisfy both its reported age and the time since this proxy first observed its version, time, source, and dist identity. Changing that identity starts a new waiting period. The first request for a package records its releases, even if all are blocked. Warm required packages by fetching `/composer/p2/vendor/package.json`, then wait the configured number of days. There is no automatic full-registry crawler. Persist and back up the SQLite database; losing it restarts these waiting periods. Setting `[composer] min_age_days = 0` explicitly disables this waiting period for local compatibility testing.

### RubyGems / Bundler

Use the proxy as the Gemfile's source:

```ruby
source "http://127.0.0.1:6280/rubygems/"
gem "rake"
```

Then run `bundle install`. Alternatively, `middles configure` sets a Bundler mirror for `https://rubygems.org` in `~/.bundle/config`, so Gemfiles keep their upstream source. Use HTTPS for shared deployments. Replace other RubyGems sources and regenerate affected lockfiles through the proxy; existing installations, cached gems, and direct Git/path sources can bypass it.

The adapter implements Bundler's dependency API plus conventional gemspec and `.gem` downloads. `/versions` intentionally returns 404 so Bundler uses the dependency API; no partial global compact index is published. Upstream compact `/info` metadata is fetched only for requested gems. Publication `created_at` is evaluated separately for each version/platform, and missing or invalid times fail closed. Blocked gemspecs and direct archive requests are denied again, including requests from lockfiles. Ruby and RubyGems requirements are read by Bundler from the eligible gemspec; the dependency API does not carry compact-index artifact checksums to the client.

Fresh installs, repeat installs, native-platform selection, blocked stale lockfiles, and warm-cache updates are verified with Bundler 2.4.22 on Ruby 2.6.10. Bundler 4.0.21's source retains the same fallback, but that runtime has not been verified locally. Standalone `gem install`, full-index mode, search, publishing, and private registry authentication are not claimed as supported.

RubyGems has no configured monthly-download evidence provider or install-hook inspection. Nonzero monthly thresholds and `install_hooks = "deny"`, including inherited values, fail configuration validation. If your global policy enables either restriction, explicitly opt RubyGems out to use this adapter:

```toml
[rubygems]
min_monthly_downloads = 0
advisories = "off"
advisory_deny_cvss = 7.0
advisory_waivers = []
install_hooks = "report"
```

`report` does not inspect gem contents or establish that installation is free of code execution; native extensions may run build code. There is currently no `/inspect/rubygems/` endpoint. The adapter never evaluates Ruby gemspecs or deserializes upstream Marshal objects itself. See the [implementation notes and remaining work](docs/plans/rubygems-support.md).

### Homebrew bottles

Enable the adapter explicitly:

```toml
[homebrew]
enabled = true
platforms = ["arm64_tahoe"]
age_basis = "oci_created" # Build-date heuristic; omit for strict local-first-seen age.
min_monthly_downloads = 0
install_hooks = "report"
```

For the tested Homebrew 7.0.6 client:

```sh
export HOMEBREW_ARTIFACT_DOMAIN=http://127.0.0.1:6280/homebrew
export HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK=1
brew install --force-bottle hello
```

By default, age starts when middles first verifies a platform's bottle evidence;
a fresh seven-day deployment blocks downloads, including dependencies, for seven
days. The opt-in `oci_created` basis uses the bottle's verified OCI build-date
annotation, so already-old bottles can pass immediately. Build time is not a
guaranteed publication time; with a positive age requirement, missing, malformed
and future dates are denied. Set `[homebrew] min_age_days = 0` to disable Homebrew
age checks entirely; verified bottle evidence is still required.
Run `python3 scripts/homebrew-warm.py http://127.0.0.1:6280 zstd` to observe a
formula's dependency closure without transferring bottles; retain the SQLite
ledger across restarts. Signed Homebrew API metadata stays upstream and unchanged.

The adapter serves only current stable official core bottles and their verified
OCI metadata. Direct blobs, ranges and HEAD requests receive the same policy.
Monthly-download thresholds and hook denial are unsupported and fail validation
when enabled, including inherited policies. Homebrew's portable Ruby bootstrap is
served as the `portable-ruby` core bottle Homebrew pins for each configured
platform's processor and operating system (`arm64_big_sur`, `big_sur`,
`arm64_linux` or `x86_64_linux`), with the same verification and age policy.
Source builds, casks, taps, HEAD installs and arbitrary downloads are excluded.
Environment variables alone do not enforce all installations: fully cached
bottles need no proxy request, and some excluded downloads go directly upstream.
Use managed
client configuration and egress for a stronger deployment guarantee. The
[guide](docs/homebrew/README.md) covers platform qualification, warming, backup,
diagnostics and opt-in smoke tests.

### Terraform providers

Enable the adapter, and allow the hosts that registries send archive downloads to:

```toml
[terraform]
enabled = true
min_monthly_downloads = 0
install_hooks = "report"
# Optional: unpack every verified download here in plugin cache layout.
plugin_cache_dir = "/var/lib/middles/terraform-plugins"

[upstream]
# Keep the existing hosts and add, for example:
artifact_hosts = ["releases.hashicorp.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"]
```

HashiCorp providers download from `releases.hashicorp.com`; most partner and community providers, and OpenTofu's registry, redirect GitHub release downloads to GitHub's asset hosts. Every redirect is checked against the allowlist.

`[terraform.registries]` maps provider source hostnames to their `providers.v1` base URLs. The default maps `registry.terraform.io` and `registry.opentofu.org`; setting the table replaces that default, and hosts it does not list return 404.

Point Terraform or OpenTofu at the proxy with a [network mirror](https://developer.hashicorp.com/terraform/cli/config/config-file#network_mirror) in the CLI configuration (`~/.terraformrc`, or `TF_CLI_CONFIG_FILE`); `middles configure --only terraform` writes it. Provider source addresses in your configuration stay unchanged:

```hcl
provider_installation {
  network_mirror {
    url = "https://middles.example.com/terraform/"
  }
}
```

**Terraform requires an `https:` network mirror URL**. Enable middles' own [HTTPS listener](#https-listener) and trust its local CA, or put TLS ingress in front of it as described under Deployment boundary.

The proxy serves `/terraform/{hostname}/{namespace}/{type}/index.json`, `/{version}.json` and the archives those documents reference. Each archive is listed with the registry's `zh:` SHA-256 checksum, which Terraform verifies after download; archives stream unchanged from the registry's download URL. Lock files keep working: the proxy never rewrites archives, so `zh:` checksums recorded against the registry still match.

Provider registries publish no publication time, so **age is measured from this proxy's first observation** of each version, like Composer. The first listing of a provider starts the waiting period for all of its versions; a fresh seven-day deployment blocks Terraform providers for seven days. The observed identity includes the version's protocols and platform list, and a change restarts its wait. Set `[terraform] min_age_days = 0` to disable the wait. Persist the SQLite database. Monthly download thresholds and hook denial are unavailable and fail validation when enabled, including inherited values. Terraform has no OSV ecosystem, so `advisories = "deny"` also fails validation and `report` has no effect.

The proxy relays the registry's checksum over HTTPS but does not verify the registry's GPG signature over its `SHA256SUMS` file, which Terraform checks when it installs from a registry directly. Through the mirror, the checksum is Terraform's only authentication of the archive.

#### Plugin cache directory

With `plugin_cache_dir` set, every complete download whose SHA-256 matches the registry's checksum is also unpacked into `HOSTNAME/NAMESPACE/TYPE/VERSION/OS_ARCH/`, the layout of Terraform's [plugin cache](https://developer.hashicorp.com/terraform/cli/config/config-file#provider-plugin-cache). Only providers that passed policy appear there. Use the directory as `plugin_cache_dir` or `TF_PLUGIN_CACHE_DIR` for runs on the same host or a shared volume, or as a [`filesystem_mirror`](https://developer.hashicorp.com/terraform/cli/config/config-file#filesystem_mirror) path, which also works without HTTPS:

```hcl
provider_installation {
  filesystem_mirror {
    path    = "/var/lib/middles/terraform-plugins"
    include = ["registry.terraform.io/*/*"]
  }
}
```

The proxy only writes to the directory; it does not serve archives from it, because a re-packed archive would not match lock files' `zh:` checksums. Range and HEAD requests, interrupted transfers and checksum mismatches leave it unchanged, and an existing platform directory is never replaced. Unpacking rejects symbolic links and paths outside the target, and `max_archive_mb` (default 2048) bounds both the archive and its unpacked size. Staging files start with `.middles-` and sit beside the version's platform directories until they are renamed into place. Files keep the permission bits recorded in the archive.

To fill it without a Terraform client, fetch an archive through the proxy:

```sh
curl -fsS http://127.0.0.1:6280/terraform/registry.terraform.io/hashicorp/random/3.6.0.json
curl -fsS -o /dev/null http://127.0.0.1:6280/terraform/registry.terraform.io/hashicorp/random/3.6.0/darwin_arm64/terraform-provider-random_3.6.0_darwin_arm64.zip
```

Checked on 2026-12-11 with Terraform 1.16.4 and the live `registry.terraform.io` (`hashicorp/random` 3.6.0, `darwin_arm64`): the archive matched the registry checksum, and Terraform installed it both from the directory as a `filesystem_mirror` and as `plugin_cache_dir` (with a registry lock file, it reported "Using hashicorp/random v3.6.0 from the shared cache directory"). Without a lock file entry, Terraform 1.4 and later download again rather than trust a plugin cache. Through the [HTTPS listener](#https-listener) as a `network_mirror`, Terraform 1.16.4 reported "Installed hashicorp/random v3.6.0 (verified checksum)", and middles unpacked the archive into `plugin_cache_dir`. A lock file written through the mirror records only the installing platform's `h1:` hash; run `terraform providers lock -platform=...` for others.

### HTTPS listener

Clients that refuse plain HTTP, such as Terraform's network mirror, can use a second listener that serves the same routes over TLS:

```toml
[tls]
enabled = true
listen = "127.0.0.1:6281"
public_url = "https://127.0.0.1:6281"
dir = "data/tls"                               # managed local CA
hostnames = ["localhost", "127.0.0.1", "::1"]  # names the certificate covers
```

```sh
middles --config middles.toml tls init      # create the CA (the server also does this on first start)
middles --config middles.toml tls install --dry-run
middles --config middles.toml tls install   # add it to the system trust store
middles --config middles.toml configure --only terraform
```

middles keeps a local certificate authority in `tls.dir` (`ca.pem`, and `ca-key.pem` with mode 0600 in a 0700 directory). At start-up, and daily after that, it issues a 30-day ECDSA server certificate for `hostnames` from that CA in memory; only the CA needs trusting, once. **The CA carries critical name constraints limited to `hostnames`**, so its key cannot vouch for any other site: macOS and OpenSSL reject a certificate for another name signed with it, and the start-up check refuses `hostnames` the CA does not cover. After changing `hostnames`, run `middles tls init --force` and install the new CA again, then remove the old one from the trust store by hand, since `uninstall` only knows the current CA. `tls.public_url`'s host must be among `hostnames`. Keep `tls.dir` private and back it up with the database if clients should keep trusting it.

`tls install` runs, through `sudo` unless already root:

| System | Commands |
| --- | --- |
| macOS | `security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.pem` |
| Fedora, RHEL | copy to `/etc/pki/ca-trust/source/anchors/middles-local-ca.crt`, `update-ca-trust extract` |
| Arch | copy to `/etc/ca-certificates/trust-source/anchors/`, `trust extract-compat` |
| openSUSE | copy to `/usr/share/pki/trust/anchors/`, `update-ca-certificates` |
| Debian, Ubuntu, Alpine | copy to `/usr/local/share/ca-certificates/`, `update-ca-certificates` |

`tls uninstall` reverses them (on macOS, `remove-trusted-cert` and `delete-certificate` by the CA's unique common name). `--dry-run` prints the commands with the CA's SHA-256 fingerprint. Terraform, OpenTofu and other Go programs, curl and most system tools read these stores; Node.js, Java and Firefox keep their own and need `NODE_EXTRA_CA_CERTS`, `keytool` or the browser settings instead.

To use your own certificate, set `tls.cert` (PEM chain) and `tls.key`; middles then neither creates nor installs a CA, and reloads the files only on restart. Absolute URLs in proxied metadata (npm tarballs, Composer dists) keep using `public_url`, so clients of other ecosystems may stay on plain HTTP; Terraform's mirror documents use relative URLs and stay on the HTTPS listener.

Checked on 2026-12-11 on macOS: `security verify-cert` and OpenSSL accept the issued certificates and reject one for another name signed with the CA. `tls install` added the CA to the System keychain, Terraform 1.16.4 then installed a provider through the listener, and `tls uninstall` removed the certificate and its trust setting. The Linux trust-store commands have not been run on a Linux host.

## Policies

```toml
[policy]
min_age_days = 7
min_monthly_downloads = 0

[npm]
min_monthly_downloads = 1000

[pip]
min_age_days = 14
min_monthly_downloads = 500

[composer]
min_age_days = 7
```

Unspecified ecosystem values inherit the global policy. A day is exactly 86,400 seconds, measured in UTC; the age boundary is inclusive. Missing, invalid, and future timestamps fail closed, including when the configured age is zero. Download count zero disables statistics lookups entirely. Package names and paths are validated before contacting upstreams.

| Ecosystem | Age evidence | Optional download evidence |
| --- | --- | --- |
| npm | Registry publication time for the version | npm's last 30 available days, all versions combined |
| pip | Simple API upload time for each file | PyPI Stats `last_month`, package-wide |
| Composer | Reported time plus durable local first observation | Packagist `monthly`, package-wide |
| RubyGems | Compact info publication `created_at`, per version/platform | Unavailable; effective threshold must be zero |
| Homebrew | Durable local observation of signed formula definition and verified per-platform bottle graph | Unavailable; effective threshold must be zero |
| Terraform | Durable local first observation of each provider version | Unavailable; effective threshold must be zero |

Monthly windows follow each provider's semantics; they are not a single synchronized measurement. Counts are popularity signals, not unique users, evidence of safety, or downloads of the selected version. Missing statistics, malformed responses, rate limits, and upstream failures deny access when a threshold is enabled. The service does not substitute a fabricated zero or serve expired data on failure.

### Published advisories

`advisories = "report"` queries [OSV](https://osv.dev) for an exact package version and exposes findings at `GET /inspect/advisories/{ecosystem}/{package}?version=...`. `advisories = "deny"` hides affected releases during npm, pip, Composer and RubyGems resolution and blocks artifact access for those ecosystems. `off` is the default and makes no install-path advisory requests. Global values can be overridden per ecosystem. Homebrew cannot use `deny`; explicitly override a global denial for it.

```toml
[npm]
advisories = "deny"
advisory_deny_cvss = 7.0
advisory_waivers = ["GHSA-xxxx-xxxx-xxxx"]
```

The threshold is inclusive. middles computes the highest CVSS v2, v3, or v4 base score reported by OSV; qualitative `low`, `moderate`, `high`, and `critical` ratings use their band's upper bound. Unscored or unparseable advisories fail closed in `deny` mode. Published malicious-package records deny regardless of threshold. Withdrawn records are ignored. Waivers match an advisory ID or alias, including CVE IDs. Review waivers carefully: they apply across packages.

**Operational effect:** newly published advisories can make previously installable versions fail without any package or configuration change. OSV responses are cached for `cache.stats_ttl_secs` (24 hours by default), so new, fixed, or withdrawn records can take that long to affect requests. Provider failures, rate limits, and malformed responses return an upstream error when checking is enabled. Cached evidence is re-evaluated after a policy change and survives restart.

Resolution filtering uses batches of exact-version OSV queries, then fetches full records for unique advisory IDs. This avoids local interpretation of registry version ranges; [measurements and query choice](docs/benchmarks/osv-resolution.md) cover large packages. An OSV error while filtering denies the listing rather than exposing unchecked versions. Composer metapackages have no archive request, but are hidden from resolution metadata when affected. RubyGems platform builds are checked by package name and version because OSV does not distinguish their platform variants. Advisory inspection evaluates only this policy and confers no artifact access. It uses published metadata and does not scan archives, detect unpublished vulnerabilities, or classify malware beyond published records. A clean report is absence of published evidence, not a safety guarantee. Client caches, direct sources, and existing lockfile URLs outside this proxy bypass the check.

For an opt-in check against live OSV data, build the binary and run `python3 scripts/osv-smoke.py`. It starts an isolated `report` instance and inspects historical versions in all four language ecosystems without downloading artifacts.

#### Offline advisory mirror

Set `advisory_source = "local"` at the top level and run `middles --config middles.toml osv-sync` from an operator job. The command uses `cache.path` from that configuration and downloads OSV's per-ecosystem ZIP exports for npm, PyPI, Packagist and RubyGems by default. Add `--ecosystems npm PyPI Packagist RubyGems Debian Ubuntu` when APT uses a Debian or Ubuntu release. You can override the path with `--database`. The command stages and validates records in a separate SQLite file, then replaces the selected ecosystems in one transaction. It does not crawl package registries or run in the server background. Schedule it within `advisory_max_staleness_secs` (default seven days).

`GET /inspect/advisories/status` exposes each import time, source, record count and staleness. A missing or stale import returns 502 for an enabled advisory check. The mirror uses OSV's enumerated `affected.versions` and evaluates Debian/Ubuntu `ECOSYSTEM` ranges with Debian package version ordering. If a language-ecosystem record has no enumerated versions, or a Debian/Ubuntu range cannot be evaluated, the mirror conservatively treats the advisory as possibly applying. Inspection marks these findings with `match_uncertain: true`. This can block a fixed version until the record supplies usable version evidence or an operator waives it. Use the online source where that tradeoff is unacceptable.

#### APT advisories

APT advisory checking is available only at `.deb` authorization; signed indexes remain byte-for-byte unchanged. Each enabled `[[apt.repos]]` needs an explicit `osv_ecosystem`, such as `Debian:12` or `Ubuntu:24.04:LTS`. middles reads the source package and source version from the signed Packages entry (falling back to the binary name and version when `Source` is absent). Every configured repository that lists the archive is checked; a conflicting source identity denies access. `GET /apt/{repo}/check/{archive-path}` includes advisory reports alongside the age diagnostic. Homebrew advisory denial remains unsupported.

## Local download statistics

`GET /stats` reports packages downloaded through this middles instance, with
totals, per-ecosystem counts, and a paginated list of releases ordered by their
most recent transfer:

```sh
curl 'http://127.0.0.1:6280/stats'
curl 'http://127.0.0.1:6280/stats?ecosystem=npm&package=esbuild'
curl 'http://127.0.0.1:6280/stats?limit=50&offset=50'
```

`GET /ui` renders the same report as a dashboard: totals, per-ecosystem
charts, and the paginated release list, with the same `ecosystem` and
`package` filters. The page is embedded in the binary and loads no external
assets; it only calls the relative `stats` endpoint, so it works behind a
stripping reverse-proxy prefix.

Each release includes `ecosystem`, `package`, `release`, `full_downloads`,
`range_transfers`, `bytes`, `first_download`, and `last_download`. Totals also
include distinct `packages` and `releases`; the same package name in two
ecosystems counts separately. For RubyGems, `release` includes the platform suffix for non-`ruby` gems. For Homebrew, `release` includes the version, rebuild, platform and a hash binding the child manifest, content and formula definition. For Terraform, `package` is the provider address including its hostname, and `release` is `VERSION_OS_ARCH`. For npm and Composer, `release` is the version;
for Python it is the exact wheel or source filename. Timestamps are Unix seconds
in UTC, and first/last timestamps are null when no transfers have been recorded.
The optional `ecosystem` and exact `package` filters apply to the entire report;
`limit` (default 100, maximum 1000) and `offset` only paginate the release list.
Scoped npm names can be supplied with `curl --get --data-urlencode 'package=@scope/name'`.

These are **observed archive transfers, not confirmed installations**. A full
download counts a completed HTTP 200 body; a completed HTTP 206 body counts only
as a range transfer. Bytes include both kinds of completed transfers. Metadata
lookups (including Python core metadata), HEAD requests, policy denials, upstream
errors, and streams interrupted before completion do not count. Completion means
the proxy read the full body for its response stream, not that the
client acknowledged or installed it. Retries count again; client cache hits,
Composer metapackages, and downloads bypassing middles are invisible. No client
identities, IP addresses, or project names are collected.

Collection starts with this feature; previous downloads cannot be reconstructed
from the metadata cache. Aggregates persist in the existing SQLite database across
restarts and response-cache eviction, with one row per observed package/release.
They have no automatic expiry and are outside `cache.disk_mb`. Failed statistics
writes log a warning without failing the archive transfer. This endpoint uses
`Cache-Control: no-store` and the same access boundary as the registry endpoints;
protect shared deployments with authenticated ingress. Local transfer counts are
independent of the upstream monthly popularity counts used by policy.

## Install-hook inspection

Use the read-only inspection endpoint to see script definitions and execution signals available in cached registry metadata. It does not download archives or execute package code. An exact version is required for npm/Composer; Python inspection selects an exact filename because wheels and source distributions have different behavior:

```sh
curl 'http://127.0.0.1:6280/inspect/npm/esbuild?version=0.25.0'
curl 'http://127.0.0.1:6280/inspect/npm/@scope/package?version=1.0.0'
curl 'http://127.0.0.1:6280/inspect/composer/vendor/package?version=1.0.0'
curl 'http://127.0.0.1:6280/inspect/pip/six?filename=six-1.17.0.tar.gz'
```

Reports include the original `scripts` object when available, hook findings with execution context, `dependency_execution`, and explicit inspection limitations. Custom script definitions are retained so references such as `npm run build` or Composer's `@build` can be reviewed. No commands are resolved or executed. `status: not_reported` is not a safety verdict; `scripts: null` means definitions were not supplied by this metadata. Inspection remains available for blocked packages, evaluates only the hook policy, and confers no artifact access (`other_policies_evaluated: false`).

```toml
[policy]
install_hooks = "report" # default: no hook-based blocking

[npm]
install_hooks = "deny"

[composer]
install_hooks = "deny"

[pip]
install_hooks = "deny"
```

Each ecosystem inherits the global setting unless overridden. In `report` mode, use the endpoint to inspect; there is no per-request script logging. In `deny` mode:

| Ecosystem | Inspection | Rejected as dependencies |
| --- | --- | --- |
| npm | `preinstall`, `install`, `postinstall`; contextual `prepare`, `preprepare`, `postprepare`, `prepublish`; `hasInstallScript` and `gypfile` indicators | Reported dependency install scripts or native-build indicators, including malformed hook metadata. Contextual hooks alone are reported but not rejected. |
| Composer | Available script definitions, plugin/installer package type and plugin class | `composer-plugin` and legacy `composer-installer` packages. Ordinary dependency `scripts` alone do not cause rejection because Composer only executes root-project scripts. |
| pip | Wheel versus source-distribution classification | All non-wheel files, conservatively preventing source builds through this index. This does not claim that a particular source archive contains a postinstall script. |

Blocked releases/files are removed from resolution metadata and rejected again at artifact access, including conventional npm tarball paths and Python `.metadata` requests. Reports reuse the existing raw metadata cache; changing policy takes effect after restart without clearing the cache.

**Coverage limits:** npm registry metadata can differ from the archive's `package.json`, and implicit `binding.gyp` hooks can be unreported. Packagist p2 metadata may omit script definitions, and the proxy cannot see your root `composer.json`. PyPI's Simple API does not expose `pyproject.toml`, `setup.py`, or build-backend definitions. Wheel contents, `.pth` files, plugin code, referenced script bodies, and runtime behavior are not analyzed. This is fast metadata inspection with optional rejection of reported execution signals, not archive verification, malware classification, or a guarantee of no code execution. Retain client-side script/plugin controls where needed.

Execution semantics: [npm lifecycle scripts](https://docs.npmjs.com/cli/v11/using-npm/scripts/), [Composer root-only scripts](https://getcomposer.org/doc/articles/scripts.md), [Composer plugins](https://getcomposer.org/doc/articles/plugins.md), and [pip build-system hooks](https://pip.pypa.io/en/stable/reference/build-system/).

## Cache and performance

- Hot JSON and RubyGems text metadata share a configurable approximate weight budget: 64 MiB by default, split 75% metadata / 25% statistics. Enabling Homebrew changes that split to 50% parsed metadata, 25% raw OCI metadata, and 25% statistics. Accounting estimates parsed JSON at four times its encoded size; this is not a hard process RSS limit.
- SQLite uses WAL, prepared ledger statements, indexed expiry/eviction, and a small page cache. Blocking database work runs outside the async workers. A 512 MiB default response budget includes payloads and estimated entry overhead; deleted pages are reused. The physical database, indexes, WAL, and Composer safety ledger can exceed this budget.
- Concurrent misses for the same upstream URL share one fetch. Defaults: metadata freshness 5 minutes, statistics freshness 24 hours. Disk hits keep their original expiry. Policy is recalculated on every request, so releases age into eligibility without waiting for metadata refresh.
- Successful index metadata responses persist across restarts. Errors are cached in memory for 30 seconds to reduce repeated failed requests. HTTP 404 remains 404; policy denial is 403; unverifiable/upstream failures are 502. An all-filtered pip/Composer/RubyGems listing is empty, allowing clients to report no matching version.
- Upstream concurrency defaults to 32, applied as separate permit pools for metadata fetches and archive streams so slow archive clients cannot starve resolution. Archive streams retain their permit until completion/disconnect and forward range requests. RubyGems dependency requests fetch per-gem info concurrently within the metadata pool. Metadata responses are bounded at 32 MiB after decompression. Archives use read-idle timeouts and preserve upstream bytes.
- No background polling, archive cache, Redis, or mandatory statistics traffic. This is an initial implementation, not a published throughput benchmark.

A five-minute metadata cache also means upstream deletions or changed metadata can take that long to be noticed. Set a shorter TTL when needed. Policy-bearing responses use `Cache-Control: no-store`; package managers can still maintain their own installed-package and artifact caches.

## Deployment boundary

This is an explicit registry proxy, not an intercepting network firewall. Existing lockfiles with direct upstream URLs, client artifact caches, direct URL/VCS dependencies, other repositories, and Composer plugins can bypass it. For organization-wide enforcement, route package access through this service, regenerate affected lockfiles through it, control alternate sources, and enforce network egress separately. Client credentials are not forwarded upstream.

It binds to loopback by default and has no built-in user authentication. Put shared installations behind authenticated HTTPS ingress. Archive destinations and every redirect must match an exact host in `upstream.artifact_hosts`; arbitrary user-provided URLs are never accepted as fetch targets. Keep that allowlist limited to trusted public archive hosts. HTTPS is required upstream unless `allow_http = true` is explicitly set for local mocks. Custom registry base URLs are trusted operator configuration. No automatic discovery of arbitrary hosts or forwarding of upstream notification hooks is performed.

## Development

Run `just bump-version` to increment the patch version in `Cargo.toml` and
`Cargo.lock`, or `just bump-version 0.3.0` to set an explicit version. Review
the changes before tagging a release. After the tag is published, update
`rezen/homebrew-tap` with its `scripts/update-homebrew-formula.sh` script. The
formula checksum cannot be computed before the tag exists.

With `just` installed, run `just` to list recipes:

```sh
just build                      # Development binary
just release                    # Optimized binary
just bump-version               # Increment patch version in Cargo files
just check                      # Check compilation
just fmt                        # Format sources
just ci                         # Formatting, Clippy, tests, and config validation
just test --test proxy          # Run one test target
just run --config middles.toml   # Start with a configuration file
just config-check middles.toml  # Validate without starting
just smoke                      # Opt-in live registry/client checks
```

`just docs` generates API documentation; `just clean` removes build artifacts while preserving the proxy cache. Cargo can also be used directly:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

For an opt-in live compatibility check, build the binary and run `python3 scripts/smoke.py` with npm, pip, and Composer installed. Yarn, pnpm, and Bun are exercised when found on `PATH` or named with `MIDDLES_SMOKE_YARN`, `MIDDLES_SMOKE_PNPM`, or `MIDDLES_SMOKE_BUN` (for example `MIDDLES_SMOKE_YARN="corepack yarn@4.10.3"`); each lockfile must pin the proxy's conventional tarball URLs, or omit them where the client recognises the configured registry (pnpm, Yarn 2+). It installs/downloads small public packages into a temporary directory with scripts/plugins disabled and isolated caches. It explicitly sets Composer's age to zero to test fresh-cache installation; deterministic tests separately verify its waiting period.

Run `just ruby-smoke` for local-only RubyGems/Bundler compatibility checks with inert generated gems and isolated caches. Requires Ruby, RubyGems, Bundler, and Python 3. Set `BUNDLE_COMMAND` to select a Bundler executable. Set `MIDDLES_SMOKE_RUBYGEMS=1` when running the multi-registry live smoke test to include a public Ruby gem.

Tests use local HTTP fixtures and temporary SQLite databases. They cover age boundaries, missing timestamps, npm tag fallback and scoped packages, blocked direct archives, Python per-file filtering and core metadata, Composer delta expansion and durable first observation, download thresholds, restart behavior, concurrent cache misses, expiry, eviction, range requests, and redirect allowlisting.

Registry-specific parsing, filtering, URL rewriting, and artifact lookup live in `src/registry/`. Shared policy, caching, downloads checks, and streaming live outside the adapters. RubyGems uses a request-driven dependency adapter; its global compact index and legacy full indexes are deliberately unsupported.

The isolated [stats write benchmark](benchmarks/stats/README.md) compares SQLite,
redb, and Fjall with atomic counters and recent-download indexes. Run it with
`just bench-stats --help`; see the [measured results](docs/benchmarks/stats-write-benchmark.md)
for throughput, latency, durability settings, and workload limitations.

## Protocol references

- [npm package metadata](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md) and [download counts](https://github.com/npm/registry/blob/main/docs/download-counts.md)
- [Python Simple repository API](https://packaging.python.org/en/latest/specifications/simple-repository-api/) and [PyPI Stats API](https://pypistats.org/api/)
- [Terraform provider registry protocol](https://developer.hashicorp.com/terraform/internals/provider-registry-protocol) and [provider network mirror protocol](https://developer.hashicorp.com/terraform/internals/provider-network-mirror-protocol)
- [Composer repository protocol](https://getcomposer.org/doc/05-repositories.md), [Composer schema](https://getcomposer.org/doc/04-schema.md), and [Packagist statistics](https://packagist.org/apidoc)

RubyGems references: [compact index metadata](https://guides.rubygems.org/rubygems-org-compact-index-api/), [publication and download APIs](https://guides.rubygems.org/rubygems-org-api/), and [native extensions](https://guides.rubygems.org/specification-reference/#extensions).

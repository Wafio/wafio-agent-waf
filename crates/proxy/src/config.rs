//! Runtime configuration the binary fills from a WAF bundle, and the route build.
//!
//! The binary decodes the bundle, builds one [`AppAnalysisSetup`] per app (rules JSON →
//! `AnalyzeConfig`, stores carried over from the app's previous executor, custom rules,
//! challenge) and hands the apps to [`crate::Proxy::apply`] as [`AppSpec`]s. Everything that
//! needs Pingora or the FastCGI pool (upstream parsing, timeouts, pools) is built here.

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::siem::SiemEventSender;
use wafio_agent_io::fair_slots::FairSlots;
use wafio_agent_io::fastcgi_client::{
    FastCgiConnectionPool, FastCgiDeadlines, parse_upstream_spec,
};
use wafio_agent_io::ip_jail::JailTracker;
use wafio_agent_io::ws_config::{WsAppPolicy, parse_ws_app_policy};
use wafio_agent_pages::challenge::ChallengeSettings;
use wafio_agent_pages::good_bots::GoodBots;
use wafio_application::AnalyzeConfig;
use wafio_application::deps::engine::BotProtectionConfig;
use wafio_domain::text_helpers::quote;
use wafio_domain::{
    ProxyConfig, is_unlimited, parse_maintenance, parse_proxy_config, path_upstreams_fault,
    strip_path_prefix_fault, timeout_or_default_ms,
};

use crate::cache::{AppCache, CacheSpec, RouteCache, Settings};
use crate::cert_store::BookChange;
use crate::maintenance::MaintenanceRoute;
use crate::redirect::{MainHost, below_prefix};
use crate::signed_in::SessionNames;
use crate::static_files::{StaticFolder, StaticSpec};

/// What one app's requests are analysed with. Immutable once applied; a bundle replaces it as
/// a whole.
#[derive(Default)]
pub struct AppAnalysisSetup {
    /// The analysis config, `cache_base_semantic_config` already called.
    pub analyze: AnalyzeConfig,
    /// What the regex conditions of the rules in `analyze` read, counted by the first request.
    pub regex_reads: std::sync::OnceLock<wafio_engine_rules::RegexReads>,
    /// The challenge settings; `None` = no challenge configured. Prepared
    /// (`finalize_challenge_settings`); the app's falls back to the project's when the app has none
    /// enabled.
    pub challenge: Option<ChallengeSettings>,
    /// The good bots of the app's rules, with the published addresses of the bundle the rules
    /// came in.
    pub good_bots: GoodBots,
    /// The bot protection lists as the customer wrote them, without the built-in entries.
    pub own_bot_lists: Option<BotProtectionConfig>,
    /// The IP jail (`--jail-threshold` …); `None` = L7→XDP jail off.
    pub jail: Option<Arc<JailTracker>>,
    /// The verdicts a webhook receives (`siem.enabled` with a `webhook_url`); `None` = no SIEM.
    pub siem: Option<Arc<dyn SiemEventSender>>,
}

/// One bundle app (the fields the route build reads) plus its executor.
pub struct AppSpec {
    pub app_id: String,
    pub listen_host: String,
    /// 0 = no listener: such an app belongs to a legacy single listener, which `wafio-waf-agent`
    /// never serves; it is accepted and ignored.
    pub listen_port: u16,
    /// `upstream_url`: `http(s)://…`, `unix:/path`, `http://unix:/path:`, `fcgi:…`.
    pub upstream: String,
    /// "block" | "monitor"; anything else is "block".
    pub mode: String,
    /// `proxy_config` JSON as in the bundle; empty = defaults.
    pub proxy_config: Vec<u8>,
    /// The app's own `rules_json` (only its `websocket` block is read here).
    pub rules_json: Vec<u8>,
    pub fcgi_doc_root: String,
    pub fcgi_index: String,
    /// Keep FastCGI connections open between requests (nginx `fastcgi_keep_conn`); off closes
    /// each one after its reply. Read only for an `fcgi:` upstream.
    pub fcgi_keep_conn: bool,
    /// The `maintenance` object of the bundle app; empty = none.
    pub maintenance: Vec<u8>,
    pub analysis: Arc<AppAnalysisSetup>,
    /// The agent serves the app over HTTPS itself (its bundle entry has a `tls` object) and opens
    /// no listener at the bundle's address for it; `None` = only the bundle listener, as before.
    pub tls: Option<TlsSite>,
    /// Compression of the answers the upstream sends whole; `None` = off.
    pub compression: Option<CompressionSpec>,
    /// Files of a folder that the app answers itself; `None` = none.
    pub static_files: Option<StaticSpec>,
    /// The response cache, checked; `None` = off.
    pub cache: Option<CacheSpec>,
    /// Names of the cookies that mark a visitor as signed in, besides the ones the agent knows
    /// (the cache's own `session_cookies` count too). They decide what is compressed and what is
    /// kept.
    pub session_cookies: Vec<String>,
}

/// The compression settings of one app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompressionSpec {
    /// Answers shorter than this go as they are. At most [`MAX_MIN_COMPRESS_BYTES`].
    pub min_bytes: usize,
}

/// The largest `CompressionSpec::min_bytes`: 1 MiB.
pub const MAX_MIN_COMPRESS_BYTES: usize = 1 << 20;

/// One app's HTTPS settings, from the bundle entry of the app.
#[derive(Clone)]
pub struct TlsSite {
    /// `host:port` of the TLS listener (an IPv6 host in brackets); apps naming the same address
    /// share it.
    pub listen: String,
    /// The host names the app answers for: lower case, no port, no trailing dot. SNI and `Host`
    /// are matched against them.
    pub hosts: Vec<String>,
    /// What this apply does to the certificate the book serves for the app: replaces it, leaves
    /// it (the one served before, or nothing), or removes it.
    pub certificate: BookChange,
    /// `host:port` of a plain listener that redirects these hosts to HTTPS once the app has a real
    /// certificate and answers HTTP-01 validations; `None` = no such listener.
    pub redirect_listen: Option<String>,
    /// The main host name: one of `hosts`, lower case. A request under another of the hosts is
    /// redirected to it, on both listeners. `None` = no redirect.
    pub canonical_host: Option<String>,
}

/// Prints no certificate: the entry holds a private key.
impl fmt::Debug for TlsSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsSite")
            .field("listen", &self.listen)
            .field("hosts", &self.hosts)
            .field("redirect_listen", &self.redirect_listen)
            .field("canonical_host", &self.canonical_host)
            .finish_non_exhaustive()
    }
}

/// What answers the requests of a route, or of one path of it.
pub(crate) struct Backend {
    /// The address as configured, without userinfo, for the log.
    pub upstream: String,
    pub target: Target,
    /// The start of the public path that is not sent on: `strip_path_prefix` for the app's own
    /// upstream, the path itself for a path that is taken off. Empty = nothing is taken off.
    pub strip: String,
}

pub(crate) enum Target {
    Http(Arc<HttpTarget>),
    Fcgi(Arc<FastCgiConnectionPool>),
}

pub(crate) struct HttpTarget {
    /// "http" | "https".
    pub scheme: &'static str,
    /// "host:port" ("localhost" for a unix socket).
    pub host: String,
    /// `Some(path)` for a unix-socket upstream.
    pub unix: Option<String>,
    /// The connection cap (`max_conns`), for this backend alone: one that hangs does not take the
    /// connections of another.
    pub slots: Arc<FairSlots>,
    /// Resolved per dial with a one-minute DNS cache.
    dns: Mutex<Option<(Instant, SocketAddr)>>,
}

const DNS_CACHE: Duration = Duration::from_secs(60);

impl HttpTarget {
    pub async fn resolve(&self) -> std::io::Result<SocketAddr> {
        if let Some((at, a)) = *self.dns.lock().unwrap_or_else(|e| e.into_inner())
            && at.elapsed() < DNS_CACHE
        {
            return Ok(a);
        }
        let a = tokio::net::lookup_host(self.host.as_str())
            .await?
            .next()
            .ok_or_else(|| std::io::Error::other("no address"))?;
        *self.dns.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), a));
        Ok(a)
    }
}

/// A built route: the app's upstream, limits and analysis setup.
pub struct Route {
    pub(crate) app_id: String,
    pub(crate) mode: String,
    pub(crate) proxy_config: ProxyConfig,
    pub(crate) ws: WsAppPolicy,
    /// `Some` while maintenance mode is on for the app, with its pages built.
    pub(crate) maintenance: Option<MaintenanceRoute>,
    pub(crate) analysis: Arc<AppAnalysisSetup>,
    /// The agent is the edge for this app (it terminates TLS): fingerprint headers count only
    /// from a trusted proxy.
    pub(crate) edge: bool,
    /// Where the other host names of the app are sent; `None` = nowhere.
    pub(crate) main_host: Option<MainHost>,
    pub(crate) compression: Option<CompressionSpec>,
    /// The folder that answers `GET` and `HEAD` after the verdict, if the app has one.
    pub(crate) static_files: Option<Arc<StaticFolder>>,
    /// The response cache of the app; `Proxy::apply` binds its store.
    pub(crate) cache: Option<RouteCache>,
    /// The cookie names the app says are sessions.
    pub(crate) session: SessionNames,
    /// The app's own upstream.
    pub(crate) main: Backend,
    /// The paths another backend answers, the longest first.
    pub(crate) paths: Vec<(String, Backend)>,
    /// `timeouts.upstream_ms` resolved (default 30 s); ignored when `upstream_unlimited`.
    pub(crate) upstream_timeout: Duration,
    pub(crate) upstream_unlimited: bool,
    /// `timeouts.connect_ms` (default 3 s when unset or unlimited).
    pub(crate) connect_deadline: Duration,
    /// How long a request waits for a free connection of its backend.
    pub(crate) connection_wait: Duration,
    /// How long an idle upstream connection is kept.
    pub(crate) idle_connection_timeout: Duration,
}

impl Route {
    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// The settings and store of the cache when it is on and has a store to keep copies in.
    pub(crate) fn cache_active(&self) -> Option<(&Settings, &Arc<AppCache>)> {
        let cache = self.cache.as_ref()?;
        Some((&cache.settings, cache.app.as_ref()?))
    }

    /// Whether the route sends the app's other host names to a main host or takes a path prefix
    /// off what the upstream sees.
    pub fn redirects(&self) -> bool {
        self.main_host.is_some() || !self.proxy_config.strip_path_prefix.is_empty()
    }

    /// The backend that has `path` for itself, `None` when the app's own upstream answers it.
    /// `path` is the one the pipeline inspects: decoded, dot segments resolved.
    pub(crate) fn path_backend(&self, path: &[u8]) -> Option<&Backend> {
        self.paths
            .iter()
            .find(|(prefix, _)| below_prefix(prefix.as_bytes(), path).is_some())
            .map(|(_, backend)| backend)
    }

    /// What answers `path`.
    pub(crate) fn backend(&self, path: &[u8]) -> &Backend {
        self.path_backend(path).unwrap_or(&self.main)
    }

    /// The FastCGI pools of the route.
    pub(crate) fn fcgi_pools(&self) -> impl Iterator<Item = &Arc<FastCgiConnectionPool>> {
        std::iter::once(&self.main)
            .chain(self.paths.iter().map(|(_, backend)| backend))
            .filter_map(|backend| match &backend.target {
                Target::Fcgi(pool) => Some(pool),
                Target::Http(_) => None,
            })
    }

    /// The inbound header buffer size, never below 16 KiB.
    pub(crate) fn header_buffer_size(&self) -> usize {
        (self.proxy_config.read_buffer_bytes.max(16 * 1024)) as usize
    }
}

/// The idle connection timeout: 3 s when unset.
pub fn resolve_idle_timeout(ms: i64) -> Duration {
    Duration::from_millis(if ms <= 0 { 3000 } else { ms as u64 })
}

/// The socket path of a unix-socket upstream (`unix:/path` or `http://unix:/path:`), if it is one.
pub fn unix_socket_path_of_upstream(upstream: &str) -> Option<String> {
    if let Some(p) = upstream.strip_prefix("unix:") {
        let p = p.trim_end_matches(':');
        if !p.is_empty() {
            return Some(p.to_string());
        }
    }
    for prefix in ["http://unix:", "https://unix:"] {
        if let Some(p) = upstream.strip_prefix(prefix) {
            let p = p.trim_end_matches([':', '/']);
            if !p.is_empty() {
                return Some(p.to_string());
            }
        }
    }
    None
}

/// `upstream` as log lines and errors show it: without the userinfo of its URL. A unix socket path stays whole.
fn upstream_label(upstream: &str) -> String {
    if unix_socket_path_of_upstream(upstream).is_some() || upstream.starts_with("fcgi:unix:") {
        return upstream.to_string();
    }
    wafio_bytetext::url::without_userinfo(upstream).into_owned()
}

/// The scheme and host of an `http(s)://` upstream (the default port added).
fn parse_http_upstream(app_id: &str, upstream: &str) -> Result<(&'static str, String), String> {
    let u = wafio_agent_io::url_parse::parse(upstream.as_bytes()).map_err(|e| {
        format!(
            "app {}: parse upstream {}: {e}",
            quote(app_id.as_bytes()),
            quote(upstream.as_bytes())
        )
    })?;
    let scheme = match u.scheme.as_slice() {
        b"http" => "http",
        b"https" => "https",
        s => {
            return Err(format!(
                "app {}: upstream scheme must be http or https (or unix:/path), got {}",
                quote(app_id.as_bytes()),
                quote(s)
            ));
        }
    };
    let mut host = String::from_utf8_lossy(&u.host).into_owned();
    if !host.contains(':') || host.ends_with(']') {
        host.push_str(if scheme == "https" { ":443" } else { ":80" });
    }
    Ok((scheme, host))
}

/// Validates the upstream and builds its client (HTTP target or FastCGI pool).
pub fn build_route(app: &AppSpec) -> Result<Route, String> {
    let upstream = app.upstream.trim();
    if upstream.is_empty() {
        return Err(format!(
            "app {}: empty upstream",
            quote(app.app_id.as_bytes())
        ));
    }
    let mode = match app.mode.trim().to_lowercase().as_str() {
        "monitor" => "monitor",
        _ => "block",
    };
    let pxy = parse_proxy_config(&app.proxy_config).map_err(|e| {
        format!(
            "app {}: proxy_config: {}",
            quote(app.app_id.as_bytes()),
            e.0
        )
    })?;
    if let Some(why) = strip_path_prefix_fault(&pxy.strip_path_prefix) {
        return Err(format!(
            "app {}: strip_path_prefix {why}",
            quote(app.app_id.as_bytes())
        ));
    }
    if let Some(why) = path_upstreams_fault(&pxy.path_upstreams) {
        return Err(format!("app {}: {why}", quote(app.app_id.as_bytes())));
    }
    if app
        .compression
        .is_some_and(|c| c.min_bytes > MAX_MIN_COMPRESS_BYTES)
    {
        return Err(format!(
            "app {}: compression min_bytes must be at most {MAX_MIN_COMPRESS_BYTES}",
            quote(app.app_id.as_bytes())
        ));
    }
    let main_host = match &app.tls {
        Some(site) => {
            let port = site
                .listen
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse().ok());
            // `Proxy::apply` refuses a listen address without a port; the route is built before it.
            port.and_then(|port| MainHost::new(site, port))
        }
        None => None,
    };
    let ws = parse_ws_app_policy(&app.rules_json)
        .map_err(|e| format!("app {}: {e}", quote(app.app_id.as_bytes())))?;
    let upstream_to =
        Duration::from_millis(timeout_or_default_ms(pxy.timeouts.upstream_ms, 30000).max(0) as u64);
    let upstream_unlimited = is_unlimited(pxy.timeouts.upstream_ms);
    let connect_ms = timeout_or_default_ms(pxy.timeouts.connect_ms, 0);
    let build = |upstream: &str, doc_root: &str, index: &str, keep_conn: bool| {
        if upstream.starts_with("fcgi:") {
            let to = FastCgiDeadlines {
                read: upstream_to,
                write: upstream_to,
                unlimited: upstream_unlimited,
                dial: Duration::from_millis(
                    timeout_or_default_ms(pxy.timeouts.connect_ms, 5000).max(0) as u64,
                ),
                slot_wait: Duration::from_millis(pxy.conn_wait_ms.max(0) as u64),
                max_idle_age: resolve_idle_timeout(pxy.idle_conn_ms),
            };
            return parse_upstream_spec(upstream, doc_root, index, keep_conn, pxy.max_conns, to)
                .map(Target::Fcgi)
                .map_err(|e| format!("app {}: {e}", quote(app.app_id.as_bytes())));
        }
        let (scheme, host, unix) = match unix_socket_path_of_upstream(upstream) {
            Some(sock) => ("http", "localhost".into(), Some(sock)),
            None => {
                let (scheme, host) = parse_http_upstream(&app.app_id, upstream)?;
                (scheme, host, None)
            }
        };
        Ok(Target::Http(Arc::new(HttpTarget {
            scheme,
            host,
            unix,
            slots: FairSlots::new(pxy.max_conns.clamp(1, 65535) as usize),
            dns: Mutex::new(None),
        })))
    };
    // The builders quote what they read, so a bad upstream with userinfo is read again without it.
    let target = |upstream: &str, doc_root: &str, index: &str, keep_conn: bool| {
        build(upstream, doc_root, index, keep_conn).map_err(|e| {
            let label = upstream_label(upstream);
            if label == upstream {
                return e;
            }
            build(&label, doc_root, index, keep_conn)
                .err()
                .unwrap_or_else(|| {
                    format!(
                        "app {}: upstream {}: bad userinfo",
                        quote(app.app_id.as_bytes()),
                        quote(label.as_bytes())
                    )
                })
        })
    };
    let main = Backend {
        upstream: upstream_label(upstream),
        target: target(
            upstream,
            &app.fcgi_doc_root,
            &app.fcgi_index,
            app.fcgi_keep_conn,
        )?,
        strip: pxy.strip_path_prefix.clone(),
    };
    let mut paths = Vec::with_capacity(pxy.path_upstreams.len());
    for p in &pxy.path_upstreams {
        let target = target(
            &p.upstream_url,
            &p.fcgi_doc_root,
            &p.fcgi_index,
            p.fcgi_keep_conn,
        )
        .map_err(|e| format!("{e} (the backend of path {})", p.path))?;
        let backend = Backend {
            upstream: upstream_label(&p.upstream_url),
            target,
            strip: if p.strip_path {
                p.path.clone()
            } else {
                String::new()
            },
        };
        paths.push((p.path.clone(), backend));
    }
    paths.sort_by_key(|(path, _)| std::cmp::Reverse(path.len()));
    Ok(Route {
        app_id: app.app_id.clone(),
        mode: mode.to_string(),
        connection_wait: Duration::from_millis(pxy.conn_wait_ms.max(0) as u64),
        idle_connection_timeout: resolve_idle_timeout(pxy.idle_conn_ms),
        connect_deadline: Duration::from_millis(if connect_ms > 0 {
            connect_ms as u64
        } else {
            3000
        }),
        proxy_config: pxy,
        ws,
        maintenance: parse_maintenance(&app.maintenance).map(MaintenanceRoute::new),
        analysis: app.analysis.clone(),
        edge: app.tls.is_some(),
        main_host,
        compression: app.compression,
        static_files: app
            .static_files
            .as_ref()
            .map(|spec| Arc::new(StaticFolder::new(&app.app_id, spec))),
        cache: app.cache.as_ref().map(RouteCache::new),
        session: SessionNames::new(
            app.session_cookies
                .iter()
                .chain(app.cache.iter().flat_map(|c| &c.session_cookies)),
        ),
        main,
        paths,
        upstream_timeout: upstream_to,
        upstream_unlimited,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_upstreams() {
        assert_eq!(
            unix_socket_path_of_upstream("unix:/run/a.sock").as_deref(),
            Some("/run/a.sock")
        );
        assert_eq!(
            unix_socket_path_of_upstream("unix:/run/a.sock:").as_deref(),
            Some("/run/a.sock")
        );
        assert_eq!(
            unix_socket_path_of_upstream("http://unix:/run/a.sock:").as_deref(),
            Some("/run/a.sock")
        );
        assert_eq!(
            unix_socket_path_of_upstream("https://unix:/run/a.sock:/").as_deref(),
            Some("/run/a.sock")
        );
        assert_eq!(unix_socket_path_of_upstream("unix:"), None);
        assert_eq!(unix_socket_path_of_upstream("http://127.0.0.1:80"), None);
    }

    fn spec(upstream: &str, path_upstream: &str) -> AppSpec {
        AppSpec {
            app_id: "a".into(),
            listen_host: String::new(),
            listen_port: 0,
            upstream: upstream.into(),
            mode: "block".into(),
            proxy_config: format!(
                r#"{{"path_upstreams":[{{"path":"/api","upstream_url":"{path_upstream}"}}]}}"#
            )
            .into_bytes(),
            rules_json: Vec::new(),
            fcgi_doc_root: String::new(),
            fcgi_index: String::new(),
            fcgi_keep_conn: false,
            maintenance: Vec::new(),
            analysis: Arc::default(),
            tls: None,
            compression: None,
            static_files: None,
            cache: None,
            session_cookies: Vec::new(),
        }
    }

    #[test]
    fn the_label_of_an_upstream_has_no_userinfo() {
        for (upstream, label) in [
            ("http://bob:s3cret@127.0.0.1:1/x", "http://127.0.0.1:1/x"),
            ("HTTPS://bob@example.com", "HTTPS://example.com"),
            (
                "http://bob:s3cret@127.0.0.1:1/a@b",
                "http://127.0.0.1:1/a@b",
            ),
            ("http://127.0.0.1:1/a@b", "http://127.0.0.1:1/a@b"),
            (
                "fcgi://bob:s3cret@127.0.0.1:9000?root=/srv",
                "fcgi://127.0.0.1:9000?root=/srv",
            ),
            ("fcgi:bob:s3cret@127.0.0.1", "fcgi:127.0.0.1"),
            (
                "fcgi://bob:s3cret@127.0.0.1:9000?root=/home/a@b",
                "fcgi://127.0.0.1:9000?root=/home/a@b",
            ),
            (
                "fcgi://127.0.0.1:9000?root=/home/a@b",
                "fcgi://127.0.0.1:9000?root=/home/a@b",
            ),
            ("http://127.0.0.1:1", "http://127.0.0.1:1"),
            ("unix:/run/php@8.sock", "unix:/run/php@8.sock"),
            ("http://unix:/run/a@b.sock:", "http://unix:/run/a@b.sock:"),
            ("fcgi:unix:/run/php@8.sock", "fcgi:unix:/run/php@8.sock"),
        ] {
            let route = build_route(&spec(upstream, upstream)).expect(upstream);
            assert_eq!(route.main.upstream, label);
            assert_eq!(route.paths[0].1.upstream, label);
        }
    }

    #[test]
    fn a_bad_upstream_is_refused_without_its_userinfo() {
        for upstream in [
            "http://bob:s3cret@[::1",
            "http://bob:s3/cret@h",
            "http://bob:s3#cret@h",
            "http://bob:s3cret@h/%zz",
            "ftp://bob:s3cret@h",
            "bob:s3cret@h:80",
            "fcgi://bob:s3cret@[::1",
            "fcgi:bob:s3cret@",
        ] {
            for (main, path) in [(upstream, "http://h"), ("http://h", upstream)] {
                let refusal = build_route(&spec(main, path)).err().expect(upstream);
                for secret in ["bob", "s3", "cret"] {
                    assert!(!refusal.contains(secret), "{upstream}: {refusal}");
                }
                assert!(refusal.starts_with("app \"a\": "), "{refusal}");
            }
        }
    }

    #[test]
    fn http_upstreams() {
        assert_eq!(
            parse_http_upstream("a", "http://10.0.0.1").unwrap(),
            ("http", "10.0.0.1:80".into())
        );
        assert_eq!(
            parse_http_upstream("a", "HTTPS://u:p@example.com/x").unwrap(),
            ("https", "example.com:443".into())
        );
        assert_eq!(
            parse_http_upstream("a", "http://h:8080?x").unwrap(),
            ("http", "h:8080".into())
        );
        assert_eq!(
            parse_http_upstream("a", "http://[::1]").unwrap(),
            ("http", "[::1]:80".into())
        );
        assert_eq!(
            parse_http_upstream("a", "ftp://h").unwrap_err(),
            "app \"a\": upstream scheme must be http or https (or unix:/path), got \"ftp\""
        );
        assert!(parse_http_upstream("a", "h:80").is_err());
        // Refusals of a malformed URL.
        assert_eq!(
            parse_http_upstream("a", "http://[::1").unwrap_err(),
            "app \"a\": parse upstream \"http://[::1\": parse \"http://[::1\": missing ']' in host"
        );
        assert!(
            parse_http_upstream("a", "http://h/%zz")
                .unwrap_err()
                .contains("invalid URL escape \"%zz\"")
        );
    }
}

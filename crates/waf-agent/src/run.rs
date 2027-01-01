//! The agent's run loop: control link, bundle sink, IP jail, IP reputation, good bots, store
//! cleaner, metrics listener, ready signalling, SIGUSR2 upgrade and SIGINT/SIGTERM shutdown.

use std::collections::HashMap;
use std::net::TcpListener as StdListener;
use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::signal::unix::{SignalKind, signal};
use tracing::info;
use wafio_agent_io::ip_jail::JailTracker;
use wafio_agent_pages::goodbot::{
    BOT_RANGE_SOURCES, GOOD_BOT_BODY_LIMIT, VerifiedBotChecker, parse_bot_ip_ranges,
    ranges_from_cidrs,
};
use wafio_agent_pages::iprep::{
    AddressRange, FIREHOL_LEVEL1_LIST_URL, FIREHOL_LEVEL2_LIST_URL, IPREP_USER_AGENT,
    ReputationChecker, parse_netset_partial,
};
use wafio_control::{
    AckCode, AgentStats, BUNDLE_SOURCE_LIVE, CacheWrite, CertificateInstall, CertificateSink,
    ControlConfig, ControlLink, HeartbeatCounters, Hooks, NoEdge,
};
use wafio_geo::ReloadableCountryLookup;

use crate::agent::{Agent, Certificates, Edge, Sink};
use crate::executor::{Stores, startup_executor};
use crate::flags::{AgentArgs, OsEnv};
use crate::ready::{Ready, ReadyActions};
use crate::reload::{UpgradeState, spawn_successor};
use crate::tls::dir::KeyDir;
use crate::tls::pacer::{self, Statuses};

/// The control link, once created (the proxy's decision sink exists before it).
static LINK: OnceLock<Arc<ControlLink>> = OnceLock::new();

/// How long an agent with a cached bundle waits for the control plane before it serves.
const HELLO_WAIT: Duration = Duration::from_secs(1);
/// READY=1 after 20 s without any bundle (empty project).
const READY_FALLBACK: Duration = Duration::from_secs(20);
/// Store cleaner period.
const CLEANUP_EVERY: Duration = Duration::from_secs(120);
/// How often a process that is waiting for the key directory lock tries to take it.
const KEY_LOCK_POLL: Duration = Duration::from_millis(200);
/// How often the response cache looks at the free space of its file system.
const CACHE_TICK: Duration = Duration::from_secs(60);
/// FireHOL refresh period, the crawler ranges too.
const IPREP_REFRESH: Duration = Duration::from_secs(24 * 3600);
/// The pause after a download of one of those lists that failed; it doubles with each further
/// failure, up to the period.
const FIRST_RETRY: Duration = Duration::from_secs(5 * 60);
/// The `Hello.features` entry of an agent that serves the maintenance page.
const FEATURE_MAINTENANCE_MODE: &str = "maintenance_mode";
/// The `Hello.features` entry of an agent that serves apps over HTTPS from its key directory: it
/// takes `CertificateInstall` and sends `CertificateStatus`.
pub const FEATURE_TLS_CERTIFICATES: &str = "tls_certificates";
/// The `Hello.features` entries of an agent that applies the main host name and the path prefix of
/// an app, and compresses its answers, and says so in `EdgeStatus`.
const FEATURE_EDGE_REDIRECTS: &str = "edge_redirects";
const FEATURE_EDGE_COMPRESSION: &str = "edge_compression";
const FEATURE_EDGE_STATIC_FILES: &str = "edge_static_files";
/// The agent keeps the response cache of an app, purges it on request and says in `EdgeStatus`
/// what became of it. An agent whose cache directory cannot be used sends it too, and says so for
/// each app: a missing feature would read as an agent too old for the cache.
const FEATURE_EDGE_CACHE: &str = "edge_cache";
/// The agent sends the paths in `proxy_config.path_upstreams` to their own backends. An older one
/// would send them to the app's upstream.
const FEATURE_PATH_UPSTREAMS: &str = "path_upstreams";
/// The agent writes long request bodies to temporary files and leaves those of an app with
/// `proxy_config.body_spool: false` in memory.
const FEATURE_BODY_SPOOL: &str = "body_spool";
/// Hello.features: a condition of a custom rule with `each_value` is applied.
const FEATURE_RULE_EACH_VALUE: &str = "rule_each_value";
/// The agent takes `proxy_config.fingerprint_headers_any_peer`.
const FEATURE_FINGERPRINT_HEADERS: &str = "fingerprint_headers";
/// The agent takes `proxy_config.verify_crawler_addresses`.
const FEATURE_CRAWLER_ADDRESSES: &str = "crawler_addresses";
/// Hello.features: a regex of a custom rule reads a request head or field past the request's regex
/// budget.
const FEATURE_RULE_LONG_TEXT: &str = "rule_long_text";
/// Hello.features: `access_below`, `access_open`, `on_failure` of a field rule, `ipv6_network`,
/// `count_window_sec` and `challenge.follow_mode` are applied, and an unblock of the block policy by
/// client address clears every record of that address.
const FEATURE_POLICY_CHOICES: &str = "policy_choices";
/// The engine gives each request a bot score.
const FEATURE_BOT_SCORE: &str = "bot_score";

/// A stored bundle can hold old published crawler addresses: they count as current only while the
/// bundle comes from the control plane and the link to it was up this recently.
const CRAWLER_LISTS_LAST: Duration = Duration::from_secs(48 * 3600);
const CRAWLER_LISTS_TICK: Duration = Duration::from_secs(60);

fn crawler_lists_current(bundle_source: &str, link_up: Option<Instant>, now: Instant) -> bool {
    bundle_source == BUNDLE_SOURCE_LIVE
        && link_up.is_some_and(|up| now.duration_since(up) < CRAWLER_LISTS_LAST)
}

/// What the heartbeat reads; `None` only in test hooks, which have no proxy.
struct Stats(Option<Arc<wafio_proxy::Proxy>>);

impl AgentStats for Stats {
    fn counters(&self) -> HeartbeatCounters {
        crate::metrics::heartbeat_counters()
    }
    fn host_info_json(&self) -> Vec<u8> {
        let proxy = self.0.as_ref();
        crate::hostinfo::heartbeat_host_info(
            proxy.map(|p| p.connection_report()).unwrap_or_default(),
        )
    }
}

/// A proxy decision handed to the control link (which redacts, then
/// queues without blocking). The JSON-only `mode` field is dropped.
fn emit_decision(ev: wafio_proxy::DecisionEvent) {
    let Some(link) = LINK.get() else { return };
    link.queue_decision_event(wafio_control::DecisionEvent {
        app_id: ev.app_id,
        host: ev.host,
        method: ev.method,
        uri: ev.uri,
        remote_address: ev.remote_addr,
        user_agent: ev.user_agent,
        content_type: ev.content_type,
        action: ev.action,
        score: ev.score,
        categories: ev.categories,
        cwe: ev.cwe,
        match_detail: ev.match_detail,
        analyze_method: ev.analyze_method,
        body_size: ev.body_size,
        latency_us: ev.latency_us,
        body_preview: ev.body_preview,
        event_time_unix: ev.event_time_unix,
        match_source: ev.match_source,
        match_source_exact: ev.match_source_exact,
        match_value: ev.match_value,
        request_headers: ev.request_headers,
        request_body: ev.request_body,
        query_params: ev.query_params,
        payload_type: ev.payload_type,
        coverage: ev.coverage,
        status: ev.status,
        bot_score: ev.bot_score,
        bot_signs: ev.bot_signs,
        good_bot: ev.good_bot,
        request_id: ev.request_id,
        signed_in: ev.signed_in,
        tuning_components: ev.tuning_components,
        tuning_engines: ev.tuning_engines,
    });
}

/// Link hooks for tests (a sink that accepts every bundle).
#[doc(hidden)]
pub fn test_hooks() -> Hooks {
    struct AcceptAll;
    impl wafio_control::BundleSink for AcceptAll {
        fn apply(&self, _: &[u8], _: i64) -> Result<(), wafio_control::BundleError> {
            Ok(())
        }
    }
    struct NoCertificates;
    impl CertificateSink for NoCertificates {
        fn install(&self, _: &mut CertificateInstall) -> Result<(), AckCode> {
            Err(AckCode::NotInBundle)
        }
    }
    Hooks {
        bundles: Arc::new(AcceptAll),
        certificates: Arc::new(NoCertificates),
        edge: Arc::new(NoEdge),
        stats: Arc::new(Stats(None)),
        security_data: Arc::new(crate::security_data::AgentSecurityData),
        redact: crate::redact::mask_decision_event,
        on_dial,
    }
}

/// Waits for the queued bundle cache write once the runtime is gone. An apply that ran when the
/// stream was cut finishes during the runtime drop, after the last wait in [`run_waf_agent`], and
/// the end of the process does not wait for the writer thread.
pub(crate) fn finish_cache_write_blocking() {
    if let Some(link) = LINK.get() {
        link.finish_cache_write_blocking();
    }
}

/// How the link writes the bundle cache.
#[cfg(not(feature = "test-cache-delay"))]
fn cache_write() -> CacheWrite {
    Arc::new(wafio_control::save_bundle_cache)
}

/// A build with `test-cache-delay` waits `WAFIO_TEST_CACHE_WRITE_DELAY_MS` milliseconds before each
/// cache write, so a test can signal the agent while a write is still pending. No release build
/// enables it.
#[cfg(feature = "test-cache-delay")]
fn cache_write() -> CacheWrite {
    fn delayed(
        dir: &std::path::Path,
        bundle: &[u8],
        generation: i64,
        now: std::time::SystemTime,
    ) -> Result<(), String> {
        let delay = std::env::var("WAFIO_TEST_CACHE_WRITE_DELAY_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        std::thread::sleep(Duration::from_millis(delay));
        wafio_control::save_bundle_cache(dir, bundle, generation, now)
    }
    Arc::new(delayed)
}

/// The link's `on_dial` hook: resolves the control-plane address for the jail in the background.
fn on_dial(server_addr: &str) {
    if let Ok(h) = tokio::runtime::Handle::try_current() {
        let addr = server_addr.to_string();
        h.spawn(
            async move { wafio_agent_io::ip_jail_guard::refresh_jail_control_plane(&addr).await },
        );
    }
}

/// Reads the netset file, or fetches it (GitHub, UA `wafio-iprep/1.0`, 60 s) without a file:
/// the ranges and the error, which are returned together (a line of 64 KiB or more
/// ends the parse with the ranges read so far; a failed open or request has none). A download
/// counts only with status 200 and at least one range.
fn read_netset(path: &str, url: &str) -> (Vec<AddressRange>, Option<String>) {
    let data = if path.is_empty() {
        match crate::httpclient::get_blocking(
            url,
            IPREP_USER_AGENT,
            256 << 20,
            Duration::from_secs(60),
        ) {
            Ok(r) if r.status == 200 => r.body,
            Ok(r) => return (Vec::new(), Some(format!("HTTP {}", r.status))),
            Err(e) => return (Vec::new(), Some(e)),
        }
    } else {
        match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => {
                return (
                    Vec::new(),
                    Some(crate::flags::path_error_text("open", path, &e)),
                );
            }
        }
    };
    match parse_netset_partial(&data, None) {
        (ranges, None) if path.is_empty() && ranges.is_empty() => {
            (ranges, Some("an empty download".into()))
        }
        read => read,
    }
}

/// A first load where one list failed installs that list's partial ranges (`load_partial`).
/// What the loads of the two lists keep between them.
#[derive(Clone, Default)]
struct ListState {
    /// The security data directory; empty without one.
    data_dir: String,
    downloaded: Arc<[AtomicBool; 2]>,
    told: Arc<AtomicBool>,
}

/// Loads both lists, each a `(file, url)`; the file is empty for a list that is downloaded.
/// Whether both were read.
fn load_iprep(c: &ReputationChecker, lists: [(&str, &str); 2], state: &ListState) -> bool {
    let mut read = true;
    let mut local = false;
    let mut level = |i: usize| {
        let (file, url) = lists[i];
        let got = read_netset(file, url);
        local |= !file.is_empty();
        read &= got.1.is_none();
        if !file.is_empty() {
            return got;
        }
        let Some(error) = &got.1 else {
            state.downloaded[i].store(true, Ordering::Relaxed);
            return got;
        };
        // A list that was downloaded stays: the file may be older.
        if state.data_dir.is_empty() || state.downloaded[i].load(Ordering::Relaxed) {
            return got;
        }
        let name = url.rsplit('/').next().unwrap_or_default();
        let kept = std::path::Path::new(&state.data_dir)
            .join("firehol")
            .join(name);
        match read_netset(&kept.to_string_lossy(), url) {
            (ranges, None) if !ranges.is_empty() => {
                local = true;
                if !state.told.swap(true, Ordering::Relaxed) {
                    info!(
                        "[iprep] download failed ({error}): using the lists in {}/firehol",
                        state.data_dir
                    );
                }
                (ranges, None)
            }
            _ => got,
        }
    };
    let (level1, level2) = (level(0), level(1));
    let msg = c.load_partial(level1, level2, local);
    info!("{msg}");
    read
}

/// The good-bot sources. In a build with `test-good-bot-sources`, `WAFIO_TEST_GOODBOT_SOURCES=Name=url,Name=url`
/// replaces them (set but empty: none), so the binary's tests never call Google and Bing.
fn good_bot_sources() -> Vec<(String, String)> {
    #[cfg(feature = "test-good-bot-sources")]
    if let Ok(v) = std::env::var("WAFIO_TEST_GOODBOT_SOURCES") {
        return v
            .split(',')
            .filter_map(|kv| kv.split_once('='))
            .map(|(n, u)| (n.trim().to_string(), u.trim().to_string()))
            .collect();
    }
    BOT_RANGE_SOURCES
        .iter()
        .map(|s| (s.name.to_string(), s.url.to_string()))
        .collect()
}

/// Refreshes from every source; one that fails keeps the ranges it had. Whether all of them loaded.
fn refresh_good_bots(c: &VerifiedBotChecker, sources: Vec<(String, String)>) -> bool {
    let mut per_source = Vec::new();
    let count = sources.len();
    for (name, url) in sources {
        // Timeout 30 s, body cut at 2 MiB.
        let fetched = crate::httpclient::get_blocking(
            &url,
            &wafio_agent_io::user_agent(),
            usize::MAX,
            Duration::from_secs(30),
        )
        .and_then(|r| {
            if r.status != 200 {
                return Err(format!("HTTP {}", r.status));
            }
            let body = &r.body[..r.body.len().min(GOOD_BOT_BODY_LIMIT)];
            parse_bot_ip_ranges(body)
        });
        match fetched {
            Ok(cidrs) => {
                let v4 = ranges_from_cidrs(&cidrs).len();
                info!(
                    "[goodbot] loaded {name}: {v4} IPv4 ranges, {} IPv6",
                    cidrs.len() - v4
                );
                per_source.push((name, cidrs));
            }
            Err(e) => info!("[goodbot] fetch {name}: {e} (keeping previous data)"),
        }
    }
    c.refresh(&per_source);
    per_source.len() == count
}

/// Runs `load` now, once a period and after each download the control plane asked for; after a run that failed, sooner.
async fn keep_loaded(
    load: impl Fn() -> bool + Clone + Send + 'static,
    downloads: &'static tokio::sync::Notify,
) {
    let mut pause = FIRST_RETRY;
    loop {
        let mut fetched = std::pin::pin!(downloads.notified());
        // From here on, so that a download during the load counts.
        fetched.as_mut().enable();
        let loaded = tokio::task::spawn_blocking(load.clone())
            .await
            .unwrap_or(false);
        let wait = if loaded { IPREP_REFRESH } else { pause };
        pause = if loaded {
            FIRST_RETRY
        } else {
            (pause * 2).min(IPREP_REFRESH)
        };
        let _ = tokio::time::timeout(wait, fetched).await;
    }
}

/// The whole siteverify exchange (connect, send, read): the visitor waits on it and a verify
/// request holds a connection until it ends.
const SITEVERIFY_TIMEOUT: Duration = Duration::from_secs(5);
/// What is read of the provider's answer; a real one is a few hundred bytes. A longer answer is
/// refused, so a hostile provider cannot make the agent buffer an arbitrary body.
const MAX_SITEVERIFY_BODY: usize = 64 << 10;

/// Turnstile / hCaptcha siteverify: a timeout, an oversized answer or a transport error is
/// "no answer", which counts as not verified.
struct Captcha {
    timeout: Duration,
}

impl wafio_agent_pages::challenge_handler::CaptchaVerifier for Captcha {
    fn submit_form(&self, url: &str, body: &[u8]) -> Option<Vec<u8>> {
        crate::httpclient::post_form_blocking(
            url,
            &wafio_agent_io::user_agent(),
            body,
            MAX_SITEVERIFY_BODY,
            self.timeout,
        )
        .ok()
        .map(|r| r.body)
    }
}

/// A challenge limit from its environment variable: the value in force and, for an invalid one,
/// the log line printed before it falls back to the default.
fn challenge_limit_setting(
    name: &str,
    raw: &str,
    parse: fn(&str) -> (i64, bool),
) -> (i64, Option<String>) {
    let (n, invalid) = parse(raw);
    let note = invalid.then(|| {
        format!(
            "[wafio-waf-agent] ignoring invalid {name}={}; using {n}",
            String::from_utf8_lossy(&wafio_agent_pages::challenge::quote_literal(raw.as_bytes()))
        )
    });
    (n, note)
}

/// Reads a challenge limit from the environment, logs an invalid value and installs the result.
fn apply_challenge_limit(name: &str, parse: fn(&str) -> (i64, bool), set: fn(i64)) {
    let raw = std::env::var(name).unwrap_or_default();
    let (n, note) = challenge_limit_setting(name, &raw, parse);
    if let Some(line) = note {
        info!("{line}");
    }
    set(n);
}

/// Everything after flag validation and the engine environment export. Runs inside the Tokio runtime.
/// `keys` is the key directory, opened at start; without one the apps' `tls` objects are ignored.
pub async fn run_waf_agent(
    f: AgentArgs,
    metrics_addr: String,
    keys: Option<KeyDir>,
) -> Result<(), String> {
    // Successor side of an upgrade: take the predecessor's sockets before anything else
    // (it waits on the handover while this process does its first handshake).
    let mut inherited: HashMap<String, StdListener> =
        tokio::task::spawn_blocking(crate::reload::inherited_listeners)
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
    let is_upgrade = !inherited.is_empty();

    let mut cfg = ControlConfig::load(
        &f.grpc_server,
        &f.server_name(),
        &f.client_cert,
        &f.client_key,
        &f.ca_cert,
        &f.agent_name,
        &f.host_key,
        crate::hostinfo::AGENT_VERSION,
    )
    .map_err(|e| format!("agent gRPC stream init: {e}"))?;
    // Hello.features: script rules run in this process, the agent answers for an app in maintenance
    // mode itself, and whether a semantic engine is installed.
    cfg.features = vec![
        crate::script_rules::FEATURE_SCRIPT_RULES.into(),
        FEATURE_MAINTENANCE_MODE.into(),
        FEATURE_EDGE_REDIRECTS.into(),
        FEATURE_EDGE_COMPRESSION.into(),
        FEATURE_EDGE_STATIC_FILES.into(),
        FEATURE_EDGE_CACHE.into(),
        FEATURE_PATH_UPSTREAMS.into(),
        FEATURE_BODY_SPOOL.into(),
        FEATURE_RULE_EACH_VALUE.into(),
        FEATURE_FINGERPRINT_HEADERS.into(),
        FEATURE_CRAWLER_ADDRESSES.into(),
        FEATURE_RULE_LONG_TEXT.into(),
        FEATURE_POLICY_CHOICES.into(),
    ];
    // Only an agent that could use its key directory at start takes certificates: without one the
    // `tls` objects of its bundles are ignored, and the control plane must not send a key.
    if keys.is_some() {
        cfg.features.push(FEATURE_TLS_CERTIFICATES.into());
    }
    if !wafio_engine_api::engine().info().installed {
        cfg.features
            .push(crate::gaps::FEATURE_NO_SEMANTIC_ENGINE.into());
    }
    // One model for the life of the agent: it keeps what clients did across bundles.
    let bot_model = wafio_engine_api::engine().new_bot_model();
    if bot_model.is_some() {
        cfg.features.push(FEATURE_BOT_SCORE.into());
    }
    cfg.component_paths = f.component_paths();
    let data_dir = f.resolved_security_data_dir();
    if !data_dir.is_empty() {
        cfg.security_data_dir = data_dir;
    }
    cfg.state_dir = f.state_dir.clone();
    cfg.bundle_cache_max_age = f.bundle_cache_max_age();
    if f.state_dir.is_empty() {
        info!(
            "[wafio-waf-agent] no state directory (--state-dir / STATE_DIRECTORY): bundle cache disabled, a restart without the control plane serves no apps"
        );
    }

    crate::multipart_body::install_engine_hooks();
    // Challenge cookies and tokens of a project without `secret_key` are keyed by this agent's
    // secret, one cookie id may be presented from at most WAFIO_CHALLENGE_COOKIE_MAX_NETWORKS
    // networks, and one client may post at most WAFIO_CHALLENGE_VERIFY_MAX_PER_MIN verify
    // requests a minute.
    wafio_agent_pages::challenge::set_instance_secret(crate::challenge_key::load_or_create(
        &f.state_dir,
    ));
    apply_challenge_limit(
        "WAFIO_CHALLENGE_COOKIE_MAX_NETWORKS",
        wafio_agent_pages::challenge_replay::parse_cookie_network_limit,
        wafio_agent_pages::challenge_replay::set_cookie_network_limit,
    );
    apply_challenge_limit(
        "WAFIO_CHALLENGE_VERIFY_MAX_PER_MIN",
        wafio_agent_pages::challenge_verify_limit::parse_verify_limit,
        wafio_agent_pages::challenge_verify_limit::set_verify_limit,
    );
    wafio_agent_io::ip_jail::set_agent_panic_hook(wafio_proxy::metrics::count_agent_panic);

    let ready = Arc::new(Ready::new(ReadyActions {
        pid_file: f.pid_file.clone(),
        predecessor: crate::reload::predecessor_ready_socket(),
        notify_socket: std::env::var("NOTIFY_SOCKET").unwrap_or_default(),
    }));

    // agent.Run: IP jail, startup executor, inline proxy (IP reputation, good bots, observer).
    let env = OsEnv;
    // The enforcer is built whenever a jail URL is set: the agent-wide threshold (default off) and an
    // app's block policy with target "kernel" both push through it.
    let mut jail: Option<Arc<JailTracker>> = None;
    let token_file = f.jail_token_file(&env);
    match wafio_agent_io::ip_jail::jail_enforcer_from_config(&token_file, &f.jail_url) {
        Some(enforce) => {
            let window = if f.jail_window_sec > 0 {
                Duration::from_secs(f.jail_window_sec as u64)
            } else {
                Duration::from_secs(60)
            };
            let duration = if f.jail_duration_sec > 0 {
                Duration::from_secs(f.jail_duration_sec as u64)
            } else {
                Duration::from_secs(3600)
            };
            jail = Some(Arc::new(JailTracker::new(
                f.jail_threshold,
                window,
                duration,
                65536,
                Some(enforce),
            )));
            if f.jail_threshold > 0 {
                match wafio_agent_io::ip_jail::check_host_agent_token(false, &token_file) {
                    Err(e) => info!(
                        "WARNING: IP jail inactive: host-agent local API token unreadable ({e}); jail pushes are skipped until it is readable; set WAFIO_LOCAL_API_JAIL_TOKEN_GROUP (host agent 2.3.0 or older: WAFIO_LOCAL_API_TOKEN_GROUP) to this agent's group in /etc/wafio/host-agent.env and restart the host agent"
                    ),
                    Ok(()) => info!(
                        "IP jail active: {} blocks/{} → XDP jail {}",
                        f.jail_threshold,
                        whole_seconds_text(window),
                        whole_seconds_text(duration)
                    ),
                }
            } else {
                info!(
                    "IP jail threshold off; a block policy with target kernel still jails at {}",
                    wafio_bytetext::url::without_userinfo(&f.jail_url)
                )
            }
        }
        None => {
            info!("IP jail disabled: no in-process eBPF manager and no --jail-url configured")
        }
    }
    let stores = Stores::new();
    let base = startup_executor(&stores, &f.geo_country_db, jail)?;
    let countries = base.countries.clone();
    let iprep = Arc::new(ReputationChecker::new());
    let good_bots = Arc::new(VerifiedBotChecker::new());

    // The metrics socket travels with the route sockets on an upgrade.
    let metrics_inherited = if metrics_addr.is_empty() {
        None
    } else {
        inherited.remove(&metrics_addr)
    };
    // The response cache directory is checked and opened once, here: the proxy keeps the copies in
    // it and the agent reports it. An unusable one is logged and leaves the cache off.
    let cache = crate::cache::open();
    let mut opts = wafio_proxy::ProxyOptions::new(Arc::new(emit_decision));
    if let crate::cache::CacheSetup::Ready(host) = &cache {
        opts.cache = Some(host.clone());
    }
    let spool_limit = std::env::var("WAFIO_BODY_SPOOL_BYTES").unwrap_or_default();
    opts.body_spool = crate::cache::body_spool(&cache, &spool_limit);
    opts.ip_rep = Some(iprep.clone());
    opts.good_bots = Some(good_bots.clone());
    opts.bot_model = bot_model;
    let crawler_lists = opts.crawler_lists_current.clone();
    opts.captcha = Some(Arc::new(Captcha {
        timeout: SITEVERIFY_TIMEOUT,
    }));
    opts.inherited = inherited;
    let proxy = Arc::new(wafio_proxy::Proxy::new(opts));
    let (statuses, offers) = Statuses::channel();
    let mut agent = Agent::new(
        base,
        stores,
        proxy.clone(),
        good_bots.clone(),
        ready.clone(),
    )
    .with_statuses(statuses)
    .with_cache(cache);
    let ordering = keys.is_some();
    if let Some(dir) = keys {
        agent = agent.with_key_dir(dir);
    }
    let agent = Arc::new(agent);
    if ordering {
        let directory = f.resolved_acme_directory()?;
        info!(
            "[acme] certificates are ordered from {}",
            wafio_bytetext::url::without_userinfo(&directory)
        );
        agent.start_acme(
            Arc::new(crate::tls::acme::instant::InstantAcme::new(
                crate::tls::acme::http::Http::new(),
            )),
            directory,
        );
    }

    let link = ControlLink::with_cache_write(
        cfg,
        Hooks {
            bundles: Arc::new(Sink(agent.clone())),
            certificates: Arc::new(Certificates(agent.clone())),
            edge: Arc::new(Edge(agent.clone())),
            stats: Arc::new(Stats(Some(proxy.clone()))),
            security_data: Arc::new(crate::security_data::AgentSecurityData),
            redact: crate::redact::mask_decision_event,
            on_dial,
        },
        cache_write(),
    );
    let _ = LINK.set(link.clone());
    let watched = link.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CRAWLER_LISTS_TICK);
        let mut up = None;
        loop {
            tick.tick().await;
            let now = Instant::now();
            if watched.connected() {
                up = Some(now);
            }
            let source = watched.bundle_status().0;
            crawler_lists.store(crawler_lists_current(&source, up, now), Ordering::Relaxed);
        }
    });
    let status_link = link.clone();
    tokio::spawn(pacer::run(offers, move |status| {
        status_link.report_certificate_status(status)
    }));

    // Probe the control plane: credential errors exit; an outage starts from the cache.
    // Visitors wait for this answer, so with a cache one that does not come soon counts as an outage. On an upgrade the
    // old process still serves, and a refused new one must end before it takes over.
    let (l, probe) = (link.clone(), link.clone());
    let cached = tokio::task::spawn_blocking(move || l.is_cached_bundle_usable());
    let mut hello = tokio::spawn(async move { probe.exchange_hello().await });
    let first = if is_upgrade {
        Ok((&mut hello).await)
    } else {
        tokio::time::timeout(HELLO_WAIT, &mut hello).await
    };
    let usable = !matches!(first, Ok(Ok(Ok(())))) && cached.await.unwrap_or(false);
    let answer = match first {
        Ok(answer) => answer,
        Err(_) if usable => {
            info!(
                "[wafio-waf-agent] no answer from the control plane yet; starting from cached bundle and connecting in the background"
            );
            tokio::spawn(async move {
                // An agent that the control plane refuses ends, also when it says so late.
                if let Ok(Err(e)) = hello.await
                    && e.rejected()
                {
                    tracing::error!("control-plane rejected agent: {e}");
                    std::process::exit(1);
                }
            });
            Ok(Ok(()))
        }
        Err(_) => hello.await,
    };
    let failed = answer.map_err(|e| e.to_string())?.err();
    if let Some(e) = failed {
        if e.rejected() {
            let msg = e
                .grpc_status()
                .map(|s| s.message().to_string())
                .unwrap_or_default();
            return Err(format!("control-plane rejected agent: {msg}"));
        }
        if !usable {
            return Err(format!("initial handshake failed: {e}"));
        }
        info!(
            "[wafio-waf-agent] initial handshake failed ({e}); starting from cached bundle and reconnecting in the background"
        );
    }

    // OpenMetrics listener: loopback only, inherited across an upgrade.
    let mut metrics_sock: Option<StdListener> = None;
    let _metrics_server = if metrics_addr.is_empty() {
        None
    } else {
        let reg = wafio_agent_io::metrics::Registry::new();
        crate::metrics::register_agent_metrics(
            &reg,
            link.clone(),
            &agent.tls_metrics(),
            agent.cache_host(),
        );
        let ln = match metrics_inherited {
            Some(s) => {
                s.set_nonblocking(true).map_err(|e| e.to_string())?;
                tokio::net::TcpListener::from_std(s).map_err(|e| e.to_string())?
            }
            None => wafio_agent_io::metrics::listen(&metrics_addr)
                .await
                .map_err(|e| e.to_string())?,
        };
        metrics_sock = Some(dup_listener(&ln)?);
        info!(
            "[wafio-waf-agent] metrics listening on {}/metrics",
            ln.local_addr()
                .map(|a| a.to_string())
                .unwrap_or(metrics_addr.clone())
        );
        Some(wafio_agent_io::metrics::serve(ln, Arc::new(reg)))
    };

    let mut usr2 = signal(SignalKind::user_defined2()).map_err(|e| e.to_string())?;
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;

    // Fallback: no bundle within 20 s (e.g. empty project) → ready anyway.
    let r = ready.clone();
    tokio::spawn(async move {
        tokio::time::sleep(READY_FALLBACK).await;
        if !r.signaled() {
            info!("[tableflip] ready timeout — no bundle yet, signaling ready");
            r.signal();
        }
    });
    let a = agent.clone();
    tokio::spawn(async move {
        let mut t =
            tokio::time::interval_at(tokio::time::Instant::now() + CLEANUP_EVERY, CLEANUP_EVERY);
        loop {
            t.tick().await;
            let a = a.clone();
            let _ = tokio::task::spawn_blocking(move || {
                a.sweep_expired_stores();
                if let Err(e) = wafio_malware::reload_default_engine(&[]) {
                    info!("[content_scan] database reload failed; retained previous snapshot: {e}");
                }
            })
            .await;
        }
    });
    // The response cache looks at the free space of its file system every minute.
    if agent.cache_host().is_some() {
        let a = agent.clone();
        tokio::spawn(async move {
            let mut t =
                tokio::time::interval_at(tokio::time::Instant::now() + CACHE_TICK, CACHE_TICK);
            loop {
                t.tick().await;
                let a = a.clone();
                let _ = tokio::task::spawn_blocking(move || a.cache_tick()).await;
            }
        });
    }
    let gb = good_bots.clone();
    let downloads = &crate::security_data::LISTS_FETCHED;
    let country_db = f.geo_country_db.clone();
    if !country_db.is_empty() {
        tokio::spawn(async move {
            let mut fetched = Box::pin(downloads.notified());
            loop {
                fetched.await;
                // From here on, so that a download during the load counts.
                fetched = Box::pin(downloads.notified());
                fetched.as_mut().enable();
                let (countries, path) = (countries.clone(), country_db.clone());
                let _ = tokio::task::spawn_blocking(move || match countries.reload(&path) {
                    Ok(()) => info!("[geo] country database loaded again"),
                    Err(e) => {
                        info!("[geo] country database not loaded: {e} (keeping previous data)")
                    }
                })
                .await;
            }
        });
    }
    tokio::spawn(keep_loaded(
        move || refresh_good_bots(&gb, good_bot_sources()),
        downloads,
    ));
    let (l1, l2) = (f.iprep_level1_file.clone(), f.iprep_level2_file.clone());
    let lists = ListState {
        data_dir: f.resolved_security_data_dir(),
        ..Default::default()
    };
    let load = move || {
        let both = [
            (l1.as_str(), FIREHOL_LEVEL1_LIST_URL),
            (l2.as_str(), FIREHOL_LEVEL2_LIST_URL),
        ];
        load_iprep(&iprep, both, &lists)
    };
    tokio::spawn(keep_loaded(load, downloads));

    // A process that finds the key directory lock taken (the one it replaces holds it until it has
    // stopped accepting) takes it as soon as it is free.
    if agent.waits_for_keys() {
        info!(
            "[tls] another process holds the key directory lock: this one reads what that one wrote and writes nothing in it until that one lets go"
        );
        let a = agent.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(KEY_LOCK_POLL).await;
                let a = a.clone();
                if tokio::task::spawn_blocking(move || a.take_over_keys())
                    .await
                    .unwrap_or(false)
                {
                    return;
                }
            }
        });
    }

    // The same for the cache directory lock: a successor reads the copies the old process made and
    // writes none until the old one lets go.
    if agent.waits_for_cache() {
        info!(
            "[cache] another process holds the cache directory lock: this one serves the copies it reads and stores none until that one lets go"
        );
        let a = agent.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(KEY_LOCK_POLL).await;
                let a = a.clone();
                if tokio::task::spawn_blocking(move || a.take_over_cache())
                    .await
                    .unwrap_or(false)
                {
                    return;
                }
            }
        });
    }

    let stream = link.start();
    let upgrade = UpgradeState::default();
    let handed_over = loop {
        tokio::select! {
            _ = usr2.recv() => {
                info!("[tableflip] upgrade requested (SIGUSR2) — spawning new process");
                if let Err(e) = upgrade.begin(ready.signaled()) {
                    info!("[tableflip] upgrade failed: {e}");
                    continue;
                }
                let mut fds = proxy.handover_fds();
                if let Some(s) = &metrics_sock {
                    fds.push((metrics_addr.clone(), s.as_raw_fd()));
                }
                let host_key = link.host_key();
                let mut env = if host_key.is_empty() { Vec::new() } else { vec![("WAFIO_HOST_KEY".to_string(), host_key)] };
                if crate::engine_lib::loaded().is_some() {
                    env.push((crate::engine_lib::ENV_REQUIRED.to_string(), "1".to_string()));
                }
                agent.pause_orders();
                // The successor reads the bundle cache as it starts.
                link.finish_cache_write().await;
                match spawn_successor(fds, &crate::reload::run_dir(), crate::reload::HANDOVER_TIMEOUT, env).await {
                    Ok(pid) => {
                        upgrade.finish(true);
                        info!("[tableflip] upgraded: process {pid} took over; draining");
                        break true;
                    }
                    Err(e) => {
                        upgrade.finish(false);
                        agent.resume_orders();
                        info!("[tableflip] upgrade failed: {e}");
                    }
                }
            }
            _ = term.recv() => break false,
            _ = int.recv() => break false,
        }
    };
    if !handed_over {
        info!("[wafio-waf-agent] shutdown signal — stopping");
    }
    stream.abort();
    // The next start reads the bundle cache, and so does a successor that is still starting up.
    link.finish_cache_write().await;
    agent.close();
    // A successor writes in the key directory from the moment this process no longer accepts.
    proxy.stop_accepting(handed_over).await;
    let a = agent.clone();
    let _ = tokio::task::spawn_blocking(move || {
        a.release_keys();
        a.release_cache();
    })
    .await;
    proxy.shutdown(handed_over).await;
    Ok(())
}

/// A second descriptor of a listening socket (handed to a successor on upgrade).
fn dup_listener(ln: &tokio::net::TcpListener) -> Result<StdListener, String> {
    ln.as_fd()
        .try_clone_to_owned()
        .map(StdListener::from)
        .map_err(|e| e.to_string())
}

/// Whole seconds as hours, minutes and seconds (log lines only).
fn whole_seconds_text(d: Duration) -> String {
    let s = d.as_secs();
    let (h, m, sec) = (s / 3600, s / 60 % 60, s % 60);
    if h > 0 {
        format!("{h}h{m}m{sec}s")
    } else if m > 0 {
        format!("{m}m{sec}s")
    } else {
        format!("{sec}s")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn crawler_addresses_count_only_from_a_live_bundle_and_a_link_up_in_two_days() {
        let start = super::Instant::now();
        let hours = |h: u64| start + super::Duration::from_secs(h * 3600);
        for (source, up, now, current) in [
            ("live", Some(start), start, true),
            ("live", Some(start), hours(47), true),
            ("live", Some(start), hours(48), false),
            ("live", None, start, false),
            ("cache", Some(start), start, false),
            ("cache_stale", Some(start), start, false),
            ("", Some(start), start, false),
        ] {
            assert_eq!(
                super::crawler_lists_current(source, up, now),
                current,
                "{source} {up:?}"
            );
        }
    }

    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use wafio_agent_pages::challenge_handler::verify_captcha;
    use wafio_agent_pages::iprep::ReputationLevel;

    /// A first load where one list fails installs that list's partial ranges (parsing
    /// returns what it parsed with the error, the load stores it when nothing is cached), the
    /// other list loads whole; a file that cannot be opened has no ranges.
    #[test]
    fn first_iprep_load_installs_partial_ranges() {
        let dir = crate::test_dir::TestDir::new(&format!("wafio-iprep-{}", std::process::id()));
        let (l1, l2) = (dir.join("l1.netset"), dir.join("l2.netset"));
        std::fs::write(&l1, "# block\n5.6.7.8\n").unwrap();
        let mut long = b"7.7.7.0/24\n9.9.9.9\n".to_vec();
        long.extend(std::iter::repeat_n(b'1', 70_000));
        long.extend_from_slice(b"\n8.8.8.8\n");
        std::fs::write(&l2, &long).unwrap();
        let (r, e) = read_netset(l2.to_str().unwrap(), "");
        assert_eq!(
            (r.len(), e.as_deref()),
            (2, Some("bufio.Scanner: token too long"))
        );
        let missing = dir.join("none.netset");
        let (r, e) = read_netset(missing.to_str().unwrap(), "");
        assert!(
            r.is_empty()
                && e.unwrap()
                    .ends_with("none.netset: no such file or directory")
        );

        let c = ReputationChecker::new();
        assert!(!load_iprep(&c, files(&l1, &l2), &ListState::default()));
        assert_eq!(c.check(b"5.6.7.8"), ReputationLevel::Block);
        assert_eq!(
            c.check(b"9.9.9.9"),
            ReputationLevel::Challenge,
            "partial level 2 ranges installed"
        );
        assert_eq!(c.check(b"7.7.7.9"), ReputationLevel::Challenge);
        assert_eq!(
            c.check(b"8.8.8.8"),
            ReputationLevel::Clean,
            "past the failing line"
        );
        // Level 1 failing on a later load keeps the cached level 1 list.
        std::fs::write(&l1, &long).unwrap();
        std::fs::write(&l2, "9.9.9.9\n").unwrap();
        assert!(!load_iprep(&c, files(&l1, &l2), &ListState::default()));
        assert_eq!(c.check(b"5.6.7.8"), ReputationLevel::Block);
        assert_eq!(
            c.check(b"7.7.7.9"),
            ReputationLevel::Clean,
            "level 2 reloaded whole"
        );
        assert!(load_iprep(&c, files(&l2, &l2), &ListState::default()));
    }

    #[test]
    fn a_crawler_source_that_fails_counts_as_a_failed_refresh() {
        let answer = |status: &str, body: &str| {
            format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        };
        let list = r#"{"prefixes":[{"ipv4Prefix":"66.249.64.0/27"}]}"#;
        let (good, _seen, _hold) = provider(answer("200 OK", list), false);
        let c = VerifiedBotChecker::new();
        let sources = |second: &str| {
            vec![
                ("Googlebot".into(), good.clone()),
                ("Bingbot".into(), second.into()),
            ]
        };
        assert!(refresh_good_bots(&c, sources(&good)));
        for (status, body) in [("429 Too Many Requests", list), ("200 OK", "{}")] {
            let (url, _seen, _hold) = provider(answer(status, body), false);
            assert!(!refresh_good_bots(&c, sources(&url)), "{status} {body}");
        }
    }

    #[tokio::test]
    async fn a_download_loads_the_lists_again() {
        static DOWNLOADS: tokio::sync::Notify = tokio::sync::Notify::const_new();
        let (tx, mut ran) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(keep_loaded(move || tx.send(()).is_ok(), &DOWNLOADS));
        ran.recv().await.expect("the first load");
        DOWNLOADS.notify_waiters();
        tokio::time::timeout(Duration::from_secs(10), ran.recv())
            .await
            .expect("a second load")
            .expect("the loop runs");
    }

    /// After a load that failed the next one comes within minutes, then later and later, up to the
    /// period of a load that went well.
    #[tokio::test(start_paused = true)]
    async fn a_failed_load_is_tried_again_sooner() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (tx, mut ran) = tokio::sync::mpsc::unbounded_channel();
        let runs = Arc::new(AtomicUsize::new(0));
        static NONE: tokio::sync::Notify = tokio::sync::Notify::const_new();
        let load = move || {
            let _ = tx.send(());
            runs.fetch_add(1, Ordering::SeqCst) == 10
        };
        tokio::spawn(keep_loaded(load, &NONE));
        let mut last = None;
        let mut minutes = Vec::new();
        for _ in 0..13 {
            ran.recv().await.unwrap();
            let now = tokio::time::Instant::now();
            if let Some(last) = last.replace(now) {
                minutes.push((now - last).as_secs() / 60);
            }
        }
        assert_eq!(
            minutes,
            [5, 10, 20, 40, 80, 160, 320, 640, 1280, 1440, 1440, 5]
        );
    }

    fn files<'a>(l1: &'a std::path::Path, l2: &'a std::path::Path) -> [(&'a str, &'a str); 2] {
        [(l1.to_str().unwrap(), ""), (l2.to_str().unwrap(), "")]
    }

    /// Without a download, the lists of the security data directory are used; a downloaded list is
    /// not replaced by them.
    #[test]
    fn a_failed_download_reads_the_lists_of_the_data_directory() {
        let dir =
            crate::test_dir::TestDir::new(&format!("wafio-iprep-kept-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("firehol")).unwrap();
        let l1 = dir.join("firehol/firehol_level1.netset");
        std::fs::write(&l1, "5.6.7.8\n").unwrap();
        std::fs::write(dir.join("firehol/firehol_level2.netset"), "9.9.9.9\n").unwrap();
        // Nothing listens on port 1.
        let lost = [
            ("", "http://127.0.0.1:1/firehol_level1.netset"),
            ("", "http://127.0.0.1:1/firehol_level2.netset"),
        ];
        let state = ListState {
            data_dir: dir.to_str().unwrap().to_string(),
            ..Default::default()
        };
        let c = ReputationChecker::new();
        assert!(!load_iprep(&c, lost, &state), "the download is tried again");
        assert_eq!(c.check(b"5.6.7.8"), ReputationLevel::Block);
        assert_eq!(c.check(b"9.9.9.9"), ReputationLevel::Challenge);
        // A file that was updated is read at the next try.
        std::fs::write(&l1, "1.1.1.1\n").unwrap();
        assert!(!load_iprep(&c, lost, &state));
        assert_eq!(c.check(b"1.1.1.1"), ReputationLevel::Block);

        let answer = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n2.2.2.2\n";
        let (url, _seen, _hold) = provider(answer.into(), false);
        load_iprep(&c, [("", url.as_str()), lost[1]], &state);
        assert_eq!(c.check(b"2.2.2.2"), ReputationLevel::Block);
        load_iprep(&c, lost, &state);
        assert_eq!(c.check(b"2.2.2.2"), ReputationLevel::Block);
        assert_eq!(c.check(b"1.1.1.1"), ReputationLevel::Clean);

        let without = ReputationChecker::new();
        assert!(!load_iprep(&without, lost, &ListState::default()));
        assert_eq!(without.check(b"5.6.7.8"), ReputationLevel::Clean);
    }

    /// A status other than 200, or a body without an address, leaves the list in use.
    #[test]
    fn a_failed_download_keeps_the_list() {
        for answer in [
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 10\r\nConnection: close\r\n\r\n1.2.3.4/32",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ] {
            let (url, _seen, _hold) = provider(answer.into(), false);
            let c = ReputationChecker::new();
            c.load_partial(
                parse_netset_partial(b"5.6.7.8\n", None),
                (vec![], None),
                false,
            );
            c.load_partial(read_netset("", &url), (vec![], None), false);
            assert_eq!(c.check(b"5.6.7.8"), ReputationLevel::Block, "{answer}");
            assert_eq!(c.check(b"1.2.3.4"), ReputationLevel::Clean, "{answer}");
        }
    }

    /// A local siteverify provider: reads one request, sends `answer`, then closes the connection
    /// or, with `hold`, keeps it open until the returned sender is dropped.
    fn provider(answer: Vec<u8>, hold: bool) -> (String, mpsc::Receiver<String>, mpsc::Sender<()>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://127.0.0.1:{}/siteverify",
            l.local_addr().unwrap().port()
        );
        let (seen_tx, seen_rx) = mpsc::channel();
        let (hold_tx, hold_rx) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let _ = seen_tx.send(read_request(&mut s));
                let _ = s.write_all(&answer);
                if hold {
                    let _ = hold_rx.recv();
                }
            }
        });
        (url, seen_rx, hold_tx)
    }

    /// The request head and, by Content-Length, its body.
    fn read_request(s: &mut std::net::TcpStream) -> String {
        let (mut raw, mut buf) = (Vec::new(), [0u8; 4096]);
        loop {
            let n = s.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&raw);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let want = head
                    .lines()
                    .find_map(|l| {
                        let l = l.to_ascii_lowercase();
                        l.strip_prefix("content-length:")?
                            .trim()
                            .parse::<usize>()
                            .ok()
                    })
                    .unwrap_or(0);
                if body.len() >= want {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    fn json_answer(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn production() -> Captcha {
        Captcha {
            timeout: SITEVERIFY_TIMEOUT,
        }
    }

    fn verify(url: &str, captcha: &Captcha) -> bool {
        verify_captcha(url, b"tok", b"sec", b"203.0.113.7", captcha)
    }

    #[test]
    fn siteverify_reads_the_success_flag() {
        let (url, seen, _hold) = provider(json_answer(r#"{"success":true}"#), false);
        assert!(verify(&url, &production()), "success:true was not accepted");
        let req = seen.recv().unwrap();
        assert!(req.starts_with("POST /siteverify HTTP/1.1"), "{req}");
        assert!(
            req.ends_with("remoteip=203.0.113.7&response=tok&secret=sec"),
            "{req}"
        );
        for (body, what) in [
            (r#"{"success":false}"#, "success:false"),
            ("not json", "a body that is not JSON"),
        ] {
            let (url, _seen, _hold) = provider(json_answer(body), false);
            assert!(!verify(&url, &production()), "{what} was accepted");
        }
        // No token or no secret never reaches the network.
        let c = production();
        assert!(!verify_captcha("http://127.0.0.1:1/", b"", b"sec", b"", &c));
        assert!(!verify_captcha("http://127.0.0.1:1/", b"tok", b"", b"", &c));
    }

    /// A provider that never answers must not hold the visitor's request: the call ends at the
    /// timeout and counts as not verified.
    #[test]
    fn siteverify_slow_headers_time_out() {
        let (url, _seen, _hold) = provider(Vec::new(), true);
        let t = std::time::Instant::now();
        let slow = Captcha {
            timeout: Duration::from_millis(150),
        };
        assert!(
            !verify(&url, &slow),
            "a provider that never answered verified"
        );
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }

    /// The timeout also covers a body that stalls after the headers.
    #[test]
    fn siteverify_slow_body_times_out() {
        let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"success\":true".to_vec();
        let (url, _seen, _hold) = provider(partial, true);
        let t = std::time::Instant::now();
        let slow = Captcha {
            timeout: Duration::from_millis(150),
        };
        assert!(!verify(&url, &slow), "a body that never finished verified");
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }

    /// A success answer padded past the cap is refused, so the provider cannot make the agent
    /// buffer an arbitrary body; the same answer within the cap passes.
    #[test]
    fn siteverify_oversized_answer_is_refused() {
        let pad = "a".repeat(64 * 1024);
        let big = format!(r#"{{"success":true,"pad":"{pad}"}}"#);
        let (url, _seen, _hold) = provider(json_answer(&big), false);
        assert!(
            !verify(&url, &production()),
            "an answer over the cap was accepted"
        );
        let small = format!(r#"{{"success":true,"pad":"{}"}}"#, &pad[..1024]);
        let (url, _seen, _hold) = provider(json_answer(&small), false);
        assert!(
            verify(&url, &production()),
            "a small success answer was refused"
        );
    }

    #[test]
    fn siteverify_bounds() {
        assert_eq!(SITEVERIFY_TIMEOUT, Duration::from_secs(5));
        assert_eq!(MAX_SITEVERIFY_BODY, 64 * 1024);
    }

    #[test]
    fn challenge_limit_settings_log_text_for_invalid_values() {
        use wafio_agent_pages::challenge_replay::parse_cookie_network_limit;
        use wafio_agent_pages::challenge_verify_limit::parse_verify_limit;
        let name = "WAFIO_CHALLENGE_VERIFY_MAX_PER_MIN";
        for (raw, want) in [("", 120), ("0", 0), ("30", 30), (" 5 ", 5)] {
            assert_eq!(
                challenge_limit_setting(name, raw, parse_verify_limit),
                (want, None),
                "{raw:?}"
            );
        }
        assert_eq!(
            challenge_limit_setting(name, "x", parse_verify_limit),
            (
                120,
                Some(
                    r#"[wafio-waf-agent] ignoring invalid WAFIO_CHALLENGE_VERIFY_MAX_PER_MIN="x"; using 120"#
                        .to_string()
                )
            )
        );
        assert_eq!(
            challenge_limit_setting(
                "WAFIO_CHALLENGE_COOKIE_MAX_NETWORKS",
                "-1",
                parse_cookie_network_limit
            ),
            (
                8,
                Some(
                    r#"[wafio-waf-agent] ignoring invalid WAFIO_CHALLENGE_COOKIE_MAX_NETWORKS="-1"; using 8"#
                        .to_string()
                )
            )
        );
    }

    #[test]
    fn whole_seconds_text_formats_hours_minutes_seconds() {
        use std::time::Duration;
        assert_eq!(super::whole_seconds_text(Duration::from_secs(60)), "1m0s");
        assert_eq!(
            super::whole_seconds_text(Duration::from_secs(3600)),
            "1h0m0s"
        );
        assert_eq!(super::whole_seconds_text(Duration::from_secs(5)), "5s");
    }
}

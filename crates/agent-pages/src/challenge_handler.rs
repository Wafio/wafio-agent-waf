//! The challenge handler: when to challenge, which page to serve, the IP reputation block
//! page and `POST /_wafio/challenge/verify`. Framework-free: the proxy fills
//! `ChallengeRequest` from the request and writes `PageResponse` back.

use crate::browser_check::{
    CheckReport, Gate, IssuedCookie, Outcome, check_can_show, cookie_fits, decide,
    has_cookie_rules, installed_version, is_file, judge, script_of, takes_a_page,
};
use crate::challenge::*;
use crate::challenge_replay::{
    LOWER_SECONDS, cookie_network_allowed, hold_second_network, lower_id_over, record_token_spent,
    use_lower_page,
};
use crate::challenge_verify_limit::count_wrong_answer;
use crate::crypto::{fill_random_bytes, hex_encode};
use crate::good_bots::{GoodBotMatch, Skip};
use crate::goodbot::{Crawler, VerifiedBotChecker};
use std::cell::Cell;
use std::sync::atomic::AtomicBool;
use wafio_bytetext::strings::{contains, eq_ignore_case, to_lowercase, trim_whitespace};
use wafio_bytetext::url::{escape_query_component, first_query_value, parse_query};
use wafio_domain::Headers;
use wafio_domain::json_text::{Value, key_matches, parse};
use wafio_engine_api::{BotLevel, BotScore, ButtonAsk, CheckFacts, MAX_CHECK_ANSWER_BYTES};

/// The request fields the challenge gate reads (header values: first value, "" when absent).
#[derive(Clone, Copy, Debug, Default)]
pub struct ChallengeRequest<'a> {
    /// The app ID of the serving route: every token and cookie is bound to it, "" outside
    /// a route.
    pub scope: &'a [u8],
    /// The decoded, normalised path.
    pub path: &'a [u8],
    /// The request target.
    pub request_target: &'a [u8],
    pub user_agent: &'a [u8],
    pub accept: &'a [u8],
    pub x_requested_with: &'a [u8],
    pub sec_ch_ua: &'a [u8],
    pub accept_language: &'a [u8],
    pub sec_fetch_mode: &'a [u8],
    pub sec_fetch_site: &'a [u8],
    pub x_forwarded_proto: &'a [u8],
    /// The [`CHALLENGE_COOKIE`] cookie.
    pub challenge_cookie: &'a [u8],
    /// Whether the request came over TLS.
    pub over_tls: bool,
    /// Whether the visit is known to have come over plain HTTP, where a browser sends no Client
    /// Hints and no fetch metadata.
    pub plain_http: bool,
    /// Whether the client connected over a local socket (agent-io client_ip).
    pub local_socket_client: bool,
    /// The POST body (verify endpoint only).
    pub submitted_body: &'a [u8],
    /// `proxy_config.verify_crawler_addresses` of the route.
    pub verify_crawler_addresses: bool,
    /// The Host the request names.
    pub host: &'a [u8],
    /// The ID of this request, shown on the check's pages. Every call for one request takes the
    /// same ID.
    pub request_id: &'a [u8],
    /// Set once the page of this request is counted. Every call for one request takes the same
    /// flag: a cookie of lower worth uses one page for a request. None counts every call.
    pub page_counted: Option<&'a AtomicBool>,
    pub method: &'a [u8],
    pub sec_fetch_dest: &'a [u8],
    pub websocket: bool,
    /// All headers of the request, for the judge of the browser check (verify endpoint).
    pub headers: Option<&'a Headers>,
    /// The application has answered this `GET` with an HTML document: the second question after
    /// [`Gate::IfHtml`].
    pub html_answer: bool,
    /// `proxy_config.bot_block` of the route. None, as in stored applications: the check treats
    /// visitors as before the bot score and only records. Set, to either value: its verdict
    /// counts, and "only on bot detection" goes by the score.
    pub bot_block: Option<bool>,
    /// The bot score of this request; None without one.
    pub score: Option<&'a BotScore>,
    /// The score counts for the application and takes nothing from this visitor: `bot_exempt`
    /// holds it, or a proven good bot leaves the score out. "Only on bot detection" then lets the
    /// request pass, whatever its headers say.
    pub score_lets_through: bool,
    /// The good bot entries that hold of this request.
    pub good_bot: Option<GoodBotMatch<'a>>,
}

/// What the handler wrote to the response. `content_type` None = never set;
/// headers in the order they were set (a second set replaces).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageResponse {
    pub status: u16,
    pub content_type: Option<&'static str>,
    pub headers: Vec<(&'static str, Vec<u8>)>,
    /// `Set-Cookie` value.
    pub set_cookie: Option<Vec<u8>>,
    pub body: Vec<u8>,
    /// A challenge page for a client that names a search engine crawler and is outside that
    /// crawler's published addresses.
    pub crawler_address_refused: bool,
    /// What the browser check made of a verify request; None for every other answer.
    pub check: Option<CheckReport>,
}

impl Default for PageResponse {
    fn default() -> Self {
        PageResponse {
            status: 200,
            content_type: None,
            headers: Vec::new(),
            set_cookie: None,
            body: Vec::new(),
            crawler_address_refused: false,
            check: None,
        }
    }
}

impl PageResponse {
    fn replace_header(&mut self, k: &'static str, v: &[u8]) {
        if let Some(h) = self
            .headers
            .iter_mut()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
        {
            h.1 = v.to_vec();
        } else {
            self.headers.push((k, v.to_vec()));
        }
    }

    /// Marks an answer of a challenge: not for search indexes, and told apart from the answers of
    /// the application.
    pub(crate) fn mark_challenge_answer(&mut self) {
        self.replace_header("X-Robots-Tag", b"noindex");
        self.replace_header("X-WAFio-Mitigated", b"challenge");
    }

    fn html_page(&mut self, page: Vec<u8>, nosniff: bool) {
        self.status = 200;
        self.content_type = Some("text/html; charset=utf-8");
        self.replace_header("Cache-Control", b"no-store, no-cache, must-revalidate");
        if nosniff {
            self.replace_header("X-Content-Type-Options", b"nosniff");
            // In a frame of another site the cookie (SameSite=Lax) would not be sent, so the check could not end there.
            self.replace_header("X-Frame-Options", b"SAMEORIGIN");
        }
        self.body = page;
    }
}

/// Outbound CAPTCHA verification, done by the caller's HTTP client.
pub trait CaptchaVerifier {
    /// POSTs `application/x-www-form-urlencoded` body to url; the response body, or None
    /// on a transport or read error, a timeout, or an answer longer than the verifier accepts.
    fn submit_form(&self, url: &str, body: &[u8]) -> Option<Vec<u8>>;
}

pub(crate) const NON_PAGE_EXTENSIONS: [&[u8]; 20] = [
    b".css", b".js", b".mjs", b".png", b".jpg", b".jpeg", b".gif", b".webp", b".svg", b".ico",
    b".woff", b".woff2", b".ttf", b".eot", b".otf", b".map", b".mp4", b".mp3", b".ogg", b".webm",
];

const BOT_USER_AGENT_PATTERN: [&[u8]; 44] = [
    b"curl/",
    b"wget/",
    b"python-requests",
    b"python-urllib",
    b"python/",
    b"go-http-client/",
    b"java/",
    b"apache-httpclient",
    b"okhttp/",
    b"libwww-perl",
    b"lwp-",
    b"scrapy/",
    b"httpx/",
    b"aiohttp/",
    b"urllib3/",
    b"http.rb/",
    b"faraday/",
    b"axios/",
    b"got/",
    b"node-fetch/",
    b"superagent/",
    b"grpc-go/",
    b"grpc-java/",
    b"postman-runtime",
    b"insomnia/",
    b"pycurl",
    b"playwright",
    b"puppeteer",
    b"selenium",
    b"headlesschrome",
    b"phantomjs",
    b"colly",
    b"undici",
    b"resty",
    b"gptbot",
    b"chatgpt-user",
    b"claudebot",
    b"anthropic-ai",
    b"bytespider",
    b"ccbot",
    b"perplexitybot",
    b"diffbot",
    b"facebookbot",
    b"amazonbot",
];
const BOT_UA_TAIL: [&[u8]; 3] = [b"omgilibot", b"youbot", b"applebot-extended"];

/// Header heuristics for trigger "on_bot_detect".
pub fn looks_automated(req: &ChallengeRequest) -> bool {
    let ua = to_lowercase(req.user_agent);
    if ua.is_empty() {
        return true;
    }
    if BOT_USER_AGENT_PATTERN
        .iter()
        .chain(BOT_UA_TAIL.iter())
        .any(|p| contains(&ua, p))
    {
        return true;
    }
    let sec_ch_ua = to_lowercase(req.sec_ch_ua);
    if contains(&sec_ch_ua, b"headlesschrome") || contains(&ua, b"headlesschrome") {
        return true;
    }
    if req.accept_language.is_empty() {
        return true;
    }
    let is_browser_ua = contains(&ua, b"mozilla/")
        && (contains(&ua, b"chrome/")
            || contains(&ua, b"firefox/")
            || contains(&ua, b"safari/")
            || contains(&ua, b"edg/"));
    !req.plain_http
        && is_browser_ua
        && req.sec_fetch_mode.is_empty()
        && req.sec_fetch_site.is_empty()
        && sec_ch_ua.is_empty()
}

/// Internal paths, non-HTML Accept, XHR, static assets.
pub fn can_skip_challenge(req: &ChallengeRequest) -> bool {
    if req.path.starts_with(b"/_wafio/") {
        return true;
    }
    if !req.accept.is_empty() && !contains(req.accept, b"text/html") {
        return true;
    }
    if eq_ignore_case(req.x_requested_with, b"XMLHttpRequest") {
        return true;
    }
    is_file(req.path)
}

fn redirect_or_uri(redirect_to: &[u8], req: &ChallengeRequest) -> Vec<u8> {
    let r = if redirect_to.is_empty() {
        req.request_target
    } else {
        redirect_to
    };
    if r.is_empty() {
        b"/".to_vec()
    } else {
        r.to_vec()
    }
}

/// A challenge page, with the status the project chose.
fn challenge_page(resp: &mut PageResponse, cfg: &ChallengeSettings, page: Vec<u8>) {
    resp.html_page(page, true);
    resp.status = cfg.check_page_status();
}

/// Which visitors of a new check page are asked to press. `moved`: the check runs again for a
/// visitor whose cookie was made for another User-Agent or network.
fn button_for(cfg: &ChallengeSettings, req: &ChallengeRequest, moved: bool) -> ButtonAsk {
    let with_button = cfg.type_ == CHALLENGE_TYPE_CLICK_PUZZLE;
    if req.bot_block.is_none() {
        if with_button {
            ButtonAsk::Always
        } else {
            ButtonAsk::Never
        }
    } else if req.score.is_some_and(|s| s.button) {
        ButtonAsk::Always
    } else if moved {
        ButtonAsk::Never
    } else if with_button {
        ButtonAsk::Always
    } else {
        ButtonAsk::InDoubt
    }
}

/// What one new check page is for.
struct NewCheck<'a> {
    button: ButtonAsk,
    /// The ID of the cookie the answer renews.
    renew: Option<Vec<u8>>,
    /// The page counts towards the three rounds of a browser that never gets through.
    counted: bool,
    redirect_to: &'a [u8],
}

fn serve_check(
    resp: &mut PageResponse,
    req: &ChallengeRequest,
    cfg: &ChallengeSettings,
    client_ip: &[u8],
    new: NewCheck<'_>,
    now: i64,
) {
    let mut seed = [0; 16];
    if fill_random_bytes(&mut seed).is_err() {
        return;
    }
    let own_page = cfg.check_page().1;
    let (script, version) = script_of(&seed, new.button, own_page);
    // An application without the bot score keeps the difficulty it stored.
    let bits = match cfg.pow_difficulty {
        stored if req.bot_block.is_none() && stored > 0 => stored,
        _ => STANDARD_POW_DIFFICULTY,
    };
    let token = CheckToken {
        expiry: now + NONCE_LIFETIME,
        seed,
        bits,
        version,
        button: new.button,
        own_page,
        renew: new.renew,
        client: Client::new(&cfg.secret_key, req.user_agent, client_ip),
    }
    .issue(&cfg.secret_key, req.scope);
    let form = CheckForm {
        token: &token,
        salt: &hex_encode(&seed),
        bits,
        redirect: &redirect_or_uri(new.redirect_to, req),
        script: &script,
        button: new.button != ButtonAsk::Never,
        counted: new.counted,
    };
    challenge_page(resp, cfg, render_check_page(cfg, req.request_id, &form));
}

fn serve_captcha(
    resp: &mut PageResponse,
    req: &ChallengeRequest,
    cfg: &ChallengeSettings,
    redirect_to: &[u8],
    now: i64,
    turnstile: bool,
) {
    let Ok(nonce) = issue_challenge_nonce(&cfg.secret_key, now) else {
        return;
    };
    let redirect_to = redirect_or_uri(redirect_to, req);
    let page = if turnstile {
        render_turnstile_page(cfg.site_key.as_bytes(), &nonce, &redirect_to)
    } else {
        render_hcaptcha_page(cfg.site_key.as_bytes(), &nonce, &redirect_to)
    };
    challenge_page(resp, cfg, page);
}

pub fn respond_with_turnstile(
    resp: &mut PageResponse,
    req: &ChallengeRequest,
    cfg: &ChallengeSettings,
    redirect_to: &[u8],
    now: i64,
) {
    serve_captcha(resp, req, cfg, redirect_to, now, true);
}

pub fn respond_with_hcaptcha(
    resp: &mut PageResponse,
    req: &ChallengeRequest,
    cfg: &ChallengeSettings,
    redirect_to: &[u8],
    now: i64,
) {
    serve_captcha(resp, req, cfg, redirect_to, now, false);
}

/// Why the interactive gate is asked to challenge; it decides which exemptions still apply.
/// Whatever the reason, the app must have the challenge enabled, clients that cannot solve it,
/// local clients (`allow_local_ips`) and holders of a valid cookie are never challenged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengeReason {
    /// The pre-WAF bot gate: the app's trigger and the good-bot exemptions apply.
    BotGate,
    /// A custom rule asked for a challenge: skips the trigger only, so a real browser is
    /// challenged under `on_bot_detect` while verified good bots stay exempt.
    CustomRule,
    /// An IP reputation hit: skips the trigger and the good-bot exemptions.
    IpReputation,
}

/// Whether the client passes as a good bot: a published crawler address, or a User-Agent of the
/// allowlist. With `verify_crawler_addresses`, an entry that names a crawler also needs that
/// crawler's address; the second value says that an address was refused for that. Without
/// `name_is_enough`, a User-Agent counts only from the crawler's published address.
fn is_good_bot(
    req: &ChallengeRequest,
    cfg: &ChallengeSettings,
    client_ip: &[u8],
    good_bot_ips: Option<&VerifiedBotChecker>,
    name_is_enough: bool,
    now: i64,
) -> (bool, bool) {
    let listed = good_bot_ips.is_some_and(|g| g.is_verified_bot_address(client_ip));
    let refused = Cell::new(false);
    let named = match good_bot_ips.filter(|_| req.verify_crawler_addresses) {
        None => cfg.matches_good_bot(req.user_agent, |_| true),
        Some(ranges) => cfg.matches_good_bot(req.user_agent, |c| {
            let passes = ranges.crawler_passes(req.scope, req.host, c, client_ip, now);
            refused.set(refused.get() || !passes);
            passes
        }),
    };
    let counts = named
        && (name_is_enough
            || good_bot_ips.is_some_and(|g| on_published_list(g, req.user_agent, client_ip)));
    (listed || counts, refused.get())
}

/// The address is on the published list of every crawler the client names, and it names one.
fn on_published_list(ranges: &VerifiedBotChecker, ua: &[u8], client_ip: &[u8]) -> bool {
    let mut named = Crawler::ALL
        .into_iter()
        .filter(|c| c.named_in(ua))
        .peekable();
    named.peek().is_some() && named.all(|c| ranges.crawler_address(c, client_ip) == Some(true))
}

/// What the cookie of a request says about it.
enum Held {
    /// No cookie that counts here.
    No,
    Passes,
    /// A cookie of lower worth on a request whose answer may turn out not to be a page.
    IfHtml,
    /// Made for another User-Agent or network: the check runs again for the same ID.
    Moved(Vec<u8>),
    /// A cookie of lower worth without a page left: the page is checked again.
    UsedUp(Vec<u8>),
}

fn accepts_html(req: &ChallengeRequest) -> bool {
    contains(req.accept, b"text/html")
}

/// The cookie of the request. Simulation mode ignores it, so that the page always shows.
fn held(req: &ChallengeRequest, cfg: &ChallengeSettings, client_ip: &[u8], now: i64) -> Held {
    if cfg.simulation {
        return Held::No;
    }
    let Some(c) = decode_challenge_cookie(
        &cfg.secret_key,
        req.scope,
        req.challenge_cookie,
        cfg.cookie_lifetime_secs(),
        now,
    ) else {
        return Held::No;
    };
    // Without the bot score, and for posts and script requests, so that nothing a visitor typed
    // is lost, a cookie counts from any User-Agent and up to the limit of networks.
    if !has_cookie_rules(req, cfg) || !check_can_show(req, Some(cfg)) {
        return if cookie_network_allowed(&c.id, c.expiry, client_ip) {
            Held::Passes
        } else {
            Held::No
        };
    }
    let old = c.lower && now >= c.issued + LOWER_SECONDS;
    let client = Client::new(&cfg.secret_key, req.user_agent, client_ip);
    if old {
        Held::UsedUp(c.id)
    } else if !cookie_fits(&c, &client) {
        Held::Moved(c.id)
    } else if !c.lower {
        Held::Passes
    } else if !accepts_html(req) && !req.html_answer {
        Held::IfHtml
    } else if use_lower_page(&c.id, c.issued, req.page_counted) {
        Held::Passes
    } else {
        Held::UsedUp(c.id)
    }
}

/// "Only on bot detection": by the score where the application has it, else by the headers.
fn bot_detected(req: &ChallengeRequest) -> bool {
    match (req.bot_block, req.score) {
        (Some(_), Some(score)) => score.level != BotLevel::Clear,
        _ => looks_automated(req),
    }
}

/// Whether a request is challenged, and how.
pub fn check_gate(
    req: &ChallengeRequest,
    cfg: Option<&ChallengeSettings>,
    client_ip: &[u8],
    reason: ChallengeReason,
    good_bot_ips: Option<&VerifiedBotChecker>,
    now: i64,
) -> Gate {
    let Some(cfg) = cfg.filter(|c| c.enabled) else {
        return Gate::Pass;
    };
    if req.path.starts_with(b"/_wafio/")
        || cfg.allow_local_ips.unwrap_or(true) && req.local_socket_client
    {
        return Gate::Pass;
    }
    let every_visitor = reason == ChallengeReason::BotGate && cfg.trigger != "on_bot_detect";
    let mut score_only = reason == ChallengeReason::BotGate && !every_visitor;
    let mut crawler_address_refused = false;
    if reason != ChallengeReason::IpReputation {
        let good_bot =
            |name_is_enough| is_good_bot(req, cfg, client_ip, good_bot_ips, name_is_enough, now);
        // Without a score to decide by, a name passes the check of every visitor.
        let no_score = req.bot_block.is_none() || every_visitor && req.score.is_none();
        let (passes, refused) = good_bot(no_score);
        let entry = req.good_bot.map(|b| b.skip_challenge);
        let named = every_visitor && entry == Some(Skip::Named);
        if passes || entry == Some(Skip::Proven) || named && no_score {
            return Gate::Pass;
        }
        // With one, it leaves out only the check of every visitor: the score still decides.
        score_only |= every_visitor && !no_score && (named || good_bot(true).0);
        crawler_address_refused = refused;
    }
    if score_only && (req.score_lets_through || !bot_detected(req)) {
        return Gate::Pass;
    }
    // A path that ends like a file may be answered with a page: the answer decides.
    if req.bot_block.is_some() && !req.html_answer && is_file(req.path) && takes_a_page(req) {
        return Gate::IfHtml;
    }
    // With the bot score, a request that can show the check gets it when it gets a page, whatever
    // it says it accepts.
    let shows = req.bot_block.is_some() && check_can_show(req, Some(cfg));
    // The score alone challenges only what can show the check; the rest is recorded.
    let records = req.bot_block.is_some() && score_only && !shows && !is_file(req.path);
    if !shows && !records && can_skip_challenge(req) {
        return Gate::Pass;
    }
    let (moved, renew) = match held(req, cfg, client_ip, now) {
        Held::Passes => return Gate::Pass,
        Held::IfHtml => return Gate::IfHtml,
        Held::Moved(id) => (true, Some(id)),
        Held::UsedUp(id) => (false, Some(id)),
        Held::No => (false, None),
    };
    if records {
        return Gate::NotShown;
    }
    if shows && !req.html_answer && !accepts_html(req) {
        return Gate::IfHtml;
    }
    let request_uri = sanitize_redirect_target(req.request_target);
    let mut resp = PageResponse {
        crawler_address_refused,
        ..Default::default()
    };
    match cfg.type_.as_str() {
        CHALLENGE_TYPE_TURNSTILE => respond_with_turnstile(&mut resp, req, cfg, &request_uri, now),
        CHALLENGE_TYPE_HCAPTCHA => respond_with_hcaptcha(&mut resp, req, cfg, &request_uri, now),
        _ => {
            let new = NewCheck {
                button: button_for(cfg, req, moved),
                renew,
                counted: true,
                redirect_to: &request_uri,
            };
            serve_check(&mut resp, req, cfg, client_ip, new, now);
        }
    }
    resp.mark_challenge_answer();
    Gate::Page(resp)
}

/// Some(response) when a challenge was served (do not proxy).
pub fn challenge_if_required(
    req: &ChallengeRequest,
    cfg: Option<&ChallengeSettings>,
    client_ip: &[u8],
    reason: ChallengeReason,
    good_bot_ips: Option<&VerifiedBotChecker>,
    now: i64,
) -> Option<PageResponse> {
    match check_gate(req, cfg, client_ip, reason, good_bot_ips, now) {
        Gate::Page(page) => Some(page),
        Gate::Pass | Gate::IfHtml | Gate::NotShown => None,
    }
}

/// 403 in the configured format; `remote_ip` is the remote address as text.
pub fn respond_ip_reputation_block(
    cfg: Option<&ChallengeSettings>,
    remote_ip: &[u8],
) -> PageResponse {
    let mut resp = PageResponse {
        status: 403,
        ..Default::default()
    };
    resp.replace_header("Cache-Control", b"no-store, no-cache, must-revalidate");
    resp.replace_header("X-Content-Type-Options", b"nosniff");
    resp.replace_header("X-Frame-Options", b"SAMEORIGIN");
    let format = cfg.map_or("", |c| c.ip_rep_block_format.as_str());
    let custom = |f: fn(&ChallengeSettings) -> &String| {
        cfg.map(f).filter(|s| !s.is_empty()).map(|s| s.as_bytes())
    };
    match format {
        "json" => {
            let tmpl = custom(|c| &c.custom_ip_rep_block_json)
                .unwrap_or(STOCK_IP_REP_BLOCK_JSON.as_bytes());
            resp.content_type = Some("application/json; charset=utf-8");
            resp.body = wafio_bytetext::strings::replace_all(
                tmpl,
                b"{{WAFIO_IP}}",
                &crate::block_response::escape_for_json(remote_ip),
            );
        }
        "xml" => {
            let tmpl =
                custom(|c| &c.custom_ip_rep_block_xml).unwrap_or(STOCK_IP_REP_BLOCK_XML.as_bytes());
            resp.content_type = Some("application/xml; charset=utf-8");
            resp.body = wafio_bytetext::strings::replace_all(
                tmpl,
                b"{{WAFIO_IP}}",
                &crate::block_response::escape_for_xml(remote_ip),
            );
        }
        _ => {
            resp.content_type = Some("text/html; charset=utf-8");
            resp.body = match custom(|c| &c.custom_ip_rep_block_html) {
                Some(t) => wafio_bytetext::strings::replace_all(t, b"{{WAFIO_IP}}", remote_ip),
                None => crate::templates::IP_REP_BLOCK_DEFAULT_HTML
                    .as_bytes()
                    .to_vec(),
            };
        }
    }
    resp
}

/// Caps the verify form before it is parsed: the answer of the check, and 16 KiB for the other
/// fields.
pub const MAX_VERIFY_BODY_BYTES: usize = MAX_CHECK_ANSWER_BYTES + (16 << 10);

/// How long the agent holds an answer on the slow way.
const SLOW_SECONDS: i64 = 10;

fn refuse_body(resp: &mut PageResponse, status: u16, body: &[u8]) {
    resp.status = status;
    resp.body = body.to_vec();
}

/// Handles `POST /_wafio/challenge/verify`; `req.scope` is the app ID of the
/// serving route (every token and cookie is bound to it). An answer that passes gets a signed
/// cookie and goes back to the page it came from; in simulation mode a success page shows
/// instead. Any other answer gets the next page of the check or says why there is none.
pub fn process_verify_request(
    req: &ChallengeRequest,
    cfg: Option<&ChallengeSettings>,
    client_ip: &[u8],
    captcha: &dyn CaptchaVerifier,
    now: i64,
) -> PageResponse {
    let mut resp = PageResponse::default();
    let Some(cfg) = cfg.filter(|c| c.enabled) else {
        refuse_body(&mut resp, 404, b"not found");
        return resp;
    };
    resp.mark_challenge_answer();
    if req.submitted_body.len() > MAX_VERIFY_BODY_BYTES {
        count_wrong_answer(client_ip, now);
        refuse_body(&mut resp, 413, b"payload too large");
        return resp;
    }
    let (params, err) = parse_query(req.submitted_body);
    if err.is_some() {
        count_wrong_answer(client_ip, now);
        refuse_body(&mut resp, 400, b"bad request");
        return resp;
    }
    let get = |k: &[u8]| first_query_value(&params, k);
    let token = get(b"token");
    let redirect_to = sanitize_redirect_target(get(b"redirect"));
    let turnstile = match cfg.type_.as_str() {
        CHALLENGE_TYPE_TURNSTILE => true,
        CHALLENGE_TYPE_HCAPTCHA => false,
        _ => {
            let form = Answer {
                token,
                solution: get(b"solution"),
                answer: get(b"answer"),
                redirect_to: &redirect_to,
            };
            verify_check(&mut resp, req, cfg, client_ip, &form, now);
            return resp;
        }
    };
    let confirm = if turnstile {
        confirm_turnstile_token
    } else {
        confirm_hcaptcha_token
    };
    if !confirm(token, cfg.secret_key.as_bytes(), client_ip, captcha) {
        count_wrong_answer(client_ip, now);
        serve_captcha(&mut resp, req, cfg, &redirect_to, now, turnstile);
        return resp;
    }
    let client = Client::new(&cfg.secret_key, req.user_agent, client_ip);
    grant(
        &mut resp,
        req,
        cfg,
        &client,
        &client.net,
        None,
        false,
        &redirect_to,
        now,
    );
    resp
}

/// What the form of our own check carries.
struct Answer<'a> {
    token: &'a [u8],
    solution: &'a [u8],
    answer: &'a [u8],
    redirect_to: &'a [u8],
}

fn verify_check(
    resp: &mut PageResponse,
    req: &ChallengeRequest,
    cfg: &ChallengeSettings,
    client_ip: &[u8],
    form: &Answer<'_>,
    now: i64,
) {
    // With the bot score a page holds for the User-Agent it was made for. An answer from another
    // network is taken, and the cookie gets both: a visitor whose way out has two would never
    // pass otherwise.
    let bound = req.bot_block.is_some();
    let client = Client::new(&cfg.secret_key, req.user_agent, client_ip);
    // A new page where an answer cannot be taken. It sends itself again, so it is counted.
    let start_over = |resp: &mut PageResponse| {
        let new = NewCheck {
            button: button_for(cfg, req, false),
            renew: None,
            counted: true,
            redirect_to: form.redirect_to,
        };
        serve_check(resp, req, cfg, client_ip, new, now);
    };
    let wrong = |resp: &mut PageResponse| {
        count_wrong_answer(client_ip, now);
        start_over(resp);
    };

    if form.token.starts_with(SlowToken::PREFIX) {
        let taken = SlowToken::read(&cfg.secret_key, req.scope, form.token, now)
            .filter(|s| now >= s.not_before && record_token_spent(form.token, s.expiry, now));
        let Some(slow) = taken else {
            return wrong(resp);
        };
        // A page and its answer used two networks: the wait ends on one of them.
        let third = slow.page_net != slow.client.net
            && client.net != slow.client.net
            && client.net != slow.page_net;
        if bound && (client.ua != slow.client.ua || third) {
            return start_over(resp);
        }
        let second = if client.net == slow.client.net {
            &slow.page_net
        } else {
            &slow.client.net
        };
        let cookie = grant(
            resp,
            req,
            cfg,
            &client,
            second,
            slow.renew,
            slow.lower,
            form.redirect_to,
            now,
        );
        resp.check = Some(CheckReport {
            cookie,
            ..Default::default()
        });
        return;
    }
    let Some(token) = CheckToken::read(&cfg.secret_key, req.scope, form.token, now) else {
        return wrong(resp);
    };
    // A page of an agent with another check, or for another client, is no wrong answer.
    if token.version.is_some_and(|v| v != installed_version())
        || bound && client.ua != token.client.ua
    {
        return start_over(resp);
    }
    let salt = hex_encode(&token.seed);
    let solved =
        parse_int(form.solution, 10).is_some_and(|n| check_pow_solution(&salt, n, token.bits));
    if !solved || !record_token_spent(form.token, token.expiry, now) {
        return wrong(resp);
    }
    if form.answer.len() > MAX_CHECK_ANSWER_BYTES {
        count_wrong_answer(client_ip, now);
        return refuse_body(resp, 413, b"payload too large");
    }
    let no_headers = Headers::default();
    let facts = CheckFacts {
        headers: req.headers.unwrap_or(&no_headers),
        https: is_https(req),
        button: token.button,
        own_page: token.own_page,
    };
    let judged = judge(token.version, &token.seed, &facts, form.answer);
    let mut outcome = decide(&judged, token.button, !bound);
    let new_lower = token.renew.is_none()
        && matches!(
            outcome,
            Outcome::Cookie { lower: true } | Outcome::Slow { lower: true }
        );
    if new_lower && lower_id_over(client_ip, now) {
        outcome = Outcome::Slow { lower: true };
    }
    let passes = matches!(outcome, Outcome::Cookie { .. } | Outcome::Slow { .. });
    let mut report = CheckReport {
        refused: matches!(outcome, Outcome::Program | Outcome::TryAgain),
        would_refuse: passes
            && (judged.would_refuse
                || !bound
                    && matches!(
                        decide(&judged, token.button, false),
                        Outcome::Program | Outcome::TryAgain
                    )),
        signs: judged.signs,
        cookie: None,
    };
    match outcome {
        Outcome::Cookie { lower } => {
            report.cookie = grant(
                resp,
                req,
                cfg,
                &client,
                &token.client.net,
                token.renew,
                lower,
                form.redirect_to,
                now,
            );
        }
        Outcome::Slow { lower } => {
            let slow = SlowToken {
                expiry: now + NONCE_LIFETIME,
                not_before: now + SLOW_SECONDS,
                renew: token.renew,
                lower,
                client,
                page_net: token.client.net,
            };
            let Ok(slow) = slow.issue(&cfg.secret_key, req.scope) else {
                return;
            };
            let page = render_slow_page(cfg, req.request_id, &slow, form.redirect_to);
            challenge_page(resp, cfg, page);
        }
        Outcome::Ask => {
            let new = NewCheck {
                button: ButtonAsk::Always,
                renew: token.renew,
                counted: false,
                redirect_to: form.redirect_to,
            };
            serve_check(resp, req, cfg, client_ip, new, now);
        }
        Outcome::Program => refuse(
            resp,
            req,
            cfg,
            "program",
            "This browser is controlled by a program, so the page stays closed.",
            form.redirect_to,
        ),
        Outcome::TryAgain => refuse(
            resp,
            req,
            cfg,
            "again",
            "The check did not pass. Try again with a mouse, a finger or a keyboard.",
            form.redirect_to,
        ),
        Outcome::Wrong => return wrong(resp),
    }
    resp.check = Some(report);
}

fn refuse(
    resp: &mut PageResponse,
    req: &ChallengeRequest,
    cfg: &ChallengeSettings,
    name: &str,
    text: &str,
    redirect_to: &[u8],
) {
    let page = render_refusal_page(cfg, req.request_id, name, text, redirect_to);
    challenge_page(resp, cfg, page);
}

/// The cookie and the way back to the page. While the application simulates, only a page that
/// says the check passed.
#[allow(clippy::too_many_arguments)]
fn grant(
    resp: &mut PageResponse,
    req: &ChallengeRequest,
    cfg: &ChallengeSettings,
    client: &Client,
    second: &[u8],
    renew: Option<Vec<u8>>,
    lower: bool,
    redirect_to: &[u8],
    now: i64,
) -> Option<IssuedCookie> {
    if cfg.simulation {
        respond_simulation_success(resp, redirect_to);
        return None;
    }
    let new = renew.is_none();
    let id = match renew {
        Some(id) => id,
        None => new_cookie_id().ok()?,
    };
    if second != client.net {
        hold_second_network(&id, now, second);
    }
    let val = issue_cookie(
        &cfg.secret_key,
        req.scope,
        &id,
        lower,
        client,
        cfg.cookie_lifetime_secs(),
        now,
    );
    resp.set_cookie = Some(challenge_set_cookie(
        &val,
        cfg.cookie_ttl_sec,
        is_https(req),
    ));
    resp.status = 302;
    resp.replace_header("Location", redirect_to);
    resp.replace_header("Cache-Control", b"no-store");
    resp.body = Vec::new();
    Some(IssuedCookie {
        id: String::from_utf8_lossy(&id).into_owned(),
        new,
        lower,
    })
}

/// Whether the visitor is known to use HTTPS. Behind proxies the first item of
/// `X-Forwarded-Proto` names the visitor's own scheme.
fn is_https(req: &ChallengeRequest) -> bool {
    let first = req.x_forwarded_proto.split(|&c| c == b',').next();
    req.over_tls || eq_ignore_case(trim_whitespace(first.unwrap_or_default()), b"https")
}

pub fn respond_simulation_success(resp: &mut PageResponse, redirect_to: &[u8]) {
    resp.html_page(render_simulation_page(redirect_to), false);
}

/// The `Set-Cookie` value of the challenge cookie (key, value, max-age, path, HttpOnly,
/// secure, SameSite=Lax).
pub fn challenge_set_cookie(value: &[u8], max_age: i64, secure: bool) -> Vec<u8> {
    let mut c = format!("{CHALLENGE_COOKIE}=").into_bytes();
    c.extend_from_slice(value);
    if max_age != 0 {
        c.extend_from_slice(format!("; max-age={}", max_age.max(0)).as_bytes());
    }
    c.extend_from_slice(b"; path=/; HttpOnly");
    if secure {
        c.extend_from_slice(b"; secure");
    }
    c.extend_from_slice(b"; SameSite=Lax");
    c
}

pub const TURNSTILE_VERIFY_URL: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
pub const HCAPTCHA_VERIFY_URL: &str = "https://api.hcaptcha.com/siteverify";

/// The verify form: secret, response and remoteip, urlencoded (keys sorted).
pub fn captcha_form_body(token: &[u8], secret: &[u8], remote_ip: &[u8]) -> Vec<u8> {
    [
        b"remoteip=".as_slice(),
        &escape_query_component(remote_ip),
        b"&response=",
        &escape_query_component(token),
        b"&secret=",
        &escape_query_component(secret),
    ]
    .concat()
}

/// The `success` flag of the JSON answer, false on any error.
pub fn captcha_success(data: &[u8]) -> bool {
    let Ok(doc) = parse(data) else { return false };
    let Value::Object(fields) = doc else {
        return false;
    };
    let mut success = false;
    for (k, v) in &fields {
        if key_matches(k, "success") {
            match v {
                Value::Bool(b) => success = *b,
                Value::Null => {}
                _ => return false,
            }
        }
    }
    success
}

/// Posts the widget token to a provider's siteverify endpoint and reports its success flag. Any
/// failure (transport, timeout, answer too long, bad JSON) is "not verified". Both providers
/// go through here; the verifier decides the time and size bounds.
pub fn verify_captcha(
    url: &str,
    token: &[u8],
    secret: &[u8],
    remote_ip: &[u8],
    captcha: &dyn CaptchaVerifier,
) -> bool {
    if token.is_empty() || secret.is_empty() {
        return false;
    }
    captcha
        .submit_form(url, &captcha_form_body(token, secret, remote_ip))
        .is_some_and(|d| captcha_success(&d))
}

pub fn confirm_turnstile_token(
    token: &[u8],
    secret: &[u8],
    remote_ip: &[u8],
    captcha: &dyn CaptchaVerifier,
) -> bool {
    verify_captcha(TURNSTILE_VERIFY_URL, token, secret, remote_ip, captcha)
}

pub fn confirm_hcaptcha_token(
    token: &[u8],
    secret: &[u8],
    remote_ip: &[u8],
    captcha: &dyn CaptchaVerifier,
) -> bool {
    verify_captcha(HCAPTCHA_VERIFY_URL, token, secret, remote_ip, captcha)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoCaptcha;
    impl CaptchaVerifier for NoCaptcha {
        fn submit_form(&self, _: &str, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }

    /// Behind a balancer, a page of an agent with another check may be answered here.
    #[test]
    fn a_page_of_another_version_of_the_check_starts_over() {
        let cfg = ChallengeSettings {
            enabled: true,
            type_: CHALLENGE_TYPE_JS.into(),
            secret_key: "not-a-secret".into(),
            ..Default::default()
        };
        // Without an engine the version is 0.
        for (version, passes) in [(Some(99), false), (Some(0), true), (None, true)] {
            let token = CheckToken {
                expiry: 100,
                seed: [1; 16],
                bits: 0,
                version,
                button: ButtonAsk::Never,
                own_page: false,
                renew: None,
                client: Client::new(&cfg.secret_key, b"", b"192.0.2.99"),
            }
            .issue(&cfg.secret_key, b"");
            let body = [
                b"token=",
                &escape_query_component(&token)[..],
                b"&solution=0",
            ]
            .concat();
            let req = ChallengeRequest {
                submitted_body: &body,
                ..Default::default()
            };
            let r = process_verify_request(&req, Some(&cfg), b"192.0.2.99", &NoCaptcha, 10);
            assert_eq!(r.set_cookie.is_some(), passes, "{version:?}");
            // And it is no wrong answer, however often it comes.
            if !passes {
                for _ in 0..200 {
                    process_verify_request(&req, Some(&cfg), b"192.0.2.98", &NoCaptcha, 10);
                }
                assert!(crate::challenge_verify_limit::verify_post_allowed(
                    b"192.0.2.98",
                    10
                ));
            }
        }
    }
}

//! The bot score and the good bot entries of one request: what the model is asked and told, what
//! the app's switches make of the score, and what the request's events carry of both.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use wafio_agent_io::client_ip::{is_client_address_header, is_direct_local_client};
use wafio_agent_pages::block_response::add_request_id;
use wafio_agent_pages::browser_check::{HeldCookie, check_can_show, look_at_cookie};
use wafio_agent_pages::challenge_handler::{ChallengeReason, ChallengeRequest};
use wafio_agent_pages::good_bots::{GoodBotMatch, Skip};
use wafio_application::deps::engine::{on_allow_list, on_block_list};
use wafio_domain::ip_address::{IpAddress, parse_ip_address};
use wafio_domain::{ANALYZE_METHOD_BOT, AnalysisResult, Headers};
use wafio_engine_api::{
    AnswerContent, BotAnswer, BotFacts, BotLevel, BotModel, BotScore, LoginAttempt, LoginResult,
};

use crate::cache;
use crate::config::Route;
use crate::decision::{DecisionEvent, now_unix};
use crate::proxy::Shared;
use crate::redirect::app_path;
use crate::request::InboundRequest;
use crate::response::OutboundResponse;
use crate::signed_in::{has_session_cookie, session_cookie};

use super::gate::{bot_block_for, challenge_request};

/// The header that names the request on a block or check page.
pub(crate) const REQUEST_ID_HEADER: &str = "X-WAFio-Request-Id";

/// The line about hidden addresses is logged for an app once in this time.
const HIDDEN_AGAIN: Duration = Duration::from_secs(3600);

/// The longest start of a streamed answer to a login post that is read for a password field.
pub(super) const LOGIN_ANSWER_BYTES: usize = 1 << 20;

/// What the request says of itself, read before the pipeline borrows it field by field.
#[derive(Clone, Default)]
pub(super) struct Seen {
    client: Option<IpAddr>,
    https: bool,
    ja4: String,
    websocket: bool,
    untrusted_address_header: bool,
    own_list: bool,
    false_crawler: bool,
    name_let_through: bool,
    no_page_limits: bool,
    check_can_show: bool,
    accepts_html: bool,
    signed_in: bool,
    /// `bot_exempt` holds the visitor: the score only records.
    exempt: bool,
    /// The check's cookie of the request, when the check is on.
    cookie: Option<HeldCookie>,
}

impl Seen {
    fn facts<'a>(
        &'a self,
        app_id: &'a str,
        (method, path, headers): (&'a [u8], &'a [u8], &'a Headers),
        login_post: bool,
        html_answer: bool,
    ) -> Option<BotFacts<'a>> {
        Some(BotFacts {
            app_id,
            client: self.client?,
            now: Instant::now(),
            method,
            path,
            headers,
            https: self.https,
            ja4: &self.ja4,
            websocket: self.websocket,
            login_post,
            html_answer,
            check_can_show: self.check_can_show,
            own_list: self.own_list,
            false_crawler: self.false_crawler,
            untrusted_address_header: self.untrusted_address_header,
            cookie_id: self.cookie.as_ref().map(|c| c.id.as_str()),
            name_let_through: self.name_let_through,
            no_page_limits: self.no_page_limits,
        })
    }
}

/// Reads the request, and finds the good bot entries that hold of it.
pub(super) fn see<'a>(
    shared: &Shared,
    route: &'a Route,
    req: &InboundRequest,
    peer: &IpAddress,
    remote: &str,
    ws: bool,
) -> (Seen, Option<GoodBotMatch<'a>>) {
    let exec = &route.analysis;
    let trusted = cache::trusts(route, peer);
    let https = req.tls.is_some() || (trusted && cache::is_https(req));
    let client: Option<IpAddr> = remote.parse().ok();
    let good_bot = client.and_then(|client| {
        exec.good_bots
            .find(client, &req.user_agent, https, |name| req.peek(name))
    });
    let mut seen = Seen {
        client,
        https,
        signed_in: has_session_cookie(req, &route.session),
        exempt: !route.proxy_config.bot_exempt.is_empty()
            && client
                .and_then(|c| parse_ip_address(c.to_string().as_bytes()).ok())
                .is_some_and(|c| route.proxy_config.bot_exempts(&c, now_unix())),
        ..Default::default()
    };
    let websocket = ws || crate::websocket::is_websocket_upgrade_request(req);
    if let Some(check) = exec.challenge.as_ref().filter(|c| c.enabled) {
        let asked = ChallengeRequest {
            websocket,
            // The record of a cookie goes by the rules the gate takes it by.
            bot_block: bot_block_for(route, seen.exempt),
            ..challenge_request(
                req,
                &route.app_id,
                is_direct_local_client(peer, remote),
                b"",
            )
        };
        // Only a look: what the cookie is worth changes where the gate decides.
        seen.cookie = look_at_cookie(&asked, check, remote.as_bytes(), now_unix());
        seen.check_can_show = check_can_show(&asked, Some(check));
    }
    let Some(client) = client.filter(|_| shared.bot_model.is_some()) else {
        return (seen, good_bot);
    };
    let (ja4, ja3) = super::read_client_fingerprints(req, route, peer);
    let ua: &[u8] = &req.user_agent;
    // The older allowlists go by what the client says of itself, so they are weak entries.
    let allowed = exec
        .analyze
        .bot_protection
        .as_ref()
        .is_some_and(|c| on_allow_list(c, ua, &ja3, &ja4));
    let listed = allowed
        || exec
            .challenge
            .as_ref()
            .is_some_and(|c| c.enabled && c.matches_good_bot(ua, |_| true));
    seen.own_list = !allowed
        && exec
            .own_bot_lists
            .as_ref()
            .is_some_and(|c| on_block_list(c, ua, &ja3, &ja4));
    seen.name_let_through = listed || good_bot.is_some_and(|m| m.skip_score == Skip::Named);
    seen.no_page_limits = good_bot.is_some_and(|m| m.skip_page_limits != Skip::No);
    seen.untrusted_address_header =
        !trusted && req.headers.keys().any(|k| is_client_address_header(k));
    // Asked whatever follows, so that the real crawlers are seen.
    let crawler = shared
        .good_bots
        .as_ref()
        .filter(|_| route.proxy_config.verify_crawler_addresses)
        .and_then(|v| {
            let app = route.app_id.as_bytes();
            v.google_crawler(app, &req.host, ua, client, &exec.good_bots, now_unix())
        });
    // Not with an address the agent does not take from its header: a real crawler behind a CDN
    // that is not trusted would be called false.
    seen.false_crawler = crawler.is_some_and(|c| c.false_crawler)
        && !seen.untrusted_address_header
        && shared.crawler_lists_current.load(Ordering::Relaxed);
    seen.ja4 = String::from_utf8_lossy(&ja4).into_owned();
    seen.websocket = websocket;
    seen.accepts_html = req
        .peek("Accept")
        .to_ascii_lowercase()
        .windows(9)
        .any(|w| w == b"text/html");
    (seen, good_bot)
}

/// One request as the bot score knows it. Dropping it counts the request: whatever happened to
/// it, the model hears of every request it scored.
pub(super) struct Bot<'a> {
    shared: &'a Shared,
    route: &'a Route,
    /// None without a model, and for a good bot whose proof takes the score off.
    model: Option<&'a dyn BotModel>,
    good_bot: Option<GoodBotMatch<'a>>,
    seen: Seen,
    method: &'a [u8],
    path: &'a [u8],
    headers: &'a Headers,
    /// Made when first asked for.
    id: OnceLock<String>,
    /// A cookie of the check of lower worth has counted the request's page.
    page_counted: AtomicBool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    score: Option<BotScore>,
    /// For a login post: the account and what came of it.
    login: Option<(Vec<u8>, LoginResult)>,
    html_answer: bool,
    sent: bool,
    status: Option<u16>,
    content: AnswerContent,
    /// What the agent adds to the signs of the score.
    signs: Vec<&'static str>,
    request_id: String,
    /// The gate sent the check: whatever cookie the request holds did not let it through.
    check_shown: bool,
    /// The check is to be asked again if the answer is a page, and for what reason.
    if_html: Option<ChallengeReason>,
    /// The check a monitoring app did not show: whether it named a crawler outside its addresses.
    would_check: Option<bool>,
    /// The body of the answer tells the model of the request, when it ends.
    handed_on: bool,
}

/// A panic of the model is caught: the request goes on without it.
fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(f))
        .map_err(|_| crate::metrics::count_agent_panic())
        .ok()
}

fn content_of(content_type: &[u8]) -> AnswerContent {
    let media = content_type
        .split(|&c| c == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii()
        .to_ascii_lowercase();
    match media.as_slice() {
        b"text/html" | b"application/xhtml+xml" => AnswerContent::Html,
        b"application/json" => AnswerContent::Json,
        m if m.ends_with(b"+json") => AnswerContent::Json,
        _ => AnswerContent::Other,
    }
}

/// The path a redirect to `to` leads to from the path `from`.
fn redirect_path(to: &[u8], from: &[u8]) -> Vec<u8> {
    let end = to.iter().position(|&c| c == b'?' || c == b'#');
    let to = &to[..end.unwrap_or(to.len())];
    // `//host/path` and `scheme://host/path`.
    let after_host = to.strip_prefix(b"//").or_else(|| {
        let at = memchr::memmem::find(to, b"://")?;
        (!to[..at].contains(&b'/')).then(|| &to[at + 3..])
    });
    if let Some(rest) = after_host {
        let path = rest.iter().position(|&c| c == b'/').map(|i| &rest[i..]);
        return path.unwrap_or(b"/").to_vec();
    }
    if to.is_empty() {
        return from.to_vec();
    }
    if to.starts_with(b"/") {
        return to.to_vec();
    }
    let folder = from.iter().rposition(|&c| c == b'/').map_or(0, |i| i + 1);
    [&from[..folder], to.strip_prefix(b"./").unwrap_or(to)].concat()
}

/// Whether the answer sets a session cookie with a value the request did not send.
fn new_session_cookie(route: &Route, req: &InboundRequest, head: &OutboundResponse) -> bool {
    head.cookie_lines().any(|(_, line)| {
        let pair = line.split(|&c| c == b';').next().unwrap_or_default();
        let Some(at) = pair.iter().position(|&c| c == b'=') else {
            return false;
        };
        let (name, value) = (pair[..at].trim_ascii(), pair[at + 1..].trim_ascii());
        session_cookie(name, &route.session) && !value.is_empty() && value != req.cookie(name)
    })
}

/// Whether the HTML of an answer, or its start, asks for a password.
fn asks_for_password(head: &OutboundResponse, body: &[u8]) -> bool {
    let codings: Vec<&[u8]> = head
        .peek(b"Content-Encoding")
        .map(|v| v.split(|&c| c == b',').map(<[u8]>::trim_ascii))
        .into_iter()
        .flatten()
        .filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case(b"identity"))
        .collect();
    // Of a long page only the start is looked at, as it arrived and unpacked; of a page that is
    // cut off, what unpacks of it.
    let body = &body[..body.len().min(LOGIN_ANSWER_BYTES)];
    wafio_bodyinspect::decode_what_unpacks(body, &codings, LOGIN_ANSWER_BYTES as i64)
        .is_some_and(|html| holds_password_field(&html))
}

/// A `type` attribute that says `password`, quoted or not, in either case, with the white space
/// HTML allows around `=`. `type` begins an attribute, and a value without quotes ends where one
/// does. Searched where it lies.
fn holds_password_field(html: &[u8]) -> bool {
    memchr::memchr_iter(b'=', html).any(|at| {
        let named = html[..at]
            .trim_ascii_end()
            .split_last_chunk::<4>()
            .is_some_and(|(before, name)| {
                name.eq_ignore_ascii_case(b"type")
                    && before.last().is_none_or(|&c| {
                        c.is_ascii_whitespace() || matches!(c, b'/' | b'"' | b'\'')
                    })
            });
        if !named {
            return false;
        }
        let mut value = html[at + 1..].trim_ascii_start();
        let quote = value.first().copied().filter(|c| matches!(c, b'"' | b'\''));
        value = &value[usize::from(quote.is_some())..];
        value.split_first_chunk::<8>().is_some_and(|(word, after)| {
            word.eq_ignore_ascii_case(b"password")
                && match quote {
                    Some(quote) => after.first() == Some(&quote),
                    None => after
                        .first()
                        .is_none_or(|&c| c.is_ascii_whitespace() || c == b'>'),
                }
        })
    })
}

/// What came of a login post, by the answer to it: it failed with a `4xx`, when the visitor is
/// sent back to the same page, or gets a page that asks for a password again; it worked when the
/// visitor is sent elsewhere with a new session cookie. `body` is the answer's, or its start.
pub(super) fn login_result(
    route: &Route,
    req: &InboundRequest,
    head: &OutboundResponse,
    body: &[u8],
) -> LoginResult {
    match head.status {
        400..=499 => LoginResult::Failed,
        300..=399 => {
            let Some(to) = head.peek(b"Location") else {
                return LoginResult::Unknown;
            };
            let to = redirect_path(to, &req.original_path);
            let referer = req.peek("Referer");
            let back = to == req.original_path
                || to == req.forward_path
                || to == app_path(route, req)
                || (!referer.is_empty() && to == redirect_path(referer, &req.original_path));
            if back {
                LoginResult::Failed
            } else if new_session_cookie(route, req, head) {
                LoginResult::Worked
            } else {
                LoginResult::Unknown
            }
        }
        200 if content_of(head.content_type()) == AnswerContent::Html
            && asks_for_password(head, body) =>
        {
            LoginResult::Failed
        }
        _ => LoginResult::Unknown,
    }
}

/// A new cookie of the check counts for the address that passed.
pub(super) fn new_cookie(shared: &Shared, app_id: &str, remote: &str) {
    if let Some(model) = shared.bot_model.as_deref()
        && let Ok(client) = remote.parse()
    {
        guarded(|| model.new_cookie(app_id, client, Instant::now()));
    }
}

/// Ten letters and digits that tell one request from another. No secret: a random key of the
/// process and a count, so that asking for one costs no system call.
pub(super) fn new_request_id() -> String {
    const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    static MADE: AtomicU64 = AtomicU64::new(0);
    let mut n = KEY.hash_one(MADE.fetch_add(1, Ordering::Relaxed));
    (0..10)
        .map(|_| {
            let c = ALPHABET[(n % 62) as usize] as char;
            n /= 62;
            c
        })
        .collect()
}

/// Whether an answer is a page: an HTML document, or a range of one, and not a redirect or a
/// download.
fn is_document(head: &OutboundResponse) -> bool {
    content_of(head.content_type()) == AnswerContent::Html
        && !matches!(head.status, 100..=199 | 204 | 300..=399)
        && !head.peek(b"Content-Disposition").is_some_and(|d| {
            d.trim_ascii_start()
                .get(..10)
                .is_some_and(|kind| kind.eq_ignore_ascii_case(b"attachment"))
        })
}

impl<'a> Bot<'a> {
    pub fn new(
        shared: &'a Shared,
        route: &'a Route,
        (seen, good_bot): (Seen, Option<GoodBotMatch<'a>>),
        method: &'a [u8],
        path: &'a [u8],
        headers: &'a Headers,
    ) -> Self {
        let proven = good_bot.is_some_and(|m| m.skip_score == Skip::Proven);
        let bot = Bot {
            shared,
            route,
            model: shared.bot_model.as_deref().filter(|_| !proven),
            good_bot,
            seen,
            method,
            path,
            headers,
            id: OnceLock::new(),
            page_counted: AtomicBool::new(false),
            state: Mutex::default(),
        };
        bot.rescore(&mut bot.lock());
        bot
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn facts(&self, login_post: bool, html_answer: bool) -> Option<BotFacts<'_>> {
        let request = (self.method, self.path, self.headers);
        self.seen
            .facts(&self.route.app_id, request, login_post, html_answer)
    }

    /// Asks the model, again once more is known of the request.
    fn rescore(&self, state: &mut State) {
        let Some(model) = self.model else { return };
        let Some(facts) = self.facts(state.login.is_some(), state.html_answer) else {
            return;
        };
        state.score = guarded(|| model.score(&facts));
        if state.score.as_ref().is_some_and(|s| s.addresses_hidden) {
            self.note_hidden_addresses();
        }
    }

    fn note_hidden_addresses(&self) {
        let mut said = self
            .shared
            .addresses_hidden
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if said
            .get(&self.route.app_id)
            .is_some_and(|at| at.elapsed() < HIDDEN_AGAIN)
        {
            return;
        }
        said.insert(self.route.app_id.clone(), Instant::now());
        tracing::warn!(
            "[bot score] app {:?}: most requests come from local or proxy addresses, so what clients did before is not counted. A proxy in front must be in trusted_proxies and send the visitor's address.",
            self.route.app_id
        );
    }

    pub fn scored(&self) -> bool {
        self.lock().score.is_some()
    }

    /// The body of a post says that it logs somebody in.
    pub fn login_post(&self, account: Vec<u8>) {
        let mut state = self.lock();
        state.login = Some((account, LoginResult::Unknown));
        self.rescore(&mut state);
    }

    pub fn is_login_post(&self) -> bool {
        self.lock().login.is_some()
    }

    pub fn login_result(&self, result: LoginResult) {
        if let Some((_, r)) = self.lock().login.as_mut() {
            *r = result;
        }
    }

    /// A login post answered with a `200` page whose body is on its way: only the body says
    /// whether the login failed. The model is then told when it ends, and until then counts the
    /// login as open.
    pub fn login_in_body(&self, head: &OutboundResponse) -> Option<LateLogin> {
        if head.status != 200 || content_of(head.content_type()) != AnswerContent::Html {
            return None;
        }
        self.model?;
        let model = self.shared.bot_model.clone()?;
        let mut state = self.lock();
        state.score.as_ref()?;
        let account = state.login.as_ref()?.0.clone();
        state.handed_on = true;
        Some(LateLogin {
            model,
            app_id: self.route.app_id.clone(),
            seen: self.seen.clone(),
            method: self.method.to_vec(),
            path: self.path.to_vec(),
            headers: self.headers.clone(),
            html_answer: state.html_answer,
            status: head.status,
            account,
            head: head.clone(),
            start: Vec::new(),
            told: false,
        })
    }

    /// The request is about to go to the application.
    pub fn sent(&self) {
        let mut state = self.lock();
        let Some(model) = self.model.filter(|_| state.score.is_some() && !state.sent) else {
            return;
        };
        state.sent = true;
        if let Some(facts) = self.facts(state.login.is_some(), state.html_answer) {
            guarded(|| model.sent(&facts));
        }
    }

    /// What the application, the cache or the app's folder answered with. The return value says
    /// that a `GET` got a page; one that did not name `text/html` is then scored again.
    pub fn answered(&self, head: &OutboundResponse) -> bool {
        let mut state = self.lock();
        state.status = Some(head.status);
        state.content = content_of(head.content_type());
        let page = self.method == b"GET" && is_document(head);
        if page && !self.seen.accepts_html && state.score.is_some() {
            state.html_answer = true;
            self.rescore(&mut state);
        }
        page
    }

    /// The application took the connection over: a WebSocket.
    pub fn upgraded(&self) {
        self.lock().status = Some(101);
    }

    pub fn score(&self) -> Option<BotScore> {
        self.lock().score.clone()
    }

    pub fn exempt(&self) -> bool {
        self.seen.exempt
    }

    pub fn good_bot(&self) -> Option<GoodBotMatch<'a>> {
        self.good_bot
    }

    pub fn page_counted(&self) -> &AtomicBool {
        &self.page_counted
    }

    /// Adds a sign of the agent's own to the request's event.
    pub fn note(&self, sign: &'static str) {
        let mut state = self.lock();
        if !state.signs.contains(&sign) {
            state.signs.push(sign);
        }
    }

    pub fn would_check(&self, crawler_refused: bool) {
        self.lock().would_check = Some(crawler_refused);
    }

    pub fn would_have_checked(&self) -> Option<bool> {
        self.lock().would_check
    }

    pub fn ask_if_html(&self, reason: ChallengeReason) {
        self.lock().if_html = Some(reason);
    }

    /// Why the check is asked about the page that answers: the gate waited for it, or it is the
    /// page that makes the request count as a bot.
    pub fn page_check(&self) -> Option<ChallengeReason> {
        let state = self.lock();
        let counts = state.html_answer
            && state
                .score
                .as_ref()
                .is_some_and(|s| s.level != BotLevel::Clear);
        state
            .if_html
            .or_else(|| counts.then_some(ChallengeReason::BotGate))
    }

    /// The one ID of this request, for its pages, its events and every question to the check,
    /// which tells by it that it was asked about the same request.
    pub fn request_id(&self) -> String {
        self.id.get_or_init(new_request_id).clone()
    }

    /// The check goes out for the request, on a page with this ID.
    pub fn show_check(&self, id: String) {
        self.lock().check_shown = true;
        self.name_page(id);
    }

    /// A page with this ID goes out for the request: its events carry the ID too.
    pub fn name_page(&self, id: String) {
        self.lock().request_id = id;
    }

    /// The points of a request the score refuses: it counts as a bot, the app blocks bots and has
    /// not exempted the address.
    pub fn refusal(&self) -> Option<u32> {
        if self.route.proxy_config.bot_block != Some(true) || self.seen.exempt {
            return None;
        }
        let state = self.lock();
        let score = state.score.as_ref()?;
        (score.level == BotLevel::Bot).then_some(score.points)
    }

    /// Makes `verdict` the block of a request the score refuses, unless it blocks already.
    pub fn apply_refusal(&self, verdict: &mut AnalysisResult) {
        let Some(points) = self.refusal().filter(|_| verdict.action != "block") else {
            return;
        };
        verdict.action = "block".into();
        verdict.score = i64::from(points);
        verdict.categories = vec!["Bot".into()];
        verdict.analyze_method = ANALYZE_METHOD_BOT.into();
        verdict.message = b"bot detected".to_vec();
        // The page does not tell the program what gave it away; the event has the signs.
        verdict.match_detail = b"bot_score".to_vec();
        verdict.cwe = String::new();
        verdict.match_source = Vec::new();
        verdict.match_source_exact = false;
        verdict.match_value = None;
        verdict.status_code = 0;
        verdict.block_until = None;
    }

    /// A good bot by proof whose entry takes the score off it.
    pub fn proven_and_unscored(&self) -> bool {
        self.good_bot.is_some_and(|m| m.skip_score == Skip::Proven)
    }

    pub fn skips_rate_limits(&self) -> bool {
        self.good_bot
            .is_some_and(|m| m.skip_rate_limits == Skip::Proven)
    }

    /// Puts the request ID on a block or check page and into the request's events. The caller
    /// sends it in [`REQUEST_ID_HEADER`] too.
    pub fn stamp(&self, page: &mut Vec<u8>) -> String {
        let id = self.request_id();
        add_request_id(page, &id);
        self.name_page(id.clone());
        id
    }

    /// Fills in what the request's event says of bots.
    pub fn mark(&self, event: &mut DecisionEvent) {
        let state = self.lock();
        let mut signs = Vec::new();
        if let Some(score) = &state.score {
            event.bot_score = i64::from(score.points);
            signs.extend(score.signs.iter().map(ToString::to_string));
        }
        signs.extend(
            self.seen
                .cookie
                .as_ref()
                .filter(|c| c.passes && !state.check_shown)
                .map(|_| "ok.challenge".to_string()),
        );
        signs.extend(state.signs.iter().map(|s| s.to_string()));
        event.bot_signs = signs.join(",").into_bytes();
        if let Some(good_bot) = self.good_bot {
            event.good_bot = good_bot.name.as_bytes().to_vec();
        }
        event.request_id = state.request_id.clone().into_bytes();
        event.signed_in = self.seen.signed_in;
    }
}

impl Drop for Bot<'_> {
    fn drop(&mut self) {
        let state = std::mem::take(&mut *self.lock());
        let counted = state.score.is_some() && !state.handed_on;
        let Some(model) = self.model.filter(|_| counted) else {
            return;
        };
        let Some(facts) = self.facts(state.login.is_some(), state.html_answer) else {
            return;
        };
        let answer = BotAnswer {
            status: state.status,
            content: state.content,
            login: state.login.as_ref().map(|(account, result)| LoginAttempt {
                account,
                result: *result,
            }),
        };
        guarded(|| model.observe(&facts, &answer));
    }
}

/// A login post that is told to the model once the body of its answer has ended, broken off or
/// been given up.
pub(crate) struct LateLogin {
    model: Arc<dyn BotModel>,
    app_id: String,
    seen: Seen,
    method: Vec<u8>,
    path: Vec<u8>,
    headers: Headers,
    html_answer: bool,
    status: u16,
    account: Vec<u8>,
    head: OutboundResponse,
    /// The start of the body, up to [`LOGIN_ANSWER_BYTES`]. A copy: a piece that is kept holds
    /// on to the whole buffer it was read into, which may be many times its size.
    start: Vec<u8>,
    told: bool,
}

/// Adds `piece` to the start of a page, which stops at [`LOGIN_ANSWER_BYTES`].
fn keep_start(start: &mut Vec<u8>, piece: &[u8]) {
    let room = LOGIN_ANSWER_BYTES - start.len();
    start.extend_from_slice(&piece[..piece.len().min(room)]);
}

impl LateLogin {
    pub fn take(&mut self, piece: &[u8]) {
        keep_start(&mut self.start, piece);
    }

    /// Whether as much of the page is here as is looked at.
    pub fn is_full(&self) -> bool {
        self.start.len() >= LOGIN_ANSWER_BYTES
    }

    pub fn tell(&mut self) {
        if std::mem::replace(&mut self.told, true) {
            return;
        }
        let result = if asks_for_password(&self.head, &self.start) {
            LoginResult::Failed
        } else {
            LoginResult::Unknown
        };
        self.start = Vec::new();
        let request = (&self.method[..], &self.path[..], &self.headers);
        let Some(facts) = self
            .seen
            .facts(&self.app_id, request, true, self.html_answer)
        else {
            return;
        };
        let answer = BotAnswer {
            status: Some(self.status),
            content: AnswerContent::Html,
            login: Some(LoginAttempt {
                account: &self.account,
                result,
            }),
        };
        guarded(|| self.model.observe(&facts, &answer));
    }
}

impl Drop for LateLogin {
    fn drop(&mut self) {
        self.tell();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_redirect_is_read_as_the_path_it_leads_to() {
        for (to, path) in [
            (&b"/home"[..], &b"/home"[..]),
            (b"/shop/login?failed=1#f", b"/shop/login"),
            (b"https://app.test/shop/login", b"/shop/login"),
            (b"//app.test", b"/"),
            (b"login", b"/shop/login"),
            (b"./account", b"/shop/account"),
            (b"?error", b"/shop/login"),
            (b"", b"/shop/login"),
            (b"/to?next=http://x.test/", b"/to"),
        ] {
            assert_eq!(redirect_path(to, b"/shop/login"), path, "{to:?}");
        }
    }

    #[test]
    fn no_more_of_a_page_is_kept_than_is_looked_at() {
        let mut start = Vec::new();
        for _ in 0..3 {
            keep_start(&mut start, &vec![b' '; LOGIN_ANSWER_BYTES / 2 + 1]);
        }
        assert_eq!(start.len(), LOGIN_ANSWER_BYTES);
    }

    #[test]
    fn a_password_field_is_found_however_it_is_written() {
        for (html, found) in [
            (&br#"<a href="/account?tab=password">"#[..], false),
            (br#"<a href="/help?q=password-rules">"#, false),
            (br#"<input type="password">"#, true),
            (b"<INPUT TYPE='PassWord'>", true),
            (b"<input type=password>", true),
            (b"<INPUT TYPE=PASSWORD>", true),
            (br#"<input data-x=1 TyPe="password""#, true),
            (b"<input\ntype\t=\r\n \"password\">", true),
            (b"<input type = password >", true),
            (br#"<input name="p"type=password>"#, true),
            (b"<input/type=password>", true),
            (br#"<a href="/find?type=password">"#, false),
            (br#"<input data-type="password">"#, false),
            (b"input[type=password] { width: 1em }", false),
            (b"<input type=password-reset>", false),
            (br#"<input type="password-x">"#, false),
            (br#"<input name="password">"#, false),
            (br#"="password""#, false),
            (b"<input type=\"passwor", false),
            (b"password =", false),
        ] {
            assert_eq!(holds_password_field(html), found, "{html:?}");
        }
        // A page that arrives in two pieces.
        let mut start = Vec::new();
        keep_start(&mut start, b"<input ty");
        keep_start(&mut start, b"pe=password>");
        assert!(holds_password_field(&start));
    }

    #[test]
    fn of_a_long_page_the_first_mebibyte_is_looked_at() {
        let head = OutboundResponse::with(200, "text/html", Vec::new());
        let mut zipped = head.clone();
        zipped.set(b"Content-Encoding", b"gzip");
        let field = b"<input type=password>";
        let filler = vec![b' '; LOGIN_ANSWER_BYTES];
        for (page, found) in [
            ([&field[..], &filler].concat(), true),
            ([&filler[..], field].concat(), false),
        ] {
            assert_eq!(asks_for_password(&head, &page), found, "plain");
            let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
            std::io::Write::write_all(&mut gzip, &page).unwrap();
            let page = gzip.finish().unwrap();
            assert_eq!(asks_for_password(&zipped, &page), found, "gzip");
        }
    }

    #[test]
    fn of_a_packed_page_that_is_cut_off_the_start_is_looked_at() {
        let mut zipped = OutboundResponse::with(200, "text/html", Vec::new());
        zipped.set(b"Content-Encoding", b"gzip");
        let mut page = b"<input type=password>".to_vec();
        for n in 0..2000 {
            page.extend_from_slice(format!("<p>row {n}</p>").as_bytes());
        }
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        std::io::Write::write_all(&mut gzip, &page).unwrap();
        let packed = gzip.finish().unwrap();
        assert!(asks_for_password(&zipped, &packed[..packed.len() / 2]));
        assert!(!asks_for_password(&zipped, &packed[..10]));
    }

    #[test]
    fn a_download_and_a_redirect_are_no_pages() {
        let answer = |status, content_type: &str, disposition: &str| {
            let mut head = OutboundResponse::with(status, content_type, Vec::new());
            if !disposition.is_empty() {
                head.set(b"Content-Disposition", disposition.as_bytes());
            }
            is_document(&head)
        };
        assert!(answer(200, "text/html; charset=utf-8", ""));
        assert!(answer(404, "application/xhtml+xml", "inline"));
        assert!(answer(206, "text/html", ""));
        for (status, content_type, disposition) in [
            (302, "text/html", ""),
            (200, "text/html", "Attachment; filename=\"a.html\""),
            (200, "application/json", ""),
            (200, "text/event-stream", ""),
        ] {
            assert!(
                !answer(status, content_type, disposition),
                "{status} {content_type}"
            );
        }
    }

    #[test]
    fn a_request_id_is_ten_letters_and_digits() {
        let (a, b) = (new_request_id(), new_request_id());
        assert_ne!(a, b);
        assert!(
            a.len() == 10 && a.bytes().all(|c| c.is_ascii_alphanumeric()),
            "{a}"
        );
    }
}

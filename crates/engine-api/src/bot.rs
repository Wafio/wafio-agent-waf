//! The bot score: the facts of a request go in, points and the names of the signs come out. The
//! signs, their weights and what is counted between requests belong to the engine. The agent says
//! what it knows of the request and applies the outcome under the app's switches.

use std::fmt;
use std::net::IpAddr;
use std::time::Instant;

use wafio_domain::Headers;

/// The score and the counters of what clients did before. An agent makes one and keeps it across
/// bundles; a restart starts empty. Everything it keeps stays under 64 MiB whatever clients send.
///
/// The agent catches a panic of any of these calls and goes on without the score.
pub trait BotModel: Send + Sync {
    /// The score of a request. It counts nothing, so the agent may ask again once it knows more:
    /// the body of a post has been read, or a `GET` that did not name `text/html` got an HTML
    /// answer.
    fn score(&self, facts: &BotFacts<'_>) -> BotScore;

    /// A scored request is about to go to the application. Called once, right before, so that
    /// requests in flight count too.
    fn sent(&self, _facts: &BotFacts<'_>) {}

    /// Counts a request. Call it once for every request that was scored, when it is over, refused
    /// ones and ones answered with the check included. A visitor who leaves before the answer
    /// counts too: `status` is None then, and the result of a login [`LoginResult::Unknown`].
    fn observe(&self, facts: &BotFacts<'_>, answer: &BotAnswer<'_>);

    /// A visitor of `client` passed the check and got a cookie with a new ID. A cookie that is
    /// renewed under its ID is not reported.
    fn new_cookie(&self, app_id: &str, client: IpAddr, now: Instant);
}

/// What the agent knows of one request.
#[derive(Clone, Copy, Debug)]
pub struct BotFacts<'a> {
    pub app_id: &'a str,
    /// The visitor's address, after the rules for trusted proxies.
    pub client: IpAddr,
    pub now: Instant,
    pub method: &'a [u8],
    /// The decoded path, without the query.
    pub path: &'a [u8],
    pub headers: &'a Headers,
    /// True only when the visitor is known to use HTTPS.
    pub https: bool,
    /// The JA4 of the visitor's handshake, or else of the fingerprint headers; empty when there is
    /// none. Headers may give several, one on each line, and any text.
    pub ja4: &'a str,
    pub websocket: bool,
    /// A post that logs somebody in.
    pub login_post: bool,
    /// The application has answered with an HTML document, so the request is a page.
    pub html_answer: bool,
    /// The check is on and can reach this client: on this request, or in place of its HTML answer.
    /// False for a path with a file's ending, for any method but `GET`, for a WebSocket and for a
    /// request marked as a script's.
    pub check_can_show: bool,
    /// The customer's own block list names the client, or it is an AI crawler while those are
    /// blocked.
    pub own_list: bool,
    /// The client has a name of one of Google's two crawler lists and is not at their addresses,
    /// while the list is under 48 hours old and the real crawler was seen on this host name within
    /// 7 days. It counts also with `name_let_through`.
    pub false_crawler: bool,
    /// A client address header came from a proxy that is not trusted. A client can write such a
    /// header itself, so a model counts the addresses that send it, not their requests.
    pub untrusted_address_header: bool,
    /// The ID of the check's cookie, when the check is on and the request carries a valid one.
    pub cookie_id: Option<&'a str>,
    /// An entry that goes by name alone lets the client through: what it says of itself and how it
    /// connects are not judged, apart from `own_list` and `false_crawler`.
    pub name_let_through: bool,
    /// The limits on how many pages a client reads do not hold for this one.
    pub no_page_limits: bool,
}

/// How a request ended.
#[derive(Clone, Copy, Debug, Default)]
pub struct BotAnswer<'a> {
    /// The status that the application, the cache or the app's folder of static files answered
    /// with, also when the agent sent something else in its place; None when the request never got
    /// that far, or the visitor left before it did.
    pub status: Option<u16>,
    pub content: AnswerContent,
    /// For a login post: the account it named and what came of it.
    pub login: Option<LoginAttempt<'a>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AnswerContent {
    Html,
    Json,
    #[default]
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoginAttempt<'a> {
    /// Empty when no single account name could be read. The model keeps no name as text.
    pub account: &'a [u8],
    pub result: LoginResult,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LoginResult {
    Failed,
    Worked,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BotScore {
    /// The points that count; 0 when none do. It goes out as the `bot_score` of the decision.
    pub points: u32,
    /// What to do with the request. A sign that only records takes no part in it.
    pub level: BotLevel,
    pub signs: Vec<BotSign>,
    /// A visitor who passes the check now is let through, so the page that refuses offers it.
    pub check_lifts: bool,
    /// A check shown to this visitor asks for a press whatever the browser shows
    /// ([`ButtonAsk::Always`](crate::ButtonAsk::Always)).
    pub button: bool,
    /// Most requests come from local or proxy addresses, so what clients did before is not
    /// counted.
    pub addresses_hidden: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum BotLevel {
    /// Goes on.
    #[default]
    Clear,
    /// Is asked to pass the check.
    Check,
    /// Is taken for a bot.
    Bot,
}

/// One sign that was seen. Its text is an item of `bot_signs`: `name` or `name:points` without a
/// detail, `name:points:detail` with one, also for 0 points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotSign {
    pub name: &'static str,
    /// What it counts; 0 for a sign that only records.
    pub points: u32,
    /// Holds no comma.
    pub detail: String,
}

impl fmt::Display for BotSign {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)?;
        if !self.detail.is_empty() {
            // The points keep their place, or the detail would be read as them.
            write!(f, ":{}:{}", self.points, self.detail)
        } else if self.points > 0 {
            write!(f, ":{}", self.points)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::BotSign;

    #[test]
    fn the_points_are_written_when_there_are_some_and_always_before_a_detail() {
        let text = |points, detail: &str| {
            let sign = BotSign {
                name: "test.sign",
                points,
                detail: detail.into(),
            };
            sign.to_string()
        };
        assert_eq!(text(0, ""), "test.sign");
        assert_eq!(text(50, ""), "test.sign:50");
        assert_eq!(text(50, "a:b"), "test.sign:50:a:b");
        assert_eq!(text(0, "a:b"), "test.sign:0:a:b");
    }
}

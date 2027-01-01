//! Stand-ins for the bot score and the browser check. A test steers the score with markers in any
//! request header, and the verdict of the check with words in the answer.

use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

use wafio_engine_api::{
    AnswerContent, BotAnswer, BotFacts, BotLevel, BotModel, BotScore, BotSign, BrowserCheck,
    ButtonAsk, CheckFacts, CheckVerdict, Judgement, LoginResult, Press,
};

/// 50 points: the client is asked to pass the check.
pub const BOT_CHECK_MARKER: &str = "wafio-test-bot-check";
/// 100 points: the client is taken for a bot.
pub const BOT_SURE_MARKER: &str = "wafio-test-bot-sure";
/// As [`BOT_CHECK_MARKER`], but only once the application has answered with HTML.
pub const BOT_PAGE_MARKER: &str = "wafio-test-bot-page";
/// A sign that only records: it has no points and the request goes on.
pub const BOT_RECORD_MARKER: &str = "wafio-test-bot-record";
/// The check lifts the score.
pub const BOT_LIFTS_MARKER: &str = "wafio-test-bot-lifts";
/// A check shown asks for the button.
pub const BOT_BUTTON_MARKER: &str = "wafio-test-bot-button";
/// Client addresses are hidden from the agent.
pub const BOT_HIDDEN_MARKER: &str = "wafio-test-bot-hidden";
/// The model panics on the request, in `score`, `sent` and `observe`.
pub const BOT_PANIC_MARKER: &str = "wafio-test-bot-panic";

/// A call of `score`, `sent` or `observe`, with the facts copied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotCall {
    pub app_id: String,
    pub client: IpAddr,
    pub method: Vec<u8>,
    pub path: Vec<u8>,
    pub https: bool,
    pub ja4: String,
    pub websocket: bool,
    pub login_post: bool,
    pub html_answer: bool,
    pub check_can_show: bool,
    pub own_list: bool,
    pub false_crawler: bool,
    pub untrusted_address_header: bool,
    pub cookie_id: Option<String>,
    pub name_let_through: bool,
    pub no_page_limits: bool,
    /// True for a call of `sent`.
    pub sent: bool,
    /// The answer of a call of `observe`.
    pub answer: Option<BotCallAnswer>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotCallAnswer {
    pub status: Option<u16>,
    pub content: AnswerContent,
    pub login: Option<(Vec<u8>, LoginResult)>,
}

/// A score that keeps what it was asked. A test that reads the calls hands the agent its own.
#[derive(Debug, Default)]
pub struct FakeBotModel {
    calls: Mutex<Vec<BotCall>>,
    cookies: Mutex<Vec<(String, IpAddr)>>,
}

impl FakeBotModel {
    pub fn calls(&self) -> Vec<BotCall> {
        self.calls.lock().unwrap().clone()
    }

    /// The application and address of each new cookie.
    pub fn new_cookies(&self) -> Vec<(String, IpAddr)> {
        self.cookies.lock().unwrap().clone()
    }

    fn keep(&self, f: &BotFacts<'_>, sent: bool, answer: Option<BotCallAnswer>) {
        self.calls.lock().unwrap().push(BotCall {
            app_id: f.app_id.into(),
            client: f.client,
            method: f.method.to_vec(),
            path: f.path.to_vec(),
            https: f.https,
            ja4: f.ja4.into(),
            websocket: f.websocket,
            login_post: f.login_post,
            html_answer: f.html_answer,
            check_can_show: f.check_can_show,
            own_list: f.own_list,
            false_crawler: f.false_crawler,
            untrusted_address_header: f.untrusted_address_header,
            cookie_id: f.cookie_id.map(str::to_string),
            name_let_through: f.name_let_through,
            no_page_limits: f.no_page_limits,
            sent,
            answer,
        });
        assert!(!has(f, BOT_PANIC_MARKER), "{BOT_PANIC_MARKER}");
    }
}

fn has(facts: &BotFacts<'_>, marker: &str) -> bool {
    let mut values = facts.headers.values().flatten();
    values.any(|v| crate::holds(v, marker))
}

impl BotModel for FakeBotModel {
    fn score(&self, facts: &BotFacts<'_>) -> BotScore {
        self.keep(facts, false, None);
        let has = |marker| has(facts, marker);
        let (points, level) = if has(BOT_SURE_MARKER) {
            (100, BotLevel::Bot)
        } else if has(BOT_CHECK_MARKER) || (facts.html_answer && has(BOT_PAGE_MARKER)) {
            (50, BotLevel::Check)
        } else {
            (0, BotLevel::Clear)
        };
        let sign = BotSign {
            name: "test.marker",
            points,
            detail: String::new(),
        };
        BotScore {
            points,
            level,
            signs: (points > 0 || has(BOT_RECORD_MARKER))
                .then_some(sign)
                .into_iter()
                .collect(),
            check_lifts: has(BOT_LIFTS_MARKER),
            button: has(BOT_BUTTON_MARKER),
            addresses_hidden: has(BOT_HIDDEN_MARKER),
        }
    }

    fn sent(&self, facts: &BotFacts<'_>) {
        self.keep(facts, true, None);
    }

    fn observe(&self, facts: &BotFacts<'_>, answer: &BotAnswer<'_>) {
        let answer = BotCallAnswer {
            status: answer.status,
            content: answer.content,
            login: answer.login.map(|l| (l.account.to_vec(), l.result)),
        };
        self.keep(facts, false, Some(answer));
    }

    fn new_cookie(&self, app_id: &str, client: IpAddr, _now: Instant) {
        self.cookies.lock().unwrap().push((app_id.into(), client));
    }
}

/// A check that believes the answer. Its words, separated by dots: `driven`, `nobrowser`,
/// `maybedriven` or `doubtful` for the verdict (else clean); `program` or `unclear` for the press, which
/// is there with [`ButtonAsk::Always`], and with `InDoubt` when the verdict is a doubt (else a
/// person); `wouldrefuse` for a sign that only records, `again` to ask for the button once more;
/// `facts` to name in the signs what it was told of the request and the page; `panic` to panic.
#[derive(Clone, Copy, Debug, Default)]
pub struct FakeBrowserCheck;

/// The version of [`FakeBrowserCheck`].
pub const FAKE_CHECK_VERSION: u32 = 7;

impl BrowserCheck for FakeBrowserCheck {
    fn version(&self) -> u32 {
        FAKE_CHECK_VERSION
    }

    fn script(&self, seed: &[u8; 16], button: ButtonAsk, own_page: bool) -> String {
        let seed = u128::from_be_bytes(*seed);
        format!(
            "/* wafio-test-check seed={seed:032x} button={button:?} own_page={own_page} */\nfunction wafioCheck(button,done){{done('clean')}}"
        )
    }

    fn judge(&self, _seed: &[u8; 16], facts: &CheckFacts<'_>, answer: &[u8]) -> Judgement {
        let said = |word: &str| answer.split(|&c| c == b'.').any(|w| w == word.as_bytes());
        assert!(!said("panic"), "a panic of the check");
        let (verdict, sign) = if said("driven") {
            (CheckVerdict::Driven, Some("check.driven"))
        } else if said("nobrowser") {
            (CheckVerdict::NoBrowser, Some("check.no_browser"))
        } else if said("maybedriven") {
            (CheckVerdict::MaybeDriven, Some("check.maybe_driven"))
        } else if said("doubtful") {
            (CheckVerdict::Doubtful, Some("check.doubtful"))
        } else {
            (CheckVerdict::Clean, None)
        };
        let asked = match facts.button {
            ButtonAsk::Never => false,
            ButtonAsk::InDoubt => {
                matches!(verdict, CheckVerdict::MaybeDriven | CheckVerdict::Doubtful)
            }
            ButtonAsk::Always => true,
        };
        let press = asked.then(|| {
            if said("program") {
                Press::Program
            } else if said("unclear") {
                Press::Unclear
            } else {
                Press::Person
            }
        });
        let would_refuse = said("wouldrefuse");
        let told = [
            (facts.https, "check.told_https"),
            (facts.own_page, "check.told_own_page"),
            (!facts.headers.is_empty(), "check.told_headers"),
        ];
        Judgement {
            verdict,
            press,
            signs: sign
                .into_iter()
                .chain(would_refuse.then_some("check.recorded"))
                .chain(
                    told.into_iter()
                        .filter_map(|(yes, sign)| (yes && said("facts")).then_some(sign)),
                )
                .collect(),
            would_refuse,
            ask_again: said("again"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use wafio_domain::Headers;
    use wafio_engine_api::{Engine, LoginAttempt};

    fn facts<'a>(headers: &'a Headers, html_answer: bool) -> BotFacts<'a> {
        BotFacts {
            app_id: "a",
            client: IpAddr::from([203, 0, 113, 9]),
            now: Instant::now(),
            method: b"GET",
            path: b"/p",
            headers,
            https: true,
            ja4: "",
            websocket: false,
            login_post: false,
            html_answer,
            check_can_show: true,
            own_list: false,
            false_crawler: false,
            untrusted_address_header: false,
            cookie_id: None,
            name_let_through: false,
            no_page_limits: false,
        }
    }

    #[test]
    fn markers_steer_the_score_and_the_calls_are_kept() {
        let model = FakeBotModel::default();
        for (marker, plain, page) in [
            ("curl/8", (0, BotLevel::Clear), (0, BotLevel::Clear)),
            (
                BOT_CHECK_MARKER,
                (50, BotLevel::Check),
                (50, BotLevel::Check),
            ),
            (BOT_SURE_MARKER, (100, BotLevel::Bot), (100, BotLevel::Bot)),
            (BOT_PAGE_MARKER, (0, BotLevel::Clear), (50, BotLevel::Check)),
            (
                BOT_RECORD_MARKER,
                (0, BotLevel::Clear),
                (0, BotLevel::Clear),
            ),
        ] {
            let headers = Headers::from([(b"User-Agent".to_vec(), vec![marker.into()])]);
            for (html_answer, want) in [(false, plain), (true, page)] {
                let score = model.score(&facts(&headers, html_answer));
                assert_eq!((score.points, score.level), want, "{marker} {html_answer}");
                let listed = want.0 > 0 || marker == BOT_RECORD_MARKER;
                assert_eq!(score.signs.len(), usize::from(listed), "{marker}");
                assert!(score.signs.iter().all(|s| s.points == want.0), "{marker}");
            }
        }

        let headers = Headers::new();
        model.observe(
            &facts(&headers, true),
            &BotAnswer {
                status: Some(200),
                content: AnswerContent::Html,
                login: Some(LoginAttempt {
                    account: b"ana",
                    result: LoginResult::Failed,
                }),
            },
        );
        let last = model.calls().pop().unwrap();
        assert!(!last.sent);
        assert_eq!(
            last.answer.unwrap().login,
            Some((b"ana".to_vec(), LoginResult::Failed))
        );

        model.sent(&facts(&headers, false));
        let last = model.calls().pop().unwrap();
        assert!(last.sent && last.answer.is_none());

        let panics = Headers::from([(b"X-A".to_vec(), vec![BOT_PANIC_MARKER.into()])]);
        assert!(catch_unwind(AssertUnwindSafe(|| model.score(&facts(&panics, false)))).is_err());
        assert!(catch_unwind(AssertUnwindSafe(|| model.sent(&facts(&panics, false)))).is_err());

        model.new_cookie("a", IpAddr::from([203, 0, 113, 9]), Instant::now());
        assert_eq!(model.new_cookies().len(), 1);
        assert!(crate::FakeEngine.new_bot_model().is_some());
    }

    #[test]
    fn words_of_the_answer_steer_the_check() {
        let check = crate::FakeEngine.new_browser_check();
        assert_eq!(check.version(), FAKE_CHECK_VERSION);
        assert!(
            check
                .script(&[1; 16], ButtonAsk::InDoubt, true)
                .contains("button=InDoubt own_page=true")
        );
        let headers = Headers::new();
        let judge = |button, answer: &str| {
            let facts = CheckFacts {
                headers: &headers,
                https: true,
                button,
                own_page: false,
            };
            check.judge(&[1; 16], &facts, answer.as_bytes())
        };
        let said = |button, answer| {
            let j = judge(button, answer);
            (j.verdict, j.press, j.would_refuse)
        };
        use ButtonAsk::{Always, InDoubt, Never};
        use CheckVerdict::{Clean, Doubtful, Driven, MaybeDriven, NoBrowser};
        assert_eq!(said(Never, "clean"), (Clean, None, false));
        assert_eq!(said(InDoubt, "clean"), (Clean, None, false));
        assert_eq!(said(Always, "clean"), (Clean, Some(Press::Person), false));
        assert_eq!(
            said(InDoubt, "doubtful.unclear"),
            (Doubtful, Some(Press::Unclear), false)
        );
        assert_eq!(said(InDoubt, "driven"), (Driven, None, false));
        assert_eq!(said(InDoubt, "nobrowser"), (NoBrowser, None, false));
        assert!(catch_unwind(AssertUnwindSafe(|| judge(Never, "panic"))).is_err());
        assert_eq!(
            said(InDoubt, "maybedriven.program"),
            (MaybeDriven, Some(Press::Program), false)
        );
        assert_eq!(said(Always, "driven"), (Driven, Some(Press::Person), false));
        assert_eq!(said(Never, "nobrowser"), (NoBrowser, None, false));
        assert_eq!(said(Never, "wouldrefuse"), (Clean, None, true));
        assert_eq!(
            judge(Never, "doubtful.wouldrefuse").signs,
            ["check.doubtful", "check.recorded"]
        );
    }
}

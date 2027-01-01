//! The browser check: the script of one visit, and what to make of its answer. The token, the
//! proof of work, the cookie and the page around the script are the agent's.

use wafio_domain::Headers;

/// The longest answer the script sends and the agent accepts, as `judge` gets it. A form body
/// carries an answer byte for byte (see [`BrowserCheck::script`]), so the route that takes one
/// needs this much room beside its other fields.
pub const MAX_CHECK_ANSWER_BYTES: usize = 24 << 10;

/// Where the script loads its worker from, with the query `?v=<version>`. The agent serves there the
/// script of a zero seed with [`ButtonAsk::Never`], not for a customer's own page.
pub const CHECK_WORKER_PATH: &str = "/_wafio/challenge/worker.js";

/// The agent catches a panic of the check and goes on without it.
pub trait BrowserCheck: Send + Sync {
    /// Agents whose checks have the same version accept each other's pages.
    fn version(&self) -> u32;

    /// Classic JavaScript for one visit that defines `function wafioCheck(button, done)` in the
    /// global scope. The page calls it once, with null when `button` is [`ButtonAsk::Never`], else
    /// with its `<button>` element, which comes `hidden`. When the script asks for a press, it
    /// shows the button and gives it the focus. With `own_page` the page is a customer's own, whose
    /// scripts may look the button up.
    ///
    /// It calls `done(answer)` once: with `Never` as soon as it has looked; with `InDoubt` at once
    /// when the browser looks clean to it or the verdict is certain, else after the first press;
    /// with `Always` after the first press. The answer holds only ASCII letters, digits, `*`, `-`,
    /// `.` and `_`, at most [`MAX_CHECK_ANSWER_BYTES`] of them.
    ///
    /// The script loads nothing but a worker from [`CHECK_WORKER_PATH`], sets styles through `element.style` only and holds no
    /// `</script`, so it can stand in a script element of the page.
    fn script(&self, seed: &[u8; 16], button: ButtonAsk, own_page: bool) -> String;

    /// Judges the answer of the script of `seed`. What it expects follows from the seed alone. The
    /// agent has checked the token and limits the length of `answer`, which is otherwise whatever
    /// the client sent.
    fn judge(&self, seed: &[u8; 16], facts: &CheckFacts<'_>, answer: &[u8]) -> Judgement;
}

/// Which visitors the script of a page asks to press the button.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonAsk {
    /// None: the page has no button.
    Never,
    /// Those whose browser is in doubt. A clean one is not asked, nor one whose verdict is
    /// certain: no press changes that.
    InDoubt,
    /// Every one, a clean browser too.
    Always,
}

/// The request that carried an answer.
#[derive(Clone, Copy, Debug)]
pub struct CheckFacts<'a> {
    pub headers: &'a Headers,
    /// True only when the visitor is known to use HTTPS.
    pub https: bool,
    /// What the script of this page was made with, as `own_page` is.
    pub button: ButtonAsk,
    pub own_page: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgement {
    pub verdict: CheckVerdict,
    /// How the button was pressed; None when the script asked for no press: with
    /// [`ButtonAsk::Never`], and with `InDoubt` for a browser that looked clean to it or is
    /// `Driven` or `NoBrowser`. A doubt that only `judge` finds comes back that way, and the agent
    /// can then ask with [`ButtonAsk::Always`].
    pub press: Option<Press>,
    /// What the check saw, as `check.<name>` items of `bot_signs`. They carry no points, and one
    /// can be listed without counting in `verdict` or `press`: it only records.
    pub signs: Vec<&'static str>,
    /// With the signs that only record counted as well, this answer would be refused.
    /// `verdict` and `press` do not count them.
    pub would_refuse: bool,
    /// Show the button once more before this answer counts, whatever `verdict` says. It changes
    /// nothing when the answer has a press or the script asked every visitor.
    pub ask_again: bool,
}

/// What the browser showed. The first that applies, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckVerdict {
    /// Certain: a program drives the browser.
    Driven,
    /// Certain: there is no browser behind the answer.
    NoBrowser,
    /// In doubt whether a program drives the browser.
    MaybeDriven,
    /// In doubt for a weaker reason.
    Doubtful,
    Clean,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Press {
    /// Nothing in it speaks of a program.
    Person,
    /// Sent by a program. With [`CheckVerdict::MaybeDriven`] it is refused, else it takes the slow way.
    Program,
    /// It says nothing about who pressed, as with some assistive tools. It takes the slow way.
    Unclear,
}

/// The check of an agent without an engine: the proof of work is all it asks, and any press
/// passes.
pub(crate) struct PlainCheck;

impl BrowserCheck for PlainCheck {
    fn version(&self) -> u32 {
        0
    }

    fn script(&self, _seed: &[u8; 16], button: ButtonAsk, _own_page: bool) -> String {
        match button {
            ButtonAsk::Always => {
                "function wafioCheck(button,done){button.addEventListener('click',function(){done('')},{once:true});button.hidden=false;button.focus()}"
            }
            // Nothing is in doubt for this check.
            ButtonAsk::Never | ButtonAsk::InDoubt => "function wafioCheck(button,done){done('')}",
        }
        .into()
    }

    fn judge(&self, _seed: &[u8; 16], facts: &CheckFacts<'_>, _answer: &[u8]) -> Judgement {
        Judgement {
            verdict: CheckVerdict::Clean,
            press: (facts.button == ButtonAsk::Always).then_some(Press::Person),
            signs: Vec::new(),
            would_refuse: false,
            ask_again: false,
        }
    }
}

//! The boundary between the agent and the semantic detection engines.
//!
//! This crate holds what both sides must agree on: the scan configuration, the names of the findings, the
//! coverage marks and the [`Engine`] trait. The agent calls [`engine()`] and nothing else; it is the
//! no-detection engine until a binary [`install`]s another one. The engines themselves live elsewhere.

#![forbid(unsafe_code)]

pub mod bot;
pub mod browser_check;
pub mod config;
pub mod coverage;
pub mod engine;
pub mod engine_set;
pub mod inspection;
pub mod policy;
pub mod reason;
pub mod ssrf_config;
pub mod taxonomy;
pub mod tier;

pub use bot::*;
pub use browser_check::{
    BrowserCheck, ButtonAsk, CHECK_WORKER_PATH, CheckFacts, CheckVerdict, Judgement,
    MAX_CHECK_ANSWER_BYTES, Press,
};
pub use config::*;
pub use coverage::ScanCoverage;
pub use engine::{
    BotSeeds, Engine, EngineCounters, EngineInfo, FrameCoverage, FrameField, Held, NoEngine,
    ParamBaseline, ScanOutcome, ScanRequest, engine, install,
};
pub use engine_set::*;
pub use policy::*;
pub use reason::*;
pub use ssrf_config::*;
pub use taxonomy::*;
pub use tier::*;

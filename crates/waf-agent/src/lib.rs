//! wafio-waf-agent: flags, startup, control link and bundle application.

// One audited `unsafe` site in this crate carries `#[allow(unsafe_code)]`; anything new needs the same, with its reason.
#![deny(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod agent;
pub mod bundle;
pub mod cache;
pub mod challenge_key;
pub mod duration_text;
pub mod engine_lib;
pub mod executor;
pub mod fetch_data;
pub mod flags;
pub mod gaps;
pub mod hostinfo;
pub mod httpclient;
pub mod metrics;
pub mod multipart_body;
pub mod ready;
pub mod redact;
pub mod reload;
pub mod run;
pub mod script_rules;
pub mod security_data;
pub mod setup;
mod setup_ja4;
mod setup_malware;
pub mod siem;
pub mod stderr_log;
#[cfg(test)]
mod test_dir;
pub mod tls;

use std::process::ExitCode;

use clap::Parser;

/// `main`: parse, dispatch, print `wafio-waf-agent: <error>` and exit 1 on failure.
pub fn main_entry() -> ExitCode {
    stderr_log::log_panics();
    let cli = match flags::Cli::try_parse() {
        Ok(c) => c,
        Err(e) if !e.use_stderr() => {
            let _ = e.print();
            return ExitCode::SUCCESS;
        }
        Err(e) => return fail(e.to_string().trim_end()),
    };
    if cli.print_features {
        // The step of a start with the same plan (the library that was named, else the default path), so that this probe
        // shows the engine the service would run with. A library error that stops a start stops the probe too.
        stderr_log::init();
        stderr_log::write_in_background();
        let asked = match cli.agent.engine_lib.as_str() {
            "" => std::env::var(engine_lib::ENV_LIBRARY).unwrap_or_default(),
            flag => flag.to_string(),
        };
        if let Err(e) = engine_lib::load_for_report(&asked) {
            return fail(&e);
        }
        println!("version: {}", hostinfo::AGENT_VERSION);
        println!("engine: {}", wafio_engine_api::engine().info().name);
        stderr_log::flush(stderr_log::PATIENCE);
        return ExitCode::SUCCESS;
    }
    let res = match cli.command {
        Some(flags::Command::FetchData(f)) => fetch_data::run(&f),
        None => start(cli.agent),
    };
    match res {
        Ok(()) => {
            stderr_log::flush(stderr_log::PATIENCE);
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// The last line of a process that failed, written the way of the log: behind the lines that led to it, and a log that
/// takes nothing does not keep the process. Not for use before the environment is set up in a start that goes on.
fn fail(error: &str) -> ExitCode {
    stderr_log::write_in_background();
    stderr_log::write_line(&format!("wafio-waf-agent: {error}\n"));
    stderr_log::flush(stderr_log::PATIENCE);
    ExitCode::FAILURE
}

// The allocator of the agent's binaries, of which this declares one more function.
use libmimalloc_sys as _;
#[allow(unsafe_code)]
unsafe extern "C" {
    safe fn mi_collect(force: bool);
    safe fn mi_option_set(option: std::ffi::c_int, value: std::ffi::c_long);
}

/// `mi_option_purge_delay` of the 2.x line: the milliseconds after which free pages go back to the system.
const PURGE_DELAY: std::ffi::c_int = 15;

/// Hands the pages the calling thread has freed back to the system.
fn release_freed_memory() {
    mi_collect(true);
}

/// Startup up to exporting the engine environment, single-threaded and without a line in the log, so that a log that
/// takes nothing holds no start up; then the rest, and the Tokio runtime.
fn start(mut f: flags::AgentArgs) -> Result<(), String> {
    stderr_log::init();
    let _ = wafio_engine_rules::rule_memory::AFTER_BODY.set(release_freed_memory);
    // With a delay the allocator looks for pages to give back only when it is used again, so a crowd of long bodies
    // stayed counted in the process after it had gone.
    mi_option_set(PURGE_DELAY, 0);
    // Keeps the keys of the served certificates out of core dumps and away from ptrace.
    #[cfg(target_os = "linux")]
    let dumpable = nix::sys::prctl::set_dumpable(false);
    let filled = f.fill_from_env(&flags::OsEnv);
    let required = f.check_required();
    if required.is_ok() {
        for (k, v) in f.engine_env() {
            // SAFETY: no other thread exists yet (the log's and the runtime's start below); the
            // engine crates read these (bot lists, GeoIP) and an upgraded child inherits them.
            #[allow(unsafe_code)]
            unsafe {
                std::env::set_var(k, v);
            }
        }
    }
    stderr_log::write_in_background();
    #[cfg(target_os = "linux")]
    if let Err(e) = dumpable {
        tracing::info!("[tls] WARNING: cannot keep key material out of core dumps: {e}");
    }
    for l in filled {
        tracing::info!("{l}");
    }
    required?;
    f.check_paths()?;
    f.resolved_acme_directory()?;
    let metrics_addr =
        std::env::var(wafio_agent_io::metrics::LISTEN_ADDRESS_ENV).unwrap_or_default();
    if !metrics_addr.is_empty() {
        wafio_agent_io::metrics::check_loopback_listen_address(&metrics_addr)
            .map_err(|e| format!("{}: {e}", wafio_agent_io::metrics::LISTEN_ADDRESS_ENV))?;
    }
    if let Some(w) = f.legacy_data_dir_warning() {
        tracing::info!("{w}");
    }
    let keys = match tls::dir::KeyDir::open_default() {
        Ok(dir) => Some(dir),
        Err(e) => {
            tracing::info!(
                "[tls] WARNING: this agent does not serve apps over HTTPS: key directory {e}"
            );
            None
        }
    };
    engine_lib::load_at_start(&f.engine_lib)?;
    let rt = wafio_proxy::runtime_builder()
        .build()
        .map_err(|e| e.to_string())?;
    let res = rt.block_on(run::run_waf_agent(f, metrics_addr, keys));
    // The drop waits for an apply on a blocking thread; the write that apply queues is waited for
    // after it.
    drop(rt);
    run::finish_cache_write_blocking();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(unsafe_code)]
    unsafe extern "C" {
        safe fn mi_option_get(option: std::ffi::c_int) -> std::ffi::c_long;
    }

    /// A start turns the release on before anything can fail it, so one without its required flags
    /// shows that it did.
    #[test]
    fn a_start_hands_the_pages_of_long_bodies_back() {
        let args = flags::Cli::try_parse_from(["wafio-waf-agent"])
            .unwrap()
            .agent;
        assert_eq!(mi_option_get(PURGE_DELAY), 10, "not the option it was");
        assert!(start(args).is_err());
        assert_eq!(mi_option_get(PURGE_DELAY), 0);
        wafio_engine_rules::rule_memory::AFTER_BODY
            .get()
            .expect("set by a start")();
    }
}

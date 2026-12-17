//! The order lifecycle of `Keys`: which app orders next, what is noted before and after an attempt,
//! and what an order that ended is taken in as.

use std::collections::HashSet;

use wafio_proxy::cert_store::{CertBook, leaf_sha256};

use super::acme::ca::CaError;
use super::acme::order::{Issued, Job};
use super::acme::schedule::{self, Plan};
use super::acme::{self, wait};
use super::entry::Source;
use super::status;
use super::{DUE_AT_ISSUE, DUE_SOON, INTERRUPTED, Keys, NextOrder, Served};

impl Keys {
    /// The order to start next, if one is due: the app that has been due the longest. Only the
    /// process that holds the key directory lock orders. The app counts as running until
    /// `finish_order`. `directory` is the authority the agent orders from now. The second value
    /// says that looking changed what an app reports (a crash counted as a failure, a wait ended
    /// or cut short), which the caller offers as it does a started order. Blocking: it may write.
    pub fn next_order(&mut self, now: i64, directory: &str) -> (NextOrder, bool) {
        if !self.dir.holds_lock() || self.running.is_some() {
            return (NextOrder::Wait(None), false);
        }
        let counted = self.count_unfinished(now);
        let bounded = self.bound_waits(now);
        let changed = counted || bounded;
        let mut first: Option<(i64, &String)> = None;
        let mut wake: Option<i64> = None;
        for (id, app) in &self.applied {
            if app.settings.source != Source::Acme {
                continue;
            }
            let own = schedule::own(id, &app.settings, app.served.as_ref());
            match schedule::plan(&app.settings, self.state.apps.get(id), own, now, directory) {
                Plan::Due { since } if first.is_none_or(|(s, i)| (since, id) < (s, i)) => {
                    first = Some((since, id));
                }
                Plan::Wait { until } => wake = Some(wake.map_or(until, |w| w.min(until))),
                Plan::Due { .. } | Plan::Idle => {}
            }
        }
        let Some((_, id)) = first else {
            return (NextOrder::Wait(wake), changed);
        };
        let id = id.clone();
        let app = &self.applied[&id];
        let settings = &app.settings;
        let own = schedule::own(&id, settings, app.served.as_ref());
        let kind = schedule::choose(settings, self.state.apps.get(&id), own);
        let job = Job {
            hosts: settings.hosts.clone(),
            request_id: settings.request_id.clone(),
            kind,
            missing_listener: schedule::missing_listener(settings, kind),
            app_id: id.clone(),
        };
        self.running = Some(id);
        (NextOrder::Order(job), changed)
    }

    /// The app whose certificate is being ordered, if one is.
    #[cfg(test)]
    pub(crate) fn running(&self) -> Option<&str> {
        self.running.as_deref()
    }

    /// Notes in `state.json` that the order of `job` is about to ask the authority for something,
    /// and syncs it. A start that finds the note still there knows the order ended with no
    /// outcome (the process was killed), and `count_unfinished` sees to it that a crash loop does
    /// not order again and again. An order is not made if the note cannot be written.
    pub fn begin_attempt(&mut self, job: &Job, now: i64) -> Result<(), String> {
        let record = self.state.apps.entry(job.app_id.clone()).or_default();
        record.attempt_started = now.max(1);
        record.attempt_request_id.clone_from(&job.request_id);
        if self.save_state() {
            Ok(())
        } else {
            Err("the start of the order cannot be written to state.json".to_owned())
        }
    }

    /// An attempt that is on record while no order of this process runs is one that was cut short
    /// by a crash: it is no failure the first time, and the app is ordered again at once. The
    /// second one in a row counts as a failure, with the backoff, so that a process that is
    /// restarted over and over cannot spend the authority's limits. An attempt that the process
    /// before this one cut short at a hand-over is no crash: it noted so (`release`). Says
    /// whether a failure was counted.
    fn count_unfinished(&mut self, now: i64) -> bool {
        let cut_short: Vec<String> = self
            .applied
            .iter()
            .filter(|(_, app)| app.settings.source == Source::Acme)
            .map(|(id, _)| id.clone())
            .filter(|id| {
                self.state
                    .apps
                    .get(id)
                    .is_some_and(|r| r.attempt_started != 0)
            })
            .collect();
        let mut failed = false;
        for id in &cut_short {
            let Some(record) = self.state.apps.get_mut(id) else {
                continue;
            };
            record.interrupted = record.interrupted.saturating_add(1);
            record.attempt_started = 0;
            let attempt_id = std::mem::take(&mut record.attempt_request_id);
            if record.interrupted < 2 {
                tracing::info!(
                    "[acme] app {id}: the agent stopped during an order; ordering again"
                );
                continue;
            }
            if record.request_id != attempt_id {
                record.failures = 0;
                record.request_id = attempt_id;
            }
            record.failures = record.failures.saturating_add(1);
            record.next_attempt_unix = now.saturating_add(wait::backoff(record.failures));
            record.tried_hosts.clear();
            record.error = status::error_text(INTERRUPTED);
            self.metrics.order_failed();
            failed = true;
            tracing::info!("[acme] app {id}: {INTERRUPTED}");
        }
        if !cut_short.is_empty() {
            self.settle(&HashSet::new());
        }
        failed
    }

    /// Holds the waits on record to what this look at the clock allows. The authority's wait only
    /// holds an order back while it is ahead, so one that has passed is dropped, and a new request
    /// id no longer reports it. No wait reaches further than the code ever sets one: a clock that
    /// ran ahead when a wait was noted and was then set right would otherwise park an app for
    /// weeks. Says whether a record changed, which may change what the app reports.
    fn bound_waits(&mut self, now: i64) -> bool {
        let latest_ca_wait = now.saturating_add(wait::CA_WAIT_CAP);
        let latest_retry = now.saturating_add(wait::backoff(u32::MAX));
        let mut changed = false;
        for record in self.state.apps.values_mut() {
            let ca_wait = if record.ca_wait_unix <= now {
                0
            } else {
                record.ca_wait_unix.min(latest_ca_wait)
            };
            let retry = record.next_attempt_unix.min(latest_retry);
            if (ca_wait, retry) != (record.ca_wait_unix, record.next_attempt_unix) {
                (record.ca_wait_unix, record.next_attempt_unix) = (ca_wait, retry);
                changed = true;
            }
        }
        if changed {
            self.settle(&HashSet::new());
        }
        changed
    }

    /// The order of `app_id` is over and nothing of it is kept.
    pub fn abandon_order(&mut self, app_id: &str) {
        if self.running.as_deref() == Some(app_id) {
            self.running = None;
        }
    }

    /// Takes in what the order of `job` came to, under the apply lock. If the app is no longer
    /// served by order, or its hosts changed meanwhile, the order is dropped and nothing of it is
    /// kept, except that its note of an unfinished attempt is cleared from `state.json`: the book
    /// follows the bundle. A certificate is kept as `acme-<app_id>.pem`, served from the next
    /// handshake on in place of the placeholder or the certificate it replaces, and remembered in
    /// `state.json`. A new request id in the bundle does not drop it: the same hosts and source
    /// still ask for it, and the new id orders next. A certificate that is due for renewal the
    /// moment it is kept, or within a minute of it, is served too, and counts as a failed order,
    /// so the next one waits for the backoff.
    ///
    /// The app counts as ordering until this is done, so `stop_order` can note an error in it.
    pub fn finish_order(
        &mut self,
        job: &Job,
        outcome: Result<Issued, CaError>,
        book: &CertBook,
        directory: &str,
        now: i64,
    ) {
        self.take_in(job, outcome, book, directory, now);
        self.abandon_order(&job.app_id);
    }

    /// The order of `job` ended on an internal error that nothing took in: a failure with its
    /// wait, so the authority is not asked again at once. One taken in before the error is no
    /// failure.
    pub fn stop_order(&mut self, job: &Job, book: &CertBook, now: i64) {
        if self.running.as_deref() == Some(job.app_id.as_str()) {
            let stopped = Err(CaError::new("the order stopped on an internal error"));
            self.finish_order(job, stopped, book, "", now);
        }
    }

    fn take_in(
        &mut self,
        job: &Job,
        outcome: Result<Issued, CaError>,
        book: &CertBook,
        directory: &str,
        now: i64,
    ) {
        // The order is over, however it ended: nothing of it is left unfinished.
        if let Some(record) = self.state.apps.get_mut(&job.app_id) {
            record.end_attempt();
        }
        let ordered = self
            .applied
            .get(&job.app_id)
            .is_some_and(|a| a.settings.source == Source::Acme && a.settings.hosts == job.hosts);
        if !ordered {
            tracing::info!(
                "[acme] app {}: the order is dropped, the app is no longer served by order for these hosts",
                job.app_id
            );
            if self
                .state
                .apps
                .get(&job.app_id)
                .is_some_and(|r| r.served.is_none() && !r.has_orders())
            {
                self.state.apps.remove(&job.app_id);
            }
            self.settle(&HashSet::new());
            return;
        }
        let issued = match outcome {
            Ok(issued) => issued,
            Err(e) => {
                let wait = wait::ca_wait_until(e.problem.as_deref(), e.retry_after.as_deref(), now);
                return self.order_failed(job, &e.line(), wait, now);
            }
        };
        let file = format!("acme-{}.pem", job.app_id);
        if let Err(e) = self.dir.write(&file, &issued.file) {
            tracing::info!(
                "[acme] app {}: cannot write {file}: {}",
                job.app_id,
                e.kind()
            );
            return self.order_failed(
                job,
                &format!("cannot keep the certificate ({})", e.kind()),
                0,
                now,
            );
        }
        if !book.set(&job.app_id, issued.key.clone(), false) {
            // The listeners do not hold the app: nothing can serve the certificate, and an order
            // that left no trace would be made again at once.
            let _ = self.dir.remove(&file);
            return self.order_failed(job, "the certificate cannot be served", 0, now);
        }
        // Nothing else puts a floor between two issuances: a clock that runs far ahead, or an
        // authority that issues expired certificates or ones that last a minute or so, would
        // order again at once until the authority's rate limit answered.
        let due_at_issue = issued
            .key
            .cert
            .first()
            .and_then(|leaf| acme::names::validity(leaf.as_ref()))
            .is_some_and(|(from, to)| schedule::renew_at(from, to) <= now.saturating_add(DUE_SOON));
        let served = Served {
            file: file.clone(),
            leaf_sha256: leaf_sha256(&issued.key),
            key: issued.key,
        };
        let record = self.state.apps.entry(job.app_id.clone()).or_default();
        let earlier_failures = if record.request_id == job.request_id {
            record.failures
        } else {
            0
        };
        record.request_id.clone_from(&job.request_id);
        record.directory = directory.to_owned();
        record.worked = job.kind.as_str().to_owned();
        record.forget_failures();
        if due_at_issue {
            record.failures = earlier_failures.saturating_add(1);
            record.next_attempt_unix = now.saturating_add(wait::backoff(record.failures));
            record.tried_hosts.clone_from(&job.hosts);
            record.error = status::error_text(DUE_AT_ISSUE);
            tracing::info!("[acme] app {}: {DUE_AT_ISSUE}", job.app_id);
        }
        self.metrics.order_issued();
        tracing::info!("[acme] app {}: issued, served from {file}", job.app_id);
        self.serve(&job.app_id, served);
    }

    /// Notes that the order of `job` failed: no new order before the backoff is over (and the
    /// authority's wait, `ca_wait`, if it set one), and the other challenge next time. A request
    /// id the failures did not answer starts the backoff again.
    fn order_failed(&mut self, job: &Job, error: &str, ca_wait: i64, now: i64) {
        let mut text = format!("the order failed ({}): {error}", job.kind.as_str());
        if let Some(note) = job.missing_listener {
            text.push_str("; ");
            text.push_str(note);
        }
        tracing::info!("[acme] app {}: {}", job.app_id, status::error_text(&text));
        let record = self.state.apps.entry(job.app_id.clone()).or_default();
        if record.request_id != job.request_id {
            record.failures = 0;
        }
        record.request_id.clone_from(&job.request_id);
        record.tried = job.kind.as_str().to_owned();
        record.tried_hosts.clone_from(&job.hosts);
        record.failures = record.failures.saturating_add(1);
        record.next_attempt_unix = now.saturating_add(wait::backoff(record.failures));
        record.ca_wait_unix = ca_wait;
        record.error = status::error_text(&text);
        self.metrics.order_failed();
        self.settle(&HashSet::new());
    }
}

//! The hand-over of the key directory between two agent processes: taking the lock over, taking in
//! what the process that let go wrote, and letting go.

use std::collections::HashSet;

use wafio_proxy::cert_store::CertBook;

use super::dir::ReadError;
use super::entry::Source;
use super::state_file::StateFile;
use super::{Fault, Keys};

impl Keys {
    /// Takes the lock if the process that held it let go, and then does what it could not do
    /// before: it takes in what that process did after this one applied its bundle, and writes.
    /// Returns whether this process holds the lock.
    pub fn take_over(&mut self, book: &CertBook) -> bool {
        if self.dir.holds_lock() {
            return true;
        }
        if !self.dir.try_lock() {
            return false;
        }
        tracing::info!("[tls] this process writes in the key directory now");
        let (theirs, intact) = StateFile::load(&self.dir);
        if !self.bundle_seen {
            // Nothing this process did can be newer than the file, and the first bundle writes the
            // state it starts from: it starts from theirs, or it would write the older one back.
            self.written = intact.then(|| theirs.clone());
            self.state = theirs;
            return true;
        }
        // The process that let go may have got a newer bundle than the one this process applied
        // and written its certificates since: those are files this process does not know about.
        let known: HashSet<&str> = self
            .written
            .iter()
            .flat_map(StateFile::served_files)
            .collect();
        let newer: HashSet<String> = theirs
            .served_files()
            .filter(|file| !known.contains(file))
            .map(str::to_owned)
            .collect();
        self.adopt(&theirs, book);
        self.settle(&newer);
        true
    }

    /// Takes in what the process that let go did after this one applied its bundle. For the apps
    /// this one orders for: the orders it ended, the certificate it kept and the failure it noted
    /// with the time of the next attempt. Without them this process would order again at once, a
    /// second issuance for the same names, and write its own state over theirs. For every app: the
    /// certificate file it wrote, which is served at once.
    fn adopt(&mut self, theirs: &StateFile, book: &CertBook) {
        let apps: Vec<(String, bool)> = self
            .applied
            .iter()
            .map(|(id, a)| (id.clone(), a.settings.source == Source::Acme))
            .collect();
        for (id, ordered) in apps {
            let before = self.written.as_ref().and_then(|w| w.apps.get(&id));
            if ordered && let Some(record) = theirs.apps.get(&id).filter(|r| Some(*r) != before) {
                self.state
                    .apps
                    .entry(id.clone())
                    .or_default()
                    .take_orders_from(record);
            }
            self.serve_from_file(&id, book);
        }
    }

    /// Serves the app from the file its settings name when that holds another certificate than the
    /// one it is served with (and the one the bundle names, for an uploaded certificate): a process
    /// that let go of the directory wrote it.
    fn serve_from_file(&mut self, app_id: &str, book: &CertBook) {
        let Some((file, leaf)) = self.applied.get(app_id).and_then(|a| {
            let leaf = a
                .settings
                .certificate
                .as_ref()
                .map(|c| c.leaf_sha256.clone());
            Some((a.settings.wanted_file(app_id)?, leaf))
        }) else {
            return;
        };
        let served = match self.load(&file, leaf.as_deref()) {
            Ok(served) => served,
            Err(Fault::Read(ReadError::Missing)) => return,
            Err(e) => return tracing::info!("[tls] app {app_id}: {file}: {e}"),
        };
        let held = self.applied.get(app_id).and_then(|a| a.served.as_ref());
        if held.is_some_and(|h| h.file == file && h.leaf_sha256 == served.leaf_sha256) {
            return;
        }
        if !book.set(app_id, served.key.clone(), false) {
            return;
        }
        tracing::info!(
            "[tls] app {app_id}: serves {file}, which the process that handed over wrote"
        );
        // Not `serve`: it would clean the directory before the files of that process are known to
        // be kept.
        self.state.apps.entry(app_id.to_owned()).or_default().served = Some(file);
        if let Some(app) = self.applied.get_mut(app_id) {
            app.served = Some(served);
        }
        self.publish_expiry();
    }

    /// Lets go of the lock for the process that takes over. An order that the hand-over cuts short
    /// is noted as no attempt that was left unfinished, so the process that takes over orders
    /// again without counting a crash. Crashes counted before it stay counted: reloads between
    /// crashes must not hide a crash loop.
    pub fn release(&mut self) {
        if self.dir.holds_lock() {
            if let Some(record) = self
                .running
                .as_ref()
                .and_then(|id| self.state.apps.get_mut(id))
            {
                record.drop_attempt();
            }
            self.save_state();
            self.dir.release_lock();
            tracing::info!("[tls] key directory lock handed over");
        }
    }
}

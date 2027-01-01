//! Apps the agent serves over HTTPS itself: the `tls` object of a bundle app, and the key
//! directory that holds the certificate each one is served from.
//!
//! `Keys` is the state of that part of the agent. It lives in the agent's apply state, so every
//! change of what is served and every write in the directory happens under the apply lock, one at
//! a time, in the order the bundles and installs arrive.

pub mod acme;
pub mod dir;
pub mod entry;
mod handover;
pub(crate) mod install;
pub mod metrics;
mod orders;
pub mod pacer;
pub mod state_file;
pub mod status;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use pingora::tls::sign::CertifiedKey;
use wafio_control::{AckCode, CertificateInstall, CertificateStatus};
use wafio_proxy::cert_store::{BookEntry, CertBook, leaf_sha256};
use zeroize::Zeroizing;

use crate::bundle::BundleApp;
use acme::order::Job;
use dir::{KeyDir, MAX_KEY_FILE, ReadError};
use entry::{Refusal, Settings, Source, check, is_known_source};
use install::{LoadKey, Secrets, load_key, pair_from_file, verify_and_store};
use metrics::TlsMetrics;
use state_file::{AppRecord, STATE_FILE, StateFile, is_key_file};

/// Why the second start in a row that finds an order unfinished counts as a failure.
pub(crate) const INTERRUPTED: &str = "the agent stopped while the order ran, again and again";

/// Why an order that gave a certificate counts as a failure: the certificate is due for renewal
/// the moment it is kept, or within `DUE_SOON` of it.
pub(crate) const DUE_AT_ISSUE: &str =
    "the authority issued a certificate that is due for renewal at once";

/// How soon after it is kept a certificate may be due for renewal and still count as due at once,
/// in seconds. It stays under the 80 seconds a certificate of two minutes lives before its renewal.
const DUE_SOON: i64 = 60;

/// The certificate an app is served with, and where it came from.
#[derive(Clone)]
pub struct Served {
    /// The file of the key directory it was read from.
    pub file: String,
    /// Lower case hex SHA-256 of the DER of the leaf.
    pub leaf_sha256: String,
    pub key: Arc<CertifiedKey>,
}

/// Prints no key.
impl std::fmt::Debug for Served {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Served")
            .field("file", &self.file)
            .field("leaf_sha256", &self.leaf_sha256)
            .finish_non_exhaustive()
    }
}

/// An app of the bundle in force that has a `tls` object.
#[derive(Clone, Debug)]
pub struct Applied {
    pub settings: Settings,
    /// What the app is served with; `None` while there is no certificate for it.
    pub served: Option<Served>,
}

/// The entry of an app that failed a check, which refuses the bundle.
#[derive(Debug)]
pub struct Rejected {
    pub app_id: String,
    pub refusal: Refusal,
}

/// The key directory and what the bundle in force serves from it.
pub struct Keys {
    dir: KeyDir,
    /// What `state.json` is to say. Until a bundle is applied it is what was read.
    state: StateFile,
    /// What the file says now; `None` when it could not be read, so the next write replaces it.
    written: Option<StateFile>,
    applied: HashMap<String, Applied>,
    /// A bundle has been applied. Before that the directory says nothing about which files are
    /// wanted, so none is removed.
    bundle_seen: bool,
    /// The app whose certificate is being ordered, if one is. One order runs at a time.
    running: Option<String>,
    metrics: Arc<TlsMetrics>,
}

/// What the worker that orders certificates does next.
pub enum NextOrder {
    /// An order is due; it counts as running until `finish_order`.
    Order(Job),
    /// Nothing is due. The earliest time something is, if it is known; else until the bundle or
    /// the key directory lock changes.
    Wait(Option<i64>),
}

impl Keys {
    pub fn new(dir: KeyDir) -> Keys {
        let (state, intact) = StateFile::load(&dir);
        Keys {
            dir,
            written: intact.then(|| state.clone()),
            state,
            applied: HashMap::new(),
            bundle_seen: false,
            running: None,
            metrics: Arc::default(),
        }
    }

    /// Counts and gauges into `metrics`, which the metrics listener reads.
    pub fn with_metrics(mut self, metrics: Arc<TlsMetrics>) -> Keys {
        self.metrics = metrics;
        self
    }

    /// Whether this process is the one that writes in the directory.
    pub fn holds_lock(&self) -> bool {
        self.dir.holds_lock()
    }

    /// The apps of the bundle in force that have a `tls` object.
    pub fn applied(&self) -> &HashMap<String, Applied> {
        &self.applied
    }

    /// Checks the `tls` object of every app of a bundle and finds the certificate each is served
    /// with. Changes nothing: `commit` makes it so once the proxy has taken the bundle.
    pub fn prepare(&self, apps: &[BundleApp]) -> Result<HashMap<String, Applied>, Rejected> {
        let mut next = HashMap::new();
        let mut unknown_source_logged = false;
        for app in apps {
            let Some(entry) = &app.tls else { continue };
            let settings = check(&app.app_id, entry).map_err(|refusal| Rejected {
                app_id: app.app_id.clone(),
                refusal,
            })?;
            if !is_known_source(&entry.source) && !unknown_source_logged {
                unknown_source_logged = true;
                tracing::info!(
                    "[waf-bundle] app {}: TLS source {:?} is not known to this agent; no certificate is served for it",
                    app.app_id,
                    entry.source.chars().take(32).collect::<String>()
                );
            }
            let served = self.resolve(&app.app_id, &settings);
            next.insert(app.app_id.clone(), Applied { settings, served });
        }
        Ok(next)
    }

    /// What the app is served with: the certificate its settings want if the directory has it;
    /// else the one it is served with now (a replaced certificate, a changed source or host list
    /// keeps serving the previous one until the new one arrives); else, after a restart, the file
    /// the state remembers. Settings that name no file (no source, one this agent does not know,
    /// uploaded with no certificate) serve nothing, so a certificate the bundle dropped is not
    /// served on.
    fn resolve(&self, app_id: &str, settings: &Settings) -> Option<Served> {
        let file = settings.wanted_file(app_id)?;
        let previous = self.applied.get(app_id).and_then(|a| a.served.as_ref());
        let leaf = settings
            .certificate
            .as_ref()
            .map(|c| c.leaf_sha256.as_str());
        if let Some(held) = previous
            && held.file == file
            && leaf.is_none_or(|leaf| leaf == held.leaf_sha256)
        {
            return Some(held.clone());
        }
        match self.load(&file, leaf) {
            Ok(served) => return Some(served),
            Err(Fault::Read(ReadError::Missing)) => {}
            Err(e) => tracing::info!("[tls] app {app_id}: {file}: {e}"),
        }
        if let Some(held) = previous {
            return Some(held.clone());
        }
        // The wanted file was tried with its leaf above; reading it again without one would serve
        // a certificate the bundle does not name.
        let remembered = self
            .state
            .apps
            .get(app_id)?
            .served
            .as_deref()
            .filter(|remembered| *remembered != file)?;
        match self.load(remembered, None) {
            Ok(served) => Some(served),
            Err(e) => {
                tracing::info!("[tls] app {app_id}: {remembered}: {e}");
                None
            }
        }
    }

    /// Reads `file` and builds its key. With `leaf` the certificate must be that one.
    fn load(&self, file: &str, leaf: Option<&str>) -> Result<Served, Fault> {
        // The file holds the key, so the text is wiped once the key is read from it, and so is
        // the DER of the key.
        let pem = Zeroizing::new(self.dir.read(file, MAX_KEY_FILE).map_err(Fault::Read)?);
        let key = pair_from_file(&pem, &mut Secrets::default(), load_key).map_err(Fault::Pem)?;
        let leaf_sha256 = leaf_sha256(&key);
        if leaf.is_some_and(|want| want != leaf_sha256) {
            return Err(Fault::OtherLeaf);
        }
        Ok(Served {
            file: file.to_owned(),
            leaf_sha256,
            key: Arc::new(key),
        })
    }

    /// Installs an uploaded certificate for an app of the bundle in force: checks it, writes its
    /// file, serves it from the next handshake on and drops the file it replaces. The caller holds
    /// the apply lock for all of it, so the bundle the checks read is the one in force when the
    /// certificate is switched in.
    ///
    /// The checks, first failure wins: the bundle names this app, certificate and leaf for an
    /// uploaded source; the certificate is not held already (then there is nothing to do); then
    /// those of `install::verify_and_store`; then the write.
    pub(crate) fn install(
        &mut self,
        install: &CertificateInstall,
        book: &CertBook,
        secrets: &mut Secrets,
        load: LoadKey,
    ) -> Result<(), AckCode> {
        let result = self.install_checked(install, book, secrets, load);
        self.metrics.install(result);
        result
    }

    fn install_checked(
        &mut self,
        install: &CertificateInstall,
        book: &CertBook,
        secrets: &mut Secrets,
        load: LoadKey,
    ) -> Result<(), AckCode> {
        let app = self
            .applied
            .get(&install.app_id)
            .ok_or(AckCode::NotInBundle)?;
        let named = app
            .settings
            .certificate
            .as_ref()
            .filter(|c| {
                app.settings.source == Source::Uploaded
                    && c.id == install.certificate_id
                    && c.leaf_sha256 == install.leaf_sha256
            })
            .ok_or(AckCode::NotInBundle)?;
        let file = format!("{}.pem", named.id);
        if app
            .served
            .as_ref()
            .is_some_and(|s| s.file == file && s.leaf_sha256 == named.leaf_sha256)
        {
            return Ok(());
        }
        let leaf = named.leaf_sha256.clone();
        let mut written = None;
        verify_and_store(install, secrets, load, |key, text| {
            self.dir.write(&file, text).map_err(|e| {
                tracing::info!("[tls] cannot write {file}: {}", e.kind());
                AckCode::WriteFailed
            })?;
            written = Some(Served {
                file: file.clone(),
                leaf_sha256: leaf,
                key,
            });
            Ok(())
        })?;
        let served = written.expect("the write ran");
        if !book.set(&install.app_id, served.key.clone(), false) {
            // The book does not hold the app: it is not in the bundle that is in force.
            let _ = self.dir.remove(&file);
            return Err(AckCode::NotInBundle);
        }
        self.serve(&install.app_id, served);
        Ok(())
    }

    /// Records that `app_id` is served `served` now, in the state file too, and drops the files
    /// that nothing needs any more: the certificate it replaced.
    fn serve(&mut self, app_id: &str, served: Served) {
        self.state.apps.entry(app_id.to_owned()).or_default().served = Some(served.file.clone());
        if let Some(app) = self.applied.get_mut(app_id) {
            app.served = Some(served);
        }
        self.publish_expiry();
        self.settle(&HashSet::new());
    }

    /// Tells the metrics when the certificate of each app of the bundle in force ends. An app that
    /// is served none, or only the placeholder, is left out.
    fn publish_expiry(&self) {
        let expiry = self
            .applied
            .iter()
            .filter_map(|(id, app)| {
                let der = app.served.as_ref()?.key.cert.first()?.as_ref();
                Some((id.clone(), acme::names::validity(der)?.1))
            })
            .collect();
        self.metrics.set_expiry(expiry);
    }

    /// The bundle is in force: `next` is what is applied now. The state and the directory follow,
    /// if this process holds the lock; if not, they follow when it takes the lock over.
    ///
    /// What the state knows of the orders of an app is kept while the app is ordered still, the
    /// failures and the wait they set included: only a success or a new request id lets an app
    /// order before its time, so editing the hosts of an app cannot be a way round it. The wait of
    /// the authority is kept until it has passed, also for an app without a `tls` object.
    pub fn commit(&mut self, next: HashMap<String, Applied>) {
        self.applied = next;
        self.bundle_seen = true;
        let mut apps = std::collections::BTreeMap::new();
        for (id, app) in &self.applied {
            let mut record = self.state.apps.get(id).cloned().unwrap_or_default();
            record.served = app.served.as_ref().map(|s| s.file.clone());
            if app.settings.source != Source::Acme {
                // The wait of the authority stays with its reason: a change of source is no way
                // round it.
                record = AppRecord {
                    served: record.served,
                    ca_wait_unix: record.ca_wait_unix,
                    error: record.error,
                    ..AppRecord::default()
                };
            }
            if record.served.is_some() || record.has_orders() {
                apps.insert(id.clone(), record);
            }
        }
        for (id, record) in &self.state.apps {
            // `bound_waits` puts a wait that has passed back to 0.
            if record.ca_wait_unix > 0 && !self.applied.contains_key(id) {
                let waits = AppRecord {
                    ca_wait_unix: record.ca_wait_unix,
                    error: record.error.clone(),
                    ..AppRecord::default()
                };
                apps.insert(id.clone(), waits);
            }
        }
        self.state = StateFile { apps };
        self.publish_expiry();
        self.settle(&HashSet::new());
    }

    /// The statuses of the apps of the bundle in force that have one to report; `only` narrows it
    /// to one app.
    pub fn statuses(&self, only: Option<&str>) -> Vec<CertificateStatus> {
        let mut all = status::current(&self.applied, only);
        for (id, app) in &self.applied {
            if app.settings.source == Source::Acme && only.is_none_or(|only| only == id) {
                all.push(status::ordered(
                    id,
                    &app.settings,
                    app.served.as_ref(),
                    self.state.apps.get(id),
                    self.running.as_deref() == Some(id),
                ));
            }
        }
        all.sort_by(|a, b| a.app_id.cmp(&b.app_id));
        all
    }

    /// The statuses of the apps that are ordered a certificate. What looks at the orders offers
    /// these only: an offer of an uploaded app's status would replace one that waits out its gap.
    pub fn ordered_statuses(&self) -> Vec<CertificateStatus> {
        let mut all = self.statuses(None);
        all.retain(|s| s.source == status::SOURCE_ACME);
        all
    }

    /// Reads a file of the key directory that is none of an app's: the account.
    pub fn read_file(&self, name: &str, limit: usize) -> Result<Vec<u8>, ReadError> {
        self.dir.read(name, limit)
    }

    /// Writes such a file, if this process holds the lock.
    pub fn write_file(&self, name: &str, data: &[u8]) -> std::io::Result<()> {
        self.dir.write(name, data)
    }

    pub fn remove_file(&self, name: &str) -> std::io::Result<()> {
        self.dir.remove(name)
    }

    /// The leaf of the certificate each app of the bundle in force is served, if it is served one.
    pub fn served_leaves(&self) -> HashMap<String, Option<String>> {
        self.applied
            .iter()
            .map(|(id, a)| (id.clone(), a.served.as_ref().map(|s| s.leaf_sha256.clone())))
            .collect()
    }

    /// Writes the state if it changed and removes the files nothing needs, when this process may
    /// write and a bundle has said what is wanted. `keep` names files to leave in place besides
    /// the ones the bundle uses.
    fn settle(&mut self, keep: &HashSet<String>) {
        if !self.dir.holds_lock() || !self.bundle_seen {
            return;
        }
        self.save_state();
        self.remove_unused(keep);
    }

    /// Writes the state if it changed, and says whether the file holds it. What the file cannot
    /// hold (see `StateFile::fit`) is cut from the state in memory too.
    fn save_state(&mut self) -> bool {
        if self.written.as_ref() == Some(&self.state) {
            return true;
        }
        let Some(bytes) = self.state.fit() else {
            tracing::info!("[tls] {STATE_FILE} would be larger than the agent reads; not written");
            return false;
        };
        match self.dir.write(STATE_FILE, &bytes) {
            Ok(()) => {
                self.written = Some(self.state.clone());
                true
            }
            Err(e) => {
                tracing::info!("[tls] cannot write {STATE_FILE}: {}", e.kind());
                false
            }
        }
    }

    /// Removes each certificate file of the agent (`<uuid>.pem`, `acme-<uuid>.pem`) that no app of
    /// the bundle names and none serves: the certificate an app was served with goes once the one
    /// that replaces it is served. Any other file is none of the agent's and stays.
    fn remove_unused(&self, keep: &HashSet<String>) {
        let needed: HashSet<String> = self
            .applied
            .iter()
            .flat_map(|(id, a)| {
                a.settings
                    .wanted_file(id)
                    .into_iter()
                    .chain(a.served.iter().map(|s| s.file.clone()))
            })
            .collect();
        let files = match self.dir.pem_files() {
            Ok(files) => files,
            Err(e) => {
                tracing::info!("[tls] cannot list the key directory: {}", e.kind());
                return;
            }
        };
        for file in files
            .iter()
            .filter(|f| is_key_file(f) && !needed.contains(*f) && !keep.contains(*f))
        {
            match self.dir.remove(file) {
                Ok(()) => tracing::info!("[tls] removed {file}: no app of the bundle uses it"),
                Err(e) => tracing::info!("[tls] cannot remove {file}: {}", e.kind()),
            }
        }
    }
}

/// The book entry that serves `served`.
pub fn book_entry(served: &Served) -> BookEntry {
    BookEntry {
        key: served.key.clone(),
        placeholder: false,
    }
}

enum Fault {
    Read(ReadError),
    Pem(wafio_proxy::cert_store::PairFault),
    OtherLeaf,
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fault::Read(e) => write!(f, "cannot read: {e}"),
            Fault::Pem(e) => write!(f, "{e}"),
            Fault::OtherLeaf => f.write_str("holds another certificate than the bundle names"),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;

//! An app whose settings in a bundle cannot be used keeps the entry it ran with, or is not served
//! when it is new: the others take the bundle. An app that runs and cannot have a new listen
//! address takes the rest of its entry and listens where it did. The control plane hears of it,
//! and the bundle cache keeps the bundle that is in force.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::ErrorKind;

use serde_json::value::RawValue;
use wafio_agent_io::ws_config::is_empty_rules_json;

use super::{Agent, apply_error, format_host_port};
use crate::bundle::{Bundle, BundleApp, HeldApp};
use crate::tls::Applied;
use crate::tls::entry::DEFAULT_LISTEN;
use crate::tls::status::Refusal;
use wafio_control::BundleError;

/// The longest detail that goes to the control plane, in bytes.
const DETAIL_BYTES: usize = 256;

/// Why an apply stopped, when it can go on with older settings in place of the ones named.
pub(super) enum Fault {
    App {
        id: String,
        detail: String,
    },
    ProjectRules,
    /// An address the proxy could not bind: the apps that serve on it, and those that redirect
    /// from it.
    Bind {
        detail: String,
        listens: Vec<String>,
        redirects: Vec<String>,
    },
}

impl Fault {
    fn apps(&self) -> Vec<&str> {
        match self {
            Fault::App { id, .. } => vec![id],
            Fault::ProjectRules => Vec::new(),
            Fault::Bind {
                listens, redirects, ..
            } => listens
                .iter()
                .chain(redirects)
                .map(String::as_str)
                .collect(),
        }
    }

    pub(super) fn app(id: &str, error: &str) -> Fault {
        Fault::App {
            id: id.to_string(),
            detail: detail(error),
        }
    }
}

/// The field and the cause of an error of one app, without the values of its settings.
fn detail(error: &str) -> String {
    let text = error.split_once("\": ").map_or(error, |(_, rest)| rest);
    let mut text = match text.split_once("the number ") {
        Some((before, _)) => format!("{before}a number that does not fit"),
        None if text.contains("not valid JSON") => "websocket settings are not valid JSON".into(),
        None if text == "invalid WAF configuration" || text.starts_with("load per-app") => {
            "rules_json does not pass the check".into()
        }
        None => text.to_string(),
    };
    let mut end = text.len().min(DETAIL_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}

fn cause(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::AddrInUse => "address already in use",
        ErrorKind::AddrNotAvailable => "cannot assign requested address",
        ErrorKind::PermissionDenied => "permission denied",
        _ => "the address cannot be used",
    }
}

type Members = BTreeMap<String, Box<RawValue>>;

#[derive(Clone, Copy, PartialEq)]
enum Listener {
    Plain,
    Https,
    Redirect,
}

/// Every listener the entry asks for.
fn listeners(a: &BundleApp) -> Vec<(Listener, String)> {
    let Some(tls) = &a.tls else {
        return address(a)
            .map(|(host, port)| (Listener::Plain, format_host_port(host, port)))
            .into_iter()
            .collect();
    };
    let listen = match tls.listen.trim() {
        "" => DEFAULT_LISTEN,
        listen => listen,
    };
    let mut all = vec![(Listener::Https, listen.to_string())];
    let redirect = tls.redirect_listen.trim();
    if !redirect.is_empty() {
        all.push((Listener::Redirect, redirect.to_string()));
    }
    all
}

/// Whether another app of `b` asks for an address of `a`. HTTPS listeners can be shared, and so
/// can redirect listeners.
fn clashes(b: &Bundle, a: &BundleApp) -> bool {
    let wanted = listeners(a);
    b.apps
        .iter()
        .filter(|other| other.app_id != a.app_id)
        .flat_map(listeners)
        .any(|(kind, at)| {
            wanted
                .iter()
                .any(|(k, w)| *w == at && (kind == Listener::Plain || kind != *k))
        })
}

/// Gives `to` the member `name` as `from` has it, or takes it out where `from` has none.
fn take_member(to: &mut Members, from: &Members, name: &str) {
    to.retain(|k, _| !k.eq_ignore_ascii_case(name));
    to.extend(
        from.iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(k, v)| (k.clone(), v.clone())),
    );
}

fn tls_members(app: &Members) -> Option<Members> {
    let (_, tls) = app.iter().find(|(k, _)| k.eq_ignore_ascii_case("tls"))?;
    serde_json::from_str(tls.get()).ok()
}

/// The entry `new` as sent, with the member `name` of its `tls` object as `old` has it.
fn with_tls_member(new: &[u8], old: &[u8], name: &str) -> Option<Vec<u8>> {
    let mut app: Members = serde_json::from_slice(new).ok()?;
    let mut tls = tls_members(&app)?;
    let old: Members = serde_json::from_slice(old).ok()?;
    take_member(&mut tls, &tls_members(&old)?, name);
    app.retain(|k, _| !k.eq_ignore_ascii_case("tls"));
    app.insert("tls".into(), serde_json::value::to_raw_value(&tls).ok()?);
    serde_json::to_vec(&app).ok()
}

/// The entry `new`, listening where `old` does. An app that stays on HTTPS takes the rest of the
/// new `tls` object; one that was to change between HTTP and HTTPS stays as it listened.
fn at_old_address(new: &BundleApp, old: &BundleApp) -> Option<BundleApp> {
    let from: Members = serde_json::from_slice(&old.raw).ok()?;
    let mut app = new.clone();
    app.listen_host.clone_from(&old.listen_host);
    app.listen_port = old.listen_port;
    let both = match (&mut app.tls, &old.tls) {
        (Some(tls), Some(was)) => {
            tls.listen.clone_from(&was.listen);
            true
        }
        (tls, was) => {
            tls.clone_from(was);
            false
        }
    };
    let raw = if both {
        with_tls_member(&new.raw, &old.raw, "listen")?
    } else {
        new.raw.clone()
    };
    let mut raw: Members = serde_json::from_slice(&raw).ok()?;
    take_member(&mut raw, &from, "listen_host");
    take_member(&mut raw, &from, "listen_port");
    if !both {
        take_member(&mut raw, &from, "tls");
    }
    app.raw = serde_json::to_vec(&raw).ok()?;
    Some(app)
}

/// The address of the plain listener the entry asks for.
fn address(a: &BundleApp) -> Option<(&str, i64)> {
    let host = match a.listen_host.as_str() {
        "" => "0.0.0.0",
        host => host,
    };
    (a.listen_port > 0 && a.tls.is_none()).then_some((host, a.listen_port))
}

impl Agent {
    /// Applies `b`. Where an app, or the project's rules, cannot be taken, tries again with what
    /// was in force in their place; `Some` is the bundle that was applied then.
    pub(super) fn install_holding(&self, b: &Bundle) -> Result<Option<Bundle>, BundleError> {
        let mut held: Option<Bundle> = None;
        let mut replaced = HashSet::new();
        // The apps that were given the address they ran on.
        let mut moved_back = HashSet::new();
        // What the certificate page hears: `failed` for the apps at fault, and for no other.
        let mut heard = Refusal::default();
        loop {
            let mut fault = None;
            let result = self.install_once(held.as_ref().unwrap_or(b), &mut fault);
            let Some(fault) = fault else {
                if result.is_ok() && !(heard.failed.is_empty() && heard.ordered.is_empty()) {
                    self.lock().refusal = Some(heard);
                }
                return result.map(|()| held);
            };
            let refusal = self.lock().refusal.take();
            if let Some(r) = &refusal {
                let ids = fault.apps();
                let new =
                    |id: &str| ids.contains(&id) && !heard.failed.iter().any(|s| s.app_id == id);
                let failed: Vec<_> = r
                    .failed
                    .iter()
                    .filter(|s| new(&s.app_id))
                    .cloned()
                    .collect();
                heard.failed.extend(failed);
                heard.ordered.extend(
                    r.ordered
                        .iter()
                        .filter(|id| ids.contains(&id.as_str()))
                        .cloned(),
                );
            }
            let next = held.get_or_insert_with(|| b.clone());
            let changed = match fault {
                Fault::App { id, detail } => self.hold(next, &id, detail, false, &mut replaced),
                Fault::ProjectRules => self.hold_project_rules(next, &mut replaced),
                Fault::Bind {
                    detail,
                    listens,
                    redirects,
                } => {
                    let mut changed = false;
                    for id in redirects {
                        changed |= self.hold_redirect(next, &id, &detail);
                    }
                    for id in listens {
                        changed |=
                            self.keep_address(next, &id, &detail, &replaced, &mut moved_back)
                                || self.hold(next, &id, detail.clone(), true, &mut replaced);
                    }
                    changed
                }
            };
            if !changed {
                self.lock().refusal = refusal;
                return Err(result
                    .err()
                    .unwrap_or_else(|| apply_error("WAF bundle refused")));
            }
        }
    }

    /// The apps that name the address the proxy could not bind.
    pub(super) fn bind_fault(
        &self,
        apps: &[BundleApp],
        tls: &HashMap<String, Applied>,
    ) -> Option<Fault> {
        let (address, kind) = self.routes.bind_failure()?;
        let (mut listens, mut redirects) = (Vec::new(), Vec::new());
        for a in apps {
            let id = a.app_id.clone();
            match tls.get(&a.app_id) {
                Some(t) if t.settings.listen == address => listens.push(id),
                Some(t) if t.settings.redirect_listen.as_deref() == Some(address.as_str()) => {
                    redirects.push(id);
                }
                Some(_) => {}
                None => {
                    if let Some((host, port)) = self::address(a)
                        && format_host_port(host, port) == address
                    {
                        listens.push(id);
                    }
                }
            }
        }
        (!listens.is_empty() || !redirects.is_empty()).then(|| Fault::Bind {
            detail: format!("listener {address}: {}", cause(kind)),
            listens,
            redirects,
        })
    }

    /// Gives app `id`, which runs and cannot have the address of its entry in `b`, the address it
    /// ran on and leaves the rest of the entry. `false` when it does not run, when that address is
    /// another app's now, or when this was tried or the whole entry is the earlier one already:
    /// then `hold` has to do it.
    fn keep_address(
        &self,
        b: &mut Bundle,
        id: &str,
        detail: &str,
        replaced: &HashSet<String>,
        moved_back: &mut HashSet<String>,
    ) -> bool {
        let mut at = b.apps.iter().enumerate().filter(|(_, a)| a.app_id == id);
        let (Some((i, _)), None) = (at.next(), at.next()) else {
            return false;
        };
        if replaced.contains(id) || !moved_back.insert(id.to_string()) {
            return false;
        }
        let Some(old) = self.lock().applied.get(id).cloned() else {
            return false;
        };
        let Some(app) = at_old_address(&b.apps[i], &old)
            .filter(|a| !clashes(b, a) && listeners(a) != listeners(&b.apps[i]))
        else {
            return false;
        };
        tracing::warn!(
            "[waf-bundle] app {:?}: {detail}; it listens where it did, the other settings apply",
            id.chars().take(64).collect::<String>()
        );
        b.apps[i] = app;
        report(
            b,
            HeldApp {
                app_id: id.to_string(),
                detail: detail.to_string(),
                running_previous: true,
                unbound: true,
                listen_only: true,
                as_sent: false,
            },
        );
        true
    }

    /// The redirect address of app `id` cannot be bound: it keeps the redirect listener it ran
    /// with, or serves HTTPS without one.
    fn hold_redirect(&self, b: &mut Bundle, id: &str, detail: &str) -> bool {
        let old = self.lock().applied.get(id).cloned();
        let Some(i) = b.apps.iter().position(|a| a.app_id == id) else {
            return false;
        };
        let mut app = b.apps[i].clone();
        let Some(tls) = app.tls.as_mut().filter(|t| !t.redirect_listen.is_empty()) else {
            return false;
        };
        let mut entry = HeldApp {
            app_id: id.to_string(),
            detail: detail.to_string(),
            running_previous: true,
            unbound: true,
            listen_only: true,
            as_sent: false,
        };
        let earlier = old.as_ref().and_then(|old| {
            let was = &old.tls.as_ref()?.redirect_listen;
            if was.is_empty() || *was == tls.redirect_listen {
                return None;
            }
            let raw = with_tls_member(&app.raw, &old.raw, "redirect_listen")?;
            Some((was.clone(), raw))
        });
        let restored = earlier
            .map(|(was, raw)| {
                let mut with = app.clone();
                if let Some(tls) = with.tls.as_mut() {
                    tls.redirect_listen = was;
                }
                with.raw = raw;
                with
            })
            .filter(|with| !clashes(b, with));
        if let Some(with) = restored {
            app = with;
        } else {
            if let Some(tls) = app.tls.as_mut() {
                tls.redirect_listen.clear();
            }
            // The kept bundle holds the entry as sent, unless something else in it was put back.
            entry.as_sent = b
                .held_apps
                .iter()
                .find(|h| h.app_id == id)
                .is_none_or(|h| h.as_sent);
        }
        b.apps[i] = app;
        report(b, entry);
        true
    }

    /// Puts the entry app `id` ran with in place of the one in `b`, or takes the app out when
    /// there is none, when its address is another app's now, or when that entry failed too.
    fn hold(
        &self,
        b: &mut Bundle,
        id: &str,
        detail: String,
        unbound: bool,
        replaced: &mut HashSet<String>,
    ) -> bool {
        let mut at = b.apps.iter().enumerate().filter(|(_, a)| a.app_id == id);
        // Two entries of one app are an error of the bundle.
        let (Some((i, _)), None) = (at.next(), at.next()) else {
            return false;
        };
        let prior = replaced
            .insert(id.to_string())
            .then(|| self.lock().applied.get(id).cloned())
            .flatten();
        let prior = prior.filter(|p| {
            let taken = address(p)
                .map(|(host, port)| format_host_port(host, port))
                .or_else(|| p.tls.as_ref().map(|t| t.listen.clone()));
            !b.apps.iter().any(|a| {
                a.app_id != id
                    && address(a).map(|(host, port)| format_host_port(host, port)) == taken
            })
        });
        tracing::warn!(
            "[waf-bundle] app {:?}: {detail}; {}",
            id.chars().take(64).collect::<String>(),
            if prior.is_some() {
                "it keeps the settings it ran with"
            } else {
                "it is not served"
            }
        );
        let entry = HeldApp {
            app_id: id.to_string(),
            detail,
            running_previous: prior.is_some(),
            unbound,
            listen_only: false,
            as_sent: unbound && prior.is_none(),
        };
        report(b, entry);
        match prior {
            Some(p) => b.apps[i] = p,
            None => drop(b.apps.remove(i)),
        }
        true
    }

    /// Keeps the project's rules in force, and with them every app that takes them.
    fn hold_project_rules(&self, b: &mut Bundle, replaced: &mut HashSet<String>) -> bool {
        let Some(rules) = self.lock().rules.clone() else {
            return false;
        };
        if rules == b.rules_json {
            return false;
        }
        tracing::warn!(
            "[waf-bundle] the project's rules do not pass the check; the ones in force stay"
        );
        b.rules_json = rules;
        let takers: Vec<String> = b
            .apps
            .iter()
            .filter(|a| is_empty_rules_json(&a.rules_json))
            .map(|a| a.app_id.clone())
            .collect();
        for id in takers {
            let why = "the project's rules do not pass the check".into();
            self.hold(b, &id, why, false, replaced);
        }
        true
    }
}

/// Adds `entry` to the held apps of `b`. An app that is held a second time keeps the cause it
/// was first held for.
fn report(b: &mut Bundle, entry: HeldApp) {
    match b.held_apps.iter_mut().find(|h| h.app_id == entry.app_id) {
        Some(h) => {
            h.running_previous = entry.running_previous;
            h.unbound |= entry.unbound;
            h.listen_only &= entry.listen_only;
            h.as_sent = entry.as_sent;
        }
        None => b.held_apps.push(entry),
    }
}

/// `sent` with the apps and project rules that were applied, and the list of the held apps.
pub(super) fn kept_bundle(sent: &[u8], asked: &Bundle, applied: &Bundle) -> Option<Vec<u8>> {
    let mut top: BTreeMap<String, Box<RawValue>> = serde_json::from_slice(sent).ok()?;
    let raw = |bytes: Vec<u8>| RawValue::from_string(String::from_utf8(bytes).ok()?).ok();
    let again = |id: &str| {
        applied
            .held_apps
            .iter()
            .any(|h| h.as_sent && h.app_id == id)
    };
    // A new app whose address is taken is not served, and stays in the kept bundle as it was
    // sent: a start from it tries again.
    let waiting = asked
        .apps
        .iter()
        .filter(|a| again(&a.app_id) && !applied.apps.iter().any(|b| b.app_id == a.app_id));
    let apps: Vec<&[u8]> = applied
        .apps
        .iter()
        .chain(waiting)
        .map(|a| a.raw.as_slice())
        .collect();
    top.insert(
        "apps".into(),
        raw([&b"["[..], &apps.join(&b','), b"]"].concat())?,
    );
    if !applied.rules_json.is_empty() {
        top.insert("rules_json".into(), raw(applied.rules_json.clone())?);
    }
    let held: Vec<&HeldApp> = applied.held_apps.iter().filter(|h| !h.as_sent).collect();
    top.insert(
        "held_apps".into(),
        serde_json::value::to_raw_value(&held).ok()?,
    );
    serde_json::to_vec(&top).ok()
}

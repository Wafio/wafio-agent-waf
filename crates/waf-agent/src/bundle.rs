//! The WAF bundle types (`Bundle`, `BundleApp`, `UnblockEntry`) and their JSON decoding: keys matched
//! exactly then case-insensitively, a repeated key decoded again into the same field, type
//! errors reported after the whole decode, unknown keys ignored, and every raw message field
//! holding the input bytes verbatim (`null` included).

use std::collections::HashMap;

use wafio_agent_pages::good_bots::PublishedRanges;
use wafio_engine_rules::json_decode::{self, DecodeTrace, JsonDecodeError, Value};
use wafio_engine_rules::{GoodBotRanges, read_good_bot_ranges};
use wafio_proxy::{MAX_CONNECTIONS, MIN_CONNECTIONS};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BundleApp {
    /// The bytes of the entry as sent.
    pub raw: Vec<u8>,
    pub app_id: String,
    pub listen_host: String,
    pub listen_port: i64,
    pub aliases: Vec<String>,
    pub upstream: String,
    pub mode: String,
    pub body_limit: i64,
    /// Raw JSON; empty = absent.
    pub rules_json: Vec<u8>,
    pub proxy_config: Vec<u8>,
    pub fcgi_doc_root: String,
    pub fcgi_index: String,
    /// Keep FastCGI connections open between requests; the control plane sends the key only
    /// when it is on.
    pub fcgi_keep_conn: bool,
    pub custom_gui_rules: Vec<Vec<u8>>,
    pub custom_script_rules: Vec<Vec<u8>>,
    pub custom_tuning_rules: Vec<Vec<u8>>,
    /// Raw JSON of the maintenance object, present only while maintenance mode is on; empty = absent.
    pub maintenance: Vec<u8>,
    /// The app is served over HTTPS by the agent itself: present only in gateway mode.
    pub tls: Option<TlsEntry>,
    /// Compression of the answers; absent or null is off.
    pub compression: Option<CompressionEntry>,
    /// Files served from a folder; absent or null is off.
    pub static_files: Option<StaticFilesEntry>,
    /// The response cache; absent or null is off.
    pub cache: Option<CacheEntry>,
    /// Names of the cookies that hold a visitor's session, besides the ones the agent knows. They
    /// decide what is compressed and what is kept, so they are sent whether or not the cache is on.
    pub session_cookies: Vec<String>,
}

/// The `compression` object of an app as sent. `{}` is off: only `enabled: true` turns it on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompressionEntry {
    pub enabled: bool,
    /// `None` = not sent: the default applies.
    pub min_bytes: Option<i64>,
}

/// The `static_files` object of an app as sent: the control plane sends it only while it is on,
/// and `enabled: true` is what turns it on here too. The folder is not checked here
/// (`wafio_proxy::StaticSpec::check` does that against the disk).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StaticFilesEntry {
    pub enabled: bool,
    pub root: String,
    /// `app` or `not_found`; empty is `app`.
    pub missing: String,
    /// Seconds of browser cache time; 0 sets none.
    pub max_age_s: i64,
}

/// The `cache` object of an app as sent, before any check (`wafio_proxy::CacheSpec::check` does
/// that). The control plane sends it only while it is on and fills every number in; a number that
/// is absent takes the default here too.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheEntry {
    pub enabled: bool,
    pub default_ttl_s: Option<i64>,
    pub stale_if_error_s: Option<i64>,
    pub disk_bytes: Option<i64>,
    pub memory_bytes: Option<i64>,
    pub max_object_bytes: Option<i64>,
    pub session_cookies: Vec<String>,
    pub rules: Vec<CacheRuleEntry>,
}

/// One path rule of the cache.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheRuleEntry {
    pub prefix: String,
    /// `cache` or `bypass`.
    pub action: String,
    pub ttl_s: i64,
    pub signed_in: bool,
}

/// The `tls` object of an app as sent, before any check (`crate::tls::entry`). It never carries key
/// material or a chain: the agent keeps the bundle in plain text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsEntry {
    pub listen: String,
    pub hosts: Vec<String>,
    pub redirect_listen: String,
    /// `""`, `acme` or `uploaded`.
    pub source: String,
    /// The certificate of an uploaded source, by id and by the SHA-256 of its leaf.
    pub certificate_id: String,
    pub leaf_sha256: String,
    /// A new id asks the agent to order a certificate now.
    pub acme_request_id: String,
    /// The main host name; `""` = none.
    pub canonical_host: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnblockEntry {
    pub type_: String,
    pub scope: String,
    pub key: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bundle {
    pub agent_id: String,
    pub project_id: String,
    pub generation: i64,
    pub apps: Vec<BundleApp>,
    pub rules_json: Vec<u8>,
    pub good_bot_cidrs: Vec<String>,
    /// The published IPv4 and IPv6 ranges of each crawler; empty from an older control plane.
    pub googlebot_cidrs: Vec<String>,
    pub bingbot_cidrs: Vec<String>,
    /// The addresses of the ready good bots (`good_bot_ranges`, `good_bot_ranges_stale`); the good
    /// bot list of each app of this bundle is made with them.
    pub good_bot_ranges: PublishedRanges,
    pub unblock_entries: Vec<UnblockEntry>,
    pub management_only: bool,
    /// The apps that do not run the settings the control plane sent for them. Only a cached
    /// bundle carries the key; the agent fills it when it applies one.
    pub held_apps: Vec<HeldApp>,
    /// The connection limit of the whole agent as written; empty = absent, which is automatic.
    /// Raw, so that a value that cannot be used does not refuse the bundle.
    pub max_connections: Vec<u8>,
}

impl Bundle {
    /// The number the bundle sets; `Ok(None)` = automatic. `Err` = a value that cannot be used.
    pub fn connection_limit(&self) -> Result<Option<usize>, &'static str> {
        if matches!(self.max_connections.as_slice(), b"" | b"null") {
            return Ok(None);
        }
        std::str::from_utf8(&self.max_connections)
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|n| (MIN_CONNECTIONS..=MAX_CONNECTIONS).contains(n))
            .map(Some)
            .ok_or("max_connections is not a whole number from 1000 to 262144")
    }
}

/// An app whose entry could not be taken.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct HeldApp {
    pub app_id: String,
    /// The field and the cause, without values of the settings.
    pub detail: String,
    /// The app runs the entry of an earlier bundle; `false`: it is not served.
    pub running_previous: bool,
    /// An address of the entry could not be bound: the bundle is tried again.
    #[serde(default)]
    pub unbound: bool,
    /// Only a listen address of the entry waits: the app runs the rest of it.
    pub listen_only: bool,
    /// The bundle to keep holds the entry as it was sent, so a restart tries it again.
    #[serde(skip)]
    pub as_sent: bool,
}

/// Source span of every node of a parsed document, by node address.
struct Spans<'a> {
    src: &'a [u8],
    at: HashMap<*const Value, &'a [u8]>,
}

impl<'a> Spans<'a> {
    /// Walks `src` in step with `v` (both describe the same valid document).
    fn index(src: &'a [u8], v: &Value) -> Option<Spans<'a>> {
        let mut s = Spans {
            src,
            at: HashMap::new(),
        };
        let mut pos = 0;
        s.walk(v, &mut pos)?;
        Some(s)
    }

    fn ws(&self, pos: &mut usize) {
        while *pos < self.src.len() && matches!(self.src[*pos], b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        }
    }

    fn expect(&self, pos: &mut usize, c: u8) -> Option<()> {
        self.ws(pos);
        (self.src.get(*pos) == Some(&c)).then(|| *pos += 1)
    }

    fn skip_string(&self, pos: &mut usize) -> Option<()> {
        self.ws(pos);
        (self.src.get(*pos) == Some(&b'"')).then_some(())?;
        *pos += 1;
        while *self.src.get(*pos)? != b'"' {
            *pos += if self.src[*pos] == b'\\' { 2 } else { 1 };
        }
        *pos += 1;
        Some(())
    }

    fn walk(&mut self, v: &Value, pos: &mut usize) -> Option<()> {
        self.ws(pos);
        let start = *pos;
        match v {
            Value::Object(members) => {
                self.expect(pos, b'{')?;
                for (i, (_, mv)) in members.iter().enumerate() {
                    if i > 0 {
                        self.expect(pos, b',')?;
                    }
                    self.skip_string(pos)?;
                    self.expect(pos, b':')?;
                    self.walk(mv, pos)?;
                }
                self.expect(pos, b'}')?;
            }
            Value::Array(items) => {
                self.expect(pos, b'[')?;
                for (i, iv) in items.iter().enumerate() {
                    if i > 0 {
                        self.expect(pos, b',')?;
                    }
                    self.walk(iv, pos)?;
                }
                self.expect(pos, b']')?;
            }
            Value::String(_) => self.skip_string(pos)?,
            Value::Null | Value::Bool(_) | Value::Number(_) => {
                while *pos < self.src.len()
                    && matches!(self.src[*pos], b'a'..=b'z' | b'0'..=b'9' | b'-' | b'+' | b'.' | b'E')
                {
                    *pos += 1;
                }
                (*pos > start).then_some(())?;
            }
        }
        self.at.insert(v as *const Value, &self.src[start..*pos]);
        Some(())
    }

    fn raw(&self, v: &Value) -> Vec<u8> {
        self.at
            .get(&(v as *const Value))
            .map(|s| s.to_vec())
            .unwrap_or_default()
    }
}

fn raw_slice(
    d: &mut DecodeTrace,
    sp: &Spans<'_>,
    v: &Value,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), JsonDecodeError> {
    json_decode::slice(d, v, out, "[]object", |_, v, r| {
        *r = sp.raw(v);
        Ok(())
    })
}

const APP_FIELDS: [&str; 21] = [
    "app_id",
    "listen_host",
    "listen_port",
    "aliases",
    "upstream",
    "mode",
    "body_limit_bytes",
    "rules_json",
    "proxy_config",
    "fcgi_doc_root",
    "fcgi_index",
    "custom_gui_rules",
    "custom_script_rules",
    "custom_tuning_rules",
    "maintenance",
    "fcgi_keep_conn",
    "tls",
    "compression",
    "static_files",
    "cache",
    "session_cookies",
];

const TLS_FIELDS: [&str; 8] = [
    "listen",
    "hosts",
    "redirect_listen",
    "source",
    "certificate_id",
    "leaf_sha256",
    "acme_request_id",
    "canonical_host",
];

fn decode_tls(d: &mut DecodeTrace, v: &Value, t: &mut TlsEntry) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "agent.TLSEntry",
        "TLSEntry",
        &TLS_FIELDS,
        |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut t.listen),
                1 => json_decode::strings(d, v, &mut t.hosts)?,
                2 => json_decode::string(d, v, &mut t.redirect_listen),
                3 => json_decode::string(d, v, &mut t.source),
                4 => json_decode::string(d, v, &mut t.certificate_id),
                5 => json_decode::string(d, v, &mut t.leaf_sha256),
                6 => json_decode::string(d, v, &mut t.acme_request_id),
                _ => json_decode::string(d, v, &mut t.canonical_host),
            }
            Ok(())
        },
    )
}

fn decode_compression(
    d: &mut DecodeTrace,
    v: &Value,
    c: &mut CompressionEntry,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "agent.CompressionEntry",
        "CompressionEntry",
        &["enabled", "min_bytes"],
        |d, i, v| {
            match i {
                0 => json_decode::boolean(d, v, &mut c.enabled),
                _ => {
                    let mut n = 0;
                    json_decode::int(d, v, &mut n);
                    if !json_decode::is_null(v) {
                        c.min_bytes = Some(n);
                    }
                }
            }
            Ok(())
        },
    )
}

fn decode_static_files(
    d: &mut DecodeTrace,
    v: &Value,
    f: &mut StaticFilesEntry,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "agent.StaticFilesEntry",
        "StaticFilesEntry",
        &["enabled", "root", "missing", "max_age_s"],
        |d, i, v| {
            match i {
                0 => json_decode::boolean(d, v, &mut f.enabled),
                1 => json_decode::string(d, v, &mut f.root),
                2 => json_decode::string(d, v, &mut f.missing),
                _ => json_decode::int(d, v, &mut f.max_age_s),
            }
            Ok(())
        },
    )
}

/// An optional number: `None` for null, so that an absent number is told from a zero.
fn optional_int(d: &mut DecodeTrace, v: &Value, out: &mut Option<i64>) {
    let mut n = 0;
    json_decode::int(d, v, &mut n);
    *out = (!json_decode::is_null(v)).then_some(n);
}

fn decode_cache_rule(
    d: &mut DecodeTrace,
    v: &Value,
    r: &mut CacheRuleEntry,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "agent.CacheRuleEntry",
        "CacheRuleEntry",
        &["prefix", "action", "ttl_s", "signed_in"],
        |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut r.prefix),
                1 => json_decode::string(d, v, &mut r.action),
                2 => json_decode::int(d, v, &mut r.ttl_s),
                _ => json_decode::boolean(d, v, &mut r.signed_in),
            }
            Ok(())
        },
    )
}

fn decode_cache(d: &mut DecodeTrace, v: &Value, c: &mut CacheEntry) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "agent.CacheEntry",
        "CacheEntry",
        &[
            "enabled",
            "default_ttl_s",
            "stale_if_error_s",
            "disk_bytes",
            "memory_bytes",
            "max_object_bytes",
            "session_cookies",
            "rules",
        ],
        |d, i, v| {
            match i {
                0 => json_decode::boolean(d, v, &mut c.enabled),
                1 => optional_int(d, v, &mut c.default_ttl_s),
                2 => optional_int(d, v, &mut c.stale_if_error_s),
                3 => optional_int(d, v, &mut c.disk_bytes),
                4 => optional_int(d, v, &mut c.memory_bytes),
                5 => optional_int(d, v, &mut c.max_object_bytes),
                6 => json_decode::strings(d, v, &mut c.session_cookies)?,
                _ => json_decode::slice(
                    d,
                    v,
                    &mut c.rules,
                    "[]agent.CacheRuleEntry",
                    decode_cache_rule,
                )?,
            }
            Ok(())
        },
    )
}

fn decode_app(
    d: &mut DecodeTrace,
    sp: &Spans<'_>,
    v: &Value,
    a: &mut BundleApp,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "agent.BundleApp",
        "BundleApp",
        &APP_FIELDS,
        |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut a.app_id),
                1 => json_decode::string(d, v, &mut a.listen_host),
                2 => json_decode::int(d, v, &mut a.listen_port),
                3 => json_decode::strings(d, v, &mut a.aliases)?,
                4 => json_decode::string(d, v, &mut a.upstream),
                5 => json_decode::string(d, v, &mut a.mode),
                6 => json_decode::int(d, v, &mut a.body_limit),
                7 => a.rules_json = sp.raw(v),
                8 => a.proxy_config = sp.raw(v),
                9 => json_decode::string(d, v, &mut a.fcgi_doc_root),
                10 => json_decode::string(d, v, &mut a.fcgi_index),
                11 => raw_slice(d, sp, v, &mut a.custom_gui_rules)?,
                12 => raw_slice(d, sp, v, &mut a.custom_script_rules)?,
                13 => raw_slice(d, sp, v, &mut a.custom_tuning_rules)?,
                14 => a.maintenance = sp.raw(v),
                15 => json_decode::boolean(d, v, &mut a.fcgi_keep_conn),
                16 => json_decode::optional(d, v, &mut a.tls, decode_tls)?,
                17 => json_decode::optional(d, v, &mut a.compression, decode_compression)?,
                18 => json_decode::optional(d, v, &mut a.static_files, decode_static_files)?,
                19 => json_decode::optional(d, v, &mut a.cache, decode_cache)?,
                _ => json_decode::strings(d, v, &mut a.session_cookies)?,
            }
            Ok(())
        },
    )
}

fn decode_unblock(
    d: &mut DecodeTrace,
    v: &Value,
    u: &mut UnblockEntry,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "agent.UnblockEntry",
        "UnblockEntry",
        &["type", "scope", "key"],
        |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut u.type_),
                1 => json_decode::string(d, v, &mut u.scope),
                _ => json_decode::string(d, v, &mut u.key),
            }
            Ok(())
        },
    )
}

const BUNDLE_FIELDS: [&str; 14] = [
    "agent_id",
    "project_id",
    "generation",
    "apps",
    "rules_json",
    "good_bot_cidrs",
    "unblock_entries",
    "management_only",
    "googlebot_cidrs",
    "bingbot_cidrs",
    "good_bot_ranges",
    "good_bot_ranges_stale",
    "held_apps",
    "max_connections",
];

/// Decodes a bundle from `raw`.
pub fn decode_bundle(raw: &[u8]) -> Result<Bundle, String> {
    let v = json_decode::parse(raw).map_err(|e| e.to_string())?;
    let sp = Spans::index(raw, &v).ok_or_else(|| "invalid JSON".to_string())?;
    let mut b = Bundle::default();
    let (mut ranges, mut stale) = (GoodBotRanges::new(), Vec::new());
    json_decode::decode_value_into(&v, &mut b, |d, v, b| {
        json_decode::object(d, v, "agent.Bundle", "Bundle", &BUNDLE_FIELDS, |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut b.agent_id),
                1 => json_decode::string(d, v, &mut b.project_id),
                2 => json_decode::int_as(d, v, &mut b.generation, "int64"),
                3 => json_decode::slice(d, v, &mut b.apps, "[]agent.BundleApp", |d, v, a| {
                    a.raw = sp.raw(v);
                    decode_app(d, &sp, v, a)
                })?,
                4 => b.rules_json = sp.raw(v),
                5 => json_decode::strings(d, v, &mut b.good_bot_cidrs)?,
                6 => json_decode::slice(
                    d,
                    v,
                    &mut b.unblock_entries,
                    "[]agent.UnblockEntry",
                    decode_unblock,
                )?,
                7 => json_decode::boolean(d, v, &mut b.management_only),
                8 => json_decode::strings(d, v, &mut b.googlebot_cidrs)?,
                9 => json_decode::strings(d, v, &mut b.bingbot_cidrs)?,
                10 => {
                    let (read, unread) = read_good_bot_ranges(v);
                    if unread > 0 {
                        tracing::warn!(
                            "[waf-bundle] good_bot_ranges: {unread} values cannot be read and are ignored"
                        );
                    }
                    ranges = read;
                }
                11 => json_decode::strings(d, v, &mut stale)?,
                12 => b.held_apps = serde_json::from_slice(&sp.raw(v)).unwrap_or_default(),
                _ => b.max_connections = sp.raw(v),
            }
            Ok(())
        })
    })
    .map_err(|e| e.to_string())?;
    b.good_bot_ranges = PublishedRanges::new(&ranges, &stale);
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_limit_that_cannot_be_used_is_automatic_and_does_not_refuse_the_bundle() {
        let limit = |json: &str| {
            let b = decode_bundle(json.as_bytes()).unwrap();
            assert_eq!(b.apps.len(), 1, "{json}: the rest of the bundle is read");
            b.connection_limit()
        };
        let with = |value: &str| {
            limit(&format!(
                r#"{{"apps":[{{"app_id":"a"}}],"max_connections":{value}}}"#
            ))
        };
        assert_eq!(limit(r#"{"apps":[{"app_id":"a"}]}"#), Ok(None));
        assert_eq!(with("null"), Ok(None));
        assert_eq!(with("1000"), Ok(Some(1000)));
        assert_eq!(with("12000"), Ok(Some(12_000)));
        assert_eq!(with("262144"), Ok(Some(262_144)));
        for bad in [
            "999",
            "262145",
            "0",
            "-1",
            "1.5",
            "12000.0",
            "1.2e4",
            r#""12000""#,
            "true",
            "[1]",
            "{}",
            "99999999999999999999999",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn raw_fields_keep_input_bytes() {
        let b = decode_bundle(
            br#"{"agent_id":"a1","Generation":7,"rules_json": { "thresholds" : {"block":150} } ,
               "apps":[{"app_id":"x","rules_json":null,"proxy_config":{ },"custom_gui_rules":[{"id":"r"}, null],
               "LISTEN_PORT":8080,"aliases":["A.example"]}],"unknown":[1,{"x":2}],"management_only":false}"#,
        )
        .unwrap();
        assert_eq!(b.agent_id, "a1");
        assert_eq!(b.generation, 7);
        assert_eq!(
            b.rules_json,
            br#"{ "thresholds" : {"block":150} }"#.to_vec()
        );
        let a = &b.apps[0];
        assert_eq!(a.rules_json, b"null".to_vec(), "RawMessage keeps null");
        assert_eq!(a.proxy_config, b"{ }".to_vec());
        assert_eq!(
            a.custom_gui_rules,
            vec![br#"{"id":"r"}"#.to_vec(), b"null".to_vec()]
        );
        assert_eq!(a.listen_port, 8080, "keys match case-insensitively");
        assert_eq!(a.aliases, vec!["A.example".to_string()]);
    }

    #[test]
    fn the_maintenance_object_is_kept_as_written() {
        let b = decode_bundle(
            br#"{"apps":[{"app_id":"x","maintenance":{ "enabled":true,"message":"Back soon","allow_ips":["10.0.0.1"] }},
               {"app_id":"y"},{"app_id":"z","Maintenance":null}]}"#,
        )
        .unwrap();
        assert_eq!(
            b.apps[0].maintenance,
            br#"{ "enabled":true,"message":"Back soon","allow_ips":["10.0.0.1"] }"#.to_vec()
        );
        assert!(b.apps[1].maintenance.is_empty(), "absent stays empty");
        assert_eq!(b.apps[2].maintenance, b"null".to_vec());
    }

    #[test]
    fn fcgi_keep_conn_is_read_and_defaults_to_off() {
        let b = decode_bundle(
            br#"{"apps":[{"app_id":"x","fcgi_keep_conn":true,"maintenance":{"enabled":true}},
               {"app_id":"y"},{"app_id":"z","fcgi_keep_conn":false}]}"#,
        )
        .unwrap();
        let on: Vec<bool> = b.apps.iter().map(|a| a.fcgi_keep_conn).collect();
        assert_eq!(on, [true, false, false]);
        assert_eq!(b.apps[0].maintenance, br#"{"enabled":true}"#.to_vec());
        assert!(b.apps[1].maintenance.is_empty());
    }

    #[test]
    fn the_tls_object_is_read_with_unknown_keys_ignored_and_wrong_types_refused() {
        let b = decode_bundle(
            br#"{"apps":[{"app_id":"x","tls":{"listen":"0.0.0.0:443","Hosts":["a.example.com","b.example.com"],
               "redirect_listen":"0.0.0.0:80","source":"uploaded","certificate_id":"c1","leaf_sha256":"ab",
               "acme_request_id":"r1","Canonical_Host":"a.example.com","future":{"k":[1]}}},{"app_id":"y"},{"app_id":"z","tls":null}]}"#,
        )
        .unwrap();
        assert_eq!(
            b.apps[0].tls,
            Some(TlsEntry {
                listen: "0.0.0.0:443".into(),
                hosts: vec!["a.example.com".into(), "b.example.com".into()],
                redirect_listen: "0.0.0.0:80".into(),
                source: "uploaded".into(),
                certificate_id: "c1".into(),
                leaf_sha256: "ab".into(),
                acme_request_id: "r1".into(),
                canonical_host: "a.example.com".into(),
            })
        );
        assert_eq!(b.apps[1].tls, None, "absent");
        assert_eq!(b.apps[2].tls, None, "null");
        let empty = decode_bundle(br#"{"apps":[{"tls":{}}]}"#).unwrap();
        assert_eq!(empty.apps[0].tls, Some(TlsEntry::default()));

        assert_eq!(
            decode_bundle(br#"{"apps":[{"tls":{"hosts":"a.example.com"}}]}"#).unwrap_err(),
            "apps.tls.hosts: expected an array of strings, got a string"
        );
        assert_eq!(
            decode_bundle(br#"{"apps":[{"tls":{"listen":443}}]}"#).unwrap_err(),
            "apps.tls.listen: expected a string, got a number"
        );
        assert_eq!(
            decode_bundle(br#"{"apps":[{"tls":"yes"}]}"#).unwrap_err(),
            "apps.tls: expected an object, got a string"
        );
    }

    #[test]
    fn the_compression_object_is_read_and_only_enabled_true_turns_it_on() {
        let b = decode_bundle(
            br#"{"apps":[{"app_id":"a","compression":{"enabled":true,"min_bytes":2048}},
               {"app_id":"b","compression":{"enabled":true}},
               {"app_id":"c","compression":{}},
               {"app_id":"d","compression":null},
               {"app_id":"e"},
               {"app_id":"f","compression":{"Enabled":true,"MIN_BYTES":0,"future":1}},
               {"app_id":"g","compression":{"enabled":true,"min_bytes":null}}]}"#,
        )
        .unwrap();
        let on = |enabled, min_bytes| Some(CompressionEntry { enabled, min_bytes });
        let got: Vec<_> = b.apps.iter().map(|a| a.compression.clone()).collect();
        assert_eq!(
            got,
            vec![
                on(true, Some(2048)),
                on(true, None),
                on(false, None),
                None,
                None,
                on(true, Some(0)),
                on(true, None),
            ]
        );
        assert_eq!(
            decode_bundle(br#"{"apps":[{"compression":{"min_bytes":"10"}}]}"#).unwrap_err(),
            "apps.compression.min_bytes: expected an integer, got a string"
        );
        assert_eq!(
            decode_bundle(br#"{"apps":[{"compression":true}]}"#).unwrap_err(),
            "apps.compression: expected an object, got a boolean"
        );
    }

    #[test]
    fn the_static_files_object_is_read_and_only_enabled_true_turns_it_on() {
        let b = decode_bundle(
            br#"{"apps":[{"app_id":"a","static_files":{"enabled":true,"root":"/var/www/a","missing":"not_found","max_age_s":3600}},
               {"app_id":"b","static_files":{"enabled":true,"root":"/srv/b"}},
               {"app_id":"c","static_files":{}},
               {"app_id":"d","static_files":null},
               {"app_id":"e"},
               {"app_id":"f","static_files":{"Enabled":true,"ROOT":"/x","future":1}}]}"#,
        )
        .unwrap();
        let entry = |enabled, root: &str, missing: &str, max_age_s| {
            Some(StaticFilesEntry {
                enabled,
                root: root.into(),
                missing: missing.into(),
                max_age_s,
            })
        };
        let got: Vec<_> = b.apps.iter().map(|a| a.static_files.clone()).collect();
        assert_eq!(
            got,
            vec![
                entry(true, "/var/www/a", "not_found", 3600),
                entry(true, "/srv/b", "", 0),
                entry(false, "", "", 0),
                None,
                None,
                entry(true, "/x", "", 0),
            ]
        );
        assert_eq!(
            decode_bundle(br#"{"apps":[{"static_files":{"max_age_s":"10"}}]}"#).unwrap_err(),
            "apps.static_files.max_age_s: expected an integer, got a string"
        );
        assert_eq!(
            decode_bundle(br#"{"apps":[{"static_files":{"root":5}}]}"#).unwrap_err(),
            "apps.static_files.root: expected a string, got a number"
        );
        assert_eq!(
            decode_bundle(br#"{"apps":[{"static_files":"/var/www"}]}"#).unwrap_err(),
            "apps.static_files: expected an object, got a string"
        );
    }

    #[test]
    fn the_cache_object_and_the_session_cookie_names_are_read() {
        let b = decode_bundle(
            br#"{"apps":[{"app_id":"a","session_cookies":["MyAuth","sb-token"],"cache":{"enabled":true,"default_ttl_s":60,"stale_if_error_s":0,"disk_bytes":33554432,"memory_bytes":null,"max_object_bytes":1024,"session_cookies":["Sid"],"rules":[{"prefix":"/blog/","action":"cache","ttl_s":120,"signed_in":true},{"prefix":"/admin/","action":"bypass","ttl_s":0,"signed_in":false}]}},
               {"app_id":"b","cache":{"enabled":true}},
               {"app_id":"c","cache":{}},
               {"app_id":"d","cache":null,"session_cookies":null},
               {"app_id":"e","cache":{"Enabled":true,"RULES":[{"PREFIX":"/x","future":1}],"future":2}}]}"#,
        )
        .unwrap();
        let a = &b.apps[0];
        assert_eq!(a.session_cookies, ["MyAuth", "sb-token"]);
        let cache = a.cache.clone().unwrap();
        assert_eq!(
            (
                cache.enabled,
                cache.default_ttl_s,
                cache.stale_if_error_s,
                cache.disk_bytes,
                cache.memory_bytes,
                cache.max_object_bytes
            ),
            (true, Some(60), Some(0), Some(33_554_432), None, Some(1024)),
            "a number that is absent or null is not a zero"
        );
        assert_eq!(cache.session_cookies, ["Sid"]);
        assert_eq!(
            cache.rules,
            vec![
                CacheRuleEntry {
                    prefix: "/blog/".into(),
                    action: "cache".into(),
                    ttl_s: 120,
                    signed_in: true
                },
                CacheRuleEntry {
                    prefix: "/admin/".into(),
                    action: "bypass".into(),
                    ttl_s: 0,
                    signed_in: false
                },
            ]
        );
        assert_eq!(
            b.apps[1].cache,
            Some(CacheEntry {
                enabled: true,
                ..CacheEntry::default()
            })
        );
        assert_eq!(b.apps[2].cache, Some(CacheEntry::default()), "{{}} is off");
        assert!(b.apps[3].cache.is_none() && b.apps[3].session_cookies.is_empty());
        let e = b.apps[4].cache.clone().unwrap();
        assert!(e.enabled);
        assert_eq!(e.rules[0].prefix, "/x");
        for (bad, why) in [
            (
                r#"{"apps":[{"cache":{"disk_bytes":"big"}}]}"#,
                "apps.cache.disk_bytes: expected an integer, got a string",
            ),
            (
                r#"{"apps":[{"cache":{"rules":[{"ttl_s":"x"}]}}]}"#,
                "apps.cache.rules.ttl_s: expected an integer, got a string",
            ),
            (
                r#"{"apps":[{"cache":"on"}]}"#,
                "apps.cache: expected an object, got a string",
            ),
            (
                r#"{"apps":[{"session_cookies":[1]}]}"#,
                "apps.session_cookies: expected a string, got a number",
            ),
        ] {
            assert_eq!(decode_bundle(bad.as_bytes()).unwrap_err(), why, "{bad}");
        }
    }

    #[test]
    fn the_good_bot_ranges_come_with_the_bundle() {
        use wafio_agent_pages::good_bots::GoodBots;
        use wafio_engine_rules::GoodBot;

        let decode = |raw: &str| decode_bundle(raw.as_bytes()).unwrap().good_bot_ranges;
        let google = GoodBot {
            name: "Google".into(),
            known: "google".into(),
            ..GoodBot::default()
        };
        let knows = |published: &PublishedRanges, ip: &str| {
            GoodBots::new(std::slice::from_ref(&google), published)
                .find(ip.parse().unwrap(), b"", true, |_| &[])
                .is_some()
        };
        let first = decode(r#"{"good_bot_ranges":{"google":["192.0.2.0/24","nowhere"]}}"#);
        assert!(knows(&first, "192.0.2.7") && !knows(&first, "198.51.100.7"));
        // A later bundle makes lists of its own: the ones made before answer as before.
        let second = decode(r#"{"good_bot_ranges":{"google":["198.51.100.0/24"]}}"#);
        assert!(knows(&second, "198.51.100.7") && knows(&first, "192.0.2.7"));
        for none in [
            "{}",
            r#"{"good_bot_ranges":null}"#,
            r#"{"good_bot_ranges":[1]}"#,
        ] {
            assert_eq!(decode(none), PublishedRanges::default(), "{none}");
        }
        // Stale is read in either order, and its program still passes.
        let raw = r#"{"good_bot_ranges_stale":["google","nothing"],"good_bot_ranges":{"google":["192.0.2.0/24"]}}"#;
        let stale = decode(raw);
        assert_ne!(stale, first);
        assert!(knows(&stale, "192.0.2.7"));
    }

    /// The bundle for a list that the control plane never fetched: no addresses, and the name of
    /// the program in the challenge allowlist.
    #[test]
    fn a_program_whose_list_never_came_passes_the_check_by_name_and_skips_nothing_else() {
        use wafio_agent_pages::challenge::ChallengeSettings;
        use wafio_agent_pages::challenge_handler::{
            ChallengeReason, ChallengeRequest, challenge_if_required,
        };
        use wafio_agent_pages::good_bots::GoodBots;

        let rules = r#"{"bot_protection":{"good_bots":[{"id":"d","name":"DuckDuckGo","known":"duckduckgo","skip":["score","challenge","rate_limits"]}]},"challenge":{"enabled":true,"type":"js_challenge","trigger":"always","secret_key":"k","good_bot_allowlist":["facebookexternalhit","Twitterbot","LinkedInBot","DuckDuckBot"]}}"#;
        let raw = format!(r#"{{"rules_json":{rules}}}"#);
        let b = decode_bundle(raw.as_bytes()).unwrap();
        let ua = "DuckDuckBot/1.1";

        // The entry matches nothing, so nothing says to skip a rate limit.
        let loaded = wafio_engine_rules::load_rules_json(&b.rules_json).unwrap();
        let list = loaded.bot_protection.unwrap().good_bots;
        assert_eq!(list.len(), 1);
        let client = "203.0.113.5".parse().unwrap();
        let found = GoodBots::new(&list, &b.good_bot_ranges);
        assert!(found.find(client, ua.as_bytes(), true, |_| &[]).is_none());

        let doc: serde_json::Value = serde_json::from_slice(&b.rules_json).unwrap();
        let settings =
            ChallengeSettings::from_rules_json(doc["challenge"].to_string().as_bytes()).unwrap();
        let checked = |ua: &str| {
            let request = ChallengeRequest {
                path: b"/",
                request_target: b"/",
                user_agent: ua.as_bytes(),
                ..Default::default()
            };
            let reason = ChallengeReason::BotGate;
            let now = 1_800_000_000;
            challenge_if_required(&request, Some(&settings), b"203.0.113.5", reason, None, now)
                .is_some()
        };
        assert!(!checked(ua) && checked("curl/8.0"));
    }

    #[test]
    fn repeated_keys_merge_into_one_value() {
        let b = decode_bundle(br#"{"apps":[{"app_id":"x","mode":"monitor"}],"apps":[{"upstream":"http://u"}],"rules_json":{"a":1},"rules_json":"s"}"#).unwrap();
        assert_eq!(b.apps.len(), 1);
        assert_eq!(
            b.apps[0].app_id, "x",
            "second decode merges into the existing element"
        );
        assert_eq!(b.apps[0].upstream, "http://u");
        assert_eq!(
            b.rules_json,
            br#""s""#.to_vec(),
            "RawMessage: last value wins"
        );
    }

    #[test]
    fn decode_error_texts() {
        assert_eq!(
            decode_bundle(br#"{"apps":[{"listen_port":"80"}]}"#).unwrap_err(),
            "apps.listen_port: expected an integer, got a string"
        );
        assert_eq!(
            decode_bundle(br#"{"generation":1.5}"#).unwrap_err(),
            "generation: expected an integer, got the number 1.5"
        );
        assert_eq!(
            decode_bundle(b"[]").unwrap_err(),
            "expected an object, got an array"
        );
        assert_eq!(
            decode_bundle(b"{").unwrap_err(),
            "unexpected end of JSON input"
        );
        assert_eq!(decode_bundle(b"null").unwrap(), Bundle::default());
    }
}

//! The upload scan (`scan_uploaded_files`, `render_scan_results`, the default malware engine handle). The
//! hash database itself is crate `wafio-malware`; `deps::engine` re-exports these items.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use wafio_bytetext::strings::{eq_ignore_case, trim_whitespace};
use wafio_domain::json_text::append_quoted_string;
use wafio_domain::multipart::{
    Boundary, FormPart, decode_quoted_printable, form_boundaries, may_name_a_file, read_parts,
    split_media_type,
};
use wafio_engine_rules::{ContentScanConfig, content_scan_reason_label};
pub use wafio_malware::{HashMatcher, SnapshotStatus, Timestamp};

/// The default malware engine with no extra paths: the process-wide database every executor shares (builtin
/// EICAR signature plus the first existing local malware corpus). Set `AnalyzeConfig.malware_hash_engine`
/// to this for every app: `AnalyzeConfig { malware_hash_engine: Some(default_malware_engine()), .. }`.
pub fn default_malware_engine() -> Arc<HashMatcher> {
    wafio_malware::default_engine(&[])
}

/// The scan result of one file (attacker-controlled labels as byte strings).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileScanResult {
    pub database: Option<SnapshotStatus>,
    pub status: String,
    pub reason: String,
    pub source: String,
    pub field_name: Vec<u8>,
    pub filename: Vec<u8>,
    pub size: i64,
    pub content_type: Vec<u8>,
    pub sha256: [u8; 32],
    pub sha256_hex: String,
    pub is_malware: bool,
    pub threat_name: Vec<u8>,
}

fn incomplete(status: &str, reason: &str) -> (Vec<FileScanResult>, Option<FileScanResult>) {
    (
        vec![FileScanResult {
            status: status.into(),
            reason: reason.into(),
            ..Default::default()
        }],
        None,
    )
}

/// Hashes complete objects only; no match is not a safety verdict.
pub fn scan_uploaded_files(
    content_type: &[u8],
    body: &[u8],
    cfg: &ContentScanConfig,
    database: Option<&HashMatcher>,
) -> (Vec<FileScanResult>, Option<FileScanResult>) {
    if !cfg.enabled || cfg.mode == "disabled" || (!cfg.scan_multipart && !cfg.scan_raw_body) {
        return (Vec::new(), None);
    }
    if body.is_empty() && content_type.is_empty() {
        return (Vec::new(), None);
    }
    let Some(database) = database else {
        return incomplete("not_scanned", "database_unavailable");
    };
    let max_size = if cfg.max_scan_size_bytes <= 0 {
        10 * 1024 * 1024
    } else {
        cfg.max_scan_size_bytes
    };
    let parsed = split_media_type(content_type);
    let multipart = content_type
        .trim_ascii_start()
        .get(..10)
        .is_some_and(|m| m.eq_ignore_ascii_case(b"multipart/"));
    if multipart {
        if !cfg.scan_multipart {
            return (Vec::new(), None);
        }
        // Every boundary an application can take from the header, one that does not parse too.
        let boundaries = form_boundaries(content_type);
        if boundaries.is_empty() {
            return incomplete("error", "missing_boundary");
        }
        return scan_form_upload_parts(&boundaries, body, max_size, cfg, database);
    }
    let Some((media_type, _)) = parsed else {
        return incomplete("error", "invalid_content_type");
    };
    if !cfg.scan_raw_body {
        return (Vec::new(), None);
    }
    let mut file = FileScanResult {
        field_name: b"raw_body".to_vec(),
        filename: b"raw_payload".to_vec(),
        size: body.len() as i64,
        content_type: media_type,
        ..Default::default()
    };
    if body.len() as i64 > max_size {
        (file.status, file.reason) = ("not_scanned".into(), "size_limit".into());
    } else {
        file.sha256 = Sha256::digest(body).into();
        lookup_content_hash(&mut file, cfg, database);
    }
    let matched = file.is_malware.then(|| file.clone());
    (vec![file], matched)
}

/// `7bit`, `8bit` and `binary` say that the bytes of the part are sent as they are.
fn is_unencoded(transfer_encoding: &[u8]) -> bool {
    transfer_encoding.is_empty()
        || [&b"7bit"[..], b"8bit", b"binary"]
            .iter()
            .any(|name| eq_ignore_case(transfer_encoding, name))
}

/// A base64 part unpacked, line breaks and blanks set aside; None when it is not base64.
fn decode_base64(data: &[u8]) -> Option<Vec<u8>> {
    let mut packed = data.to_vec();
    packed.retain(|b| !b.is_ascii_whitespace());
    let out = wafio_bytetext::transforms::base64_decode(&packed);
    // It hands back its input when that does not decode, and what decodes gets shorter.
    (packed.is_empty() || out.len() < packed.len()).then_some(out)
}

fn entry(status: &str, reason: &str) -> FileScanResult {
    FileScanResult {
        status: status.into(),
        reason: reason.into(),
        ..Default::default()
    }
}

/// What one group of parts has used of the limits of a scan.
#[derive(Default)]
struct Used {
    parts: usize,
    bytes: i64,
    /// Where the last part starts, and how far the parts so far reach.
    start: Option<usize>,
    end: usize,
    over: bool,
}

fn scan_form_upload_parts(
    boundaries: &[Boundary],
    body: &[u8],
    max_size: i64,
    cfg: &ContentScanConfig,
    database: &HashMatcher,
) -> (Vec<FileScanResult>, Option<FileScanResult>) {
    let form = read_parts(body, boundaries);
    let mut scanned: Vec<FileScanResult> = Vec::new();
    // The limits bound parsing work as well as hashing, non-file fields included. The strict reader's parts
    // have them to themselves. Among what other readers take, a start and a byte count once: a reader that
    // ends a part elsewhere reads the same bytes.
    let mut groups = [Used::default(), Used::default()];
    for part in &form.parts {
        let used = &mut groups[usize::from(part.strict)];
        if used.over {
            continue;
        }
        used.parts += usize::from(used.start != Some(part.offset));
        used.start = Some(part.offset);
        if used.parts > 128 {
            used.over = true;
            scanned.push(entry("not_scanned", "part_limit"));
            continue;
        }
        let label = |v: &[u8]| content_scan_reason_label(v).to_vec();
        let mut file = FileScanResult {
            field_name: label(part.names.first().map_or(&b""[..], Vec::as_slice)),
            filename: label(part.base_names().first().map_or(&b""[..], Vec::as_slice)),
            content_type: label(part.content_type()),
            ..Default::default()
        };
        // Every line counts: readers differ in which of two they take.
        let named = |name: &[u8]| part.encodings.iter().any(|v| eq_ignore_case(v, name));
        let quoted = named(b"quoted-printable");
        let base64 = named(b"base64");
        // A reader may ignore a name it does not know: such a part is looked up as sent and stays marked.
        let unknown = !part.encodings.iter().all(|v| {
            is_unencoded(v)
                || eq_ignore_case(v, b"quoted-printable")
                || eq_ignore_case(v, b"base64")
        });
        let is_file = !file.filename.is_empty()
            || !file.content_type.is_empty()
            || part.dispositions.iter().any(|v| may_name_a_file(v));
        let end = part.offset + part.body.len();
        let written = end.saturating_sub(part.offset.max(used.end)) as i64;
        used.end = used.end.max(end);
        let remaining = max_size - used.bytes;
        file.size = (part.body.len() as i64).min(remaining + 1);
        if written > remaining {
            used.over = true;
            (file.status, file.reason) = ("not_scanned".into(), "size_limit".into());
            scanned.push(file);
            continue;
        }
        used.bytes += written;
        if is_file {
            hash_part(&mut file, part, cfg, database);
            if !file.is_malware {
                let unread = quoted && decode_quoted_printable(part.body).is_none()
                    || base64 && decode_base64(part.body).is_none();
                if unread || unknown {
                    (file.status, file.reason) =
                        ("not_scanned".into(), "unsupported_transfer_encoding".into());
                }
            }
        }
        if part.truncated && !file.is_malware {
            // The bytes so far are not the file: no digest is reported for them.
            (file.sha256, file.sha256_hex) = Default::default();
            (file.status, file.reason) = ("error".into(), "incomplete_part".into());
            scanned.push(file);
            continue;
        }
        if !is_file {
            if unknown {
                (file.status, file.reason) =
                    ("not_scanned".into(), "unsupported_transfer_encoding".into());
                scanned.push(file);
            }
            continue;
        }
        let malware = file.is_malware;
        scanned.push(file);
        if malware {
            let m = scanned.last().cloned();
            return (scanned, m);
        }
    }
    if form.malformed && !form.parts.iter().any(|p| p.truncated) {
        scanned.push(entry("error", "malformed_multipart"));
    }
    (scanned, None)
}

/// Looks up the part as sent, then unpacked. A match on either counts; else the entry names the unpacked
/// file. Nothing is unpacked for a part that matches as sent.
fn hash_part(
    file: &mut FileScanResult,
    part: &FormPart<'_>,
    cfg: &ContentScanConfig,
    database: &HashMatcher,
) {
    let unpacked = std::iter::once_with(|| part.values().split_off(1)).flatten();
    for data in std::iter::once(Cow::Borrowed(part.body)).chain(unpacked) {
        file.sha256 = Sha256::digest(&data).into();
        file.size = data.len() as i64;
        lookup_content_hash(file, cfg, database);
        if file.is_malware {
            break;
        }
    }
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The string list is used only when the compiled set is empty (config not prepared); a prepared set is
/// never empty while its strings are not.
fn hash_is_listed(
    sum: &[u8; 32],
    encoded: &str,
    compiled: &BTreeSet<[u8; 32]>,
    hashes: &[String],
) -> bool {
    if !compiled.is_empty() || hashes.is_empty() {
        return compiled.contains(sum);
    }
    hashes
        .iter()
        .any(|h| eq_ignore_case(trim_whitespace(h.as_bytes()), encoded.as_bytes()))
}

fn lookup_content_hash(file: &mut FileScanResult, cfg: &ContentScanConfig, database: &HashMatcher) {
    file.sha256_hex = hex_lower(&file.sha256);
    file.status = "no_match".into();
    // Project exceptions never mutate the shared threat database.
    if hash_is_listed(
        &file.sha256,
        &file.sha256_hex,
        &cfg.allow_hashes,
        &cfg.custom_allowlist_hashes,
    ) {
        file.status = "allowlisted".into();
        return;
    }
    if hash_is_listed(
        &file.sha256,
        &file.sha256_hex,
        &cfg.block_hashes,
        &cfg.custom_blocklist_hashes,
    ) {
        (file.is_malware, file.threat_name, file.source) =
            (true, b"Custom.Project.Blocklist".to_vec(), "project".into());
    } else {
        let (m, name, status) = database.lookup(&file.sha256);
        (
            file.is_malware,
            file.threat_name,
            file.source,
            file.database,
        ) = (m, name, "database".into(), Some(status));
    }
    if file.is_malware {
        file.status = "match".into();
    }
}

/// The files as a JSON array, fields in struct order with their omitempty rules; None
/// where encoding fails (a database timestamp RFC 3339 cannot carry).
fn encode_scanned_files_json(files: &[FileScanResult]) -> Option<Vec<u8>> {
    let mut o = Vec::new();
    let s = |o: &mut Vec<u8>, key: &str, v: &[u8]| {
        o.extend_from_slice(format!(",\"{key}\":").as_bytes());
        append_quoted_string(o, v);
    };
    o.push(b'[');
    for (i, f) in files.iter().enumerate() {
        if i > 0 {
            o.push(b',');
        }
        o.push(b'{');
        if let Some(d) = &f.database {
            o.extend_from_slice(b"\"database\":{");
            if !d.version.is_empty() {
                o.extend_from_slice(b"\"version\":");
                append_quoted_string(&mut o, d.version.as_bytes());
                o.push(b',');
            }
            if !d.source.is_empty() {
                o.extend_from_slice(b"\"source\":");
                append_quoted_string(&mut o, d.source.as_bytes());
                o.push(b',');
            }
            o.extend_from_slice(
                format!(
                    r#""updated_at":"{}","items":{},"stale":{},"degraded":{}}},"#,
                    d.updated_at.to_json().ok()?,
                    d.items,
                    d.stale,
                    d.degraded
                )
                .as_bytes(),
            );
        }
        o.extend_from_slice(b"\"status\":");
        append_quoted_string(&mut o, f.status.as_bytes());
        for (key, v) in [
            ("reason", f.reason.as_bytes()),
            ("source", f.source.as_bytes()),
            ("field", &f.field_name),
            ("filename", &f.filename),
        ] {
            if !v.is_empty() {
                s(&mut o, key, v);
            }
        }
        o.extend_from_slice(format!(",\"bytes_read\":{}", f.size).as_bytes());
        for (key, v) in [
            ("content_type", &f.content_type[..]),
            ("sha256", f.sha256_hex.as_bytes()),
        ] {
            if !v.is_empty() {
                s(&mut o, key, v);
            }
        }
        if f.is_malware {
            o.extend_from_slice(b",\"matched\":true");
        }
        if !f.threat_name.is_empty() {
            s(&mut o, "signature", &f.threat_name);
        }
        o.push(b'}');
    }
    o.push(b']');
    Some(o)
}

pub fn render_scan_results(files: &[FileScanResult]) -> Vec<u8> {
    let mut out = b"content_scan:".to_vec();
    if files.is_empty() {
        out.extend_from_slice(b"null"); // no files encode as null
    } else {
        // An encoding error is ignored: the detail is then just the prefix.
        out.extend_from_slice(&encode_scanned_files_json(files).unwrap_or_default());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AnalyzeConfig, analyze};
    use wafio_domain::IncomingRequest;
    use wafio_engine_rules::standard_content_scan_config;

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    const B: &str = "b0undary";

    fn sum(b: &[u8]) -> [u8; 32] {
        Sha256::digest(b).into()
    }

    /// A multipart body with one file part per `(field, filename, data)`, as (content type, body).
    fn multipart(parts: &[(&str, &str, &[u8])]) -> (Vec<u8>, Vec<u8>) {
        let mut body = Vec::new();
        for (i, (field, filename, data)) in parts.iter().enumerate() {
            let sep = if i == 0 { "" } else { "\r\n" };
            body.extend_from_slice(
                format!("{sep}--{B}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n")
                    .as_bytes(),
            );
            body.extend_from_slice(data);
        }
        body.extend_from_slice(format!("\r\n--{B}--\r\n").as_bytes());
        (
            format!("multipart/form-data; boundary={B}").into_bytes(),
            body,
        )
    }

    fn engine(payload: &[u8], name: &str) -> HashMatcher {
        let e = HashMatcher::new(10, 0.01);
        e.insert_hash(sum(payload), name.as_bytes());
        e
    }

    #[test]
    fn a_file_is_reached_past_what_other_readers_make_of_the_fields_in_front() {
        let e = engine(EICAR, "EICAR.Standard.Test");
        let mut cfg = standard_content_scan_config();
        let ct = format!("multipart/form-data; boundary={B}").into_bytes();
        // Lines at which some readers end a part and others do not.
        let tail = format!("z--{B}-\r--{B}\rz\n--{B}z\r\n--{B}x");
        let body = |fields: usize, length: usize, params: usize| {
            let field = format!(
                "--{B}\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n{}{tail}\r\n",
                "a".repeat(length)
            );
            let mut body = field.repeat(fields).into_bytes();
            body.extend_from_slice(
                format!(
                    "--{B}\r\nContent-Disposition: form-data; name=\"f\"{}; filename=\"e.com\"\r\n\r\n",
                    "; a=1".repeat(params)
                )
                .as_bytes(),
            );
            body.extend_from_slice(EICAR);
            body.extend_from_slice(format!("\r\n--{B}--\r\n").as_bytes());
            body
        };
        let found = |body: &[u8], cfg: &ContentScanConfig| {
            scan_uploaded_files(&ct, body, cfg, Some(&e)).1.is_some()
        };
        assert!(found(&body(100, 1, 0), &cfg));
        assert!(found(&body(0, 0, 64), &cfg));
        // Many more places where only some readers start a part than a scan takes parts.
        let mut many = format!(
            "--{B}\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\na{}\r\n",
            format!("\r--{B}\rContent-Disposition: form-data; name=\"x\"\r\rv").repeat(200)
        )
        .into_bytes();
        many.extend_from_slice(&body(0, 0, 0));
        assert!(found(&many, &cfg));
        cfg.max_scan_size_bytes = 3_000;
        assert!(found(&body(1, 2_000, 0), &cfg));
    }

    // TestExtractAndScanUploads_MultipartCleanAndMalware
    #[test]
    fn multipart_clean_and_malware() {
        let e = engine(EICAR, "EICAR.Standard.Test");
        let cfg = standard_content_scan_config();
        let (ct, body) = multipart(&[(
            "avatar",
            "profile.jpg",
            b"fake image header JPEG\xFF\xD8\xFF\xE0 and clean content",
        )]);
        let (files, m) = scan_uploaded_files(&ct, &body, &cfg, Some(&e));
        assert!(m.is_none());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].filename, b"profile.jpg");
        assert_eq!(files[0].status, "no_match");

        let (ct, body) = multipart(&[
            ("doc", "notes.txt", b"clean notes content"),
            ("attachment", "eicar.com", EICAR),
        ]);
        let (files, m) = scan_uploaded_files(&ct, &body, &cfg, Some(&e));
        let m = m.expect("malware");
        assert_eq!(
            (m.threat_name.as_slice(), m.filename.as_slice(), m.size),
            (&b"EICAR.Standard.Test"[..], &b"eicar.com"[..], 68)
        );
        assert_eq!(files.len(), 2);
    }

    // TestExtractAndScanUploads_RawBinary + TestContentScanRawDoesNotTrustMIME
    #[test]
    fn raw_binary() {
        let e = engine(b"malicious-binary-payload-test", "Trojan.Linux.Generic");
        let mut cfg = standard_content_scan_config();
        cfg.scan_raw_body = true;
        let (files, m) = scan_uploaded_files(
            b"application/octet-stream",
            b"innocent binary bytes",
            &cfg,
            Some(&e),
        );
        assert!(m.is_none() && files.len() == 1);
        for ct in [
            "text/plain",
            "application/json",
            "image/png",
            "application/octet-stream",
        ] {
            let (_, m) = scan_uploaded_files(
                ct.as_bytes(),
                b"malicious-binary-payload-test",
                &cfg,
                Some(&e),
            );
            assert_eq!(m.expect(ct).threat_name, b"Trojan.Linux.Generic");
        }
    }

    // TestContentScanContracts
    #[test]
    fn contracts() {
        let payload = b"known-hash-fixture";
        let hex = hex_lower(&sum(payload));
        let e = engine(payload, "fixture");
        let mut cfg = standard_content_scan_config();
        cfg.scan_multipart = false;
        let (ct, body) = multipart(&[("file", "fixture.bin", payload)]);
        assert_eq!(
            scan_uploaded_files(&ct, &body, &cfg, Some(&e)),
            (Vec::new(), None)
        );

        let mut cfg = standard_content_scan_config();
        cfg.scan_raw_body = true;
        cfg.custom_allowlist_hashes = vec![hex.to_uppercase()];
        let (files, m) = scan_uploaded_files(b"application/octet-stream", payload, &cfg, Some(&e));
        assert!(m.is_none());
        assert_eq!(files[0].status, "allowlisted");
        cfg.prepare().unwrap();
        assert!(
            scan_uploaded_files(b"application/octet-stream", payload, &cfg, Some(&e))
                .1
                .is_none()
        );

        let mut cfg = standard_content_scan_config();
        cfg.scan_raw_body = true;
        cfg.custom_blocklist_hashes = vec![hex.clone()];
        cfg.prepare().unwrap();
        let m = scan_uploaded_files(
            b"application/octet-stream",
            payload,
            &cfg,
            Some(&HashMatcher::new(10, 0.01)),
        )
        .1;
        assert_eq!(
            m.expect("blocklist").threat_name,
            b"Custom.Project.Blocklist"
        );

        for multipart_body in [false, true] {
            let mut cfg = standard_content_scan_config();
            cfg.scan_raw_body = true;
            cfg.max_scan_size_bytes = payload.len() as i64;
            let mut body = payload.to_vec();
            body.extend_from_slice(b"-different-complete-file");
            let (ct, body) = if multipart_body {
                multipart(&[("file", "fixture.bin", &body)])
            } else {
                (b"application/octet-stream".to_vec(), body)
            };
            assert!(scan_uploaded_files(&ct, &body, &cfg, Some(&e)).1.is_none());
        }
    }

    // TestContentScanIncompleteNeverHasDigest
    #[test]
    fn incomplete_never_has_digest() {
        let e = HashMatcher::new(10, 0.01);
        let mut cfg = standard_content_scan_config();
        cfg.scan_raw_body = true;
        cfg.max_scan_size_bytes = 4;
        for (ct, body, status, reason) in [
            (
                "application/octet-stream",
                "12345",
                "not_scanned",
                "size_limit",
            ),
            ("multipart/form-data", "broken", "error", "missing_boundary"),
            (
                "invalid content type",
                "hello",
                "error",
                "invalid_content_type",
            ),
        ] {
            let (files, m) = scan_uploaded_files(ct.as_bytes(), body.as_bytes(), &cfg, Some(&e));
            assert!(m.is_none() && files.len() == 1);
            assert_eq!(
                (
                    files[0].status.as_str(),
                    files[0].reason.as_str(),
                    files[0].sha256_hex.as_str()
                ),
                (status, reason, "")
            );
        }
        // No database: incomplete before any parsing (the review's fail-open case).
        let (ct, body) = multipart(&[("file", "a.bin", b"x")]);
        let (files, _) = scan_uploaded_files(&ct, &body, &standard_content_scan_config(), None);
        assert_eq!(
            (files[0].status.as_str(), files[0].reason.as_str()),
            ("not_scanned", "database_unavailable")
        );
    }

    // TestContentScanMultipartBounds
    #[test]
    fn multipart_bounds() {
        let e = HashMatcher::new(10, 0.01);
        for (parts, size, budget, want) in [
            (1, 16, 16, "no_match"),
            (1, 17, 16, "not_scanned"),
            (2, 9, 16, "not_scanned"),
            (129, 1, 1024, "not_scanned"),
        ] {
            let data = vec![b'x'; size];
            let list: Vec<(&str, &str, &[u8])> = (0..parts)
                .map(|_| ("file", "file.bin", &data[..]))
                .collect();
            let (ct, body) = multipart(&list);
            let mut cfg = standard_content_scan_config();
            cfg.max_scan_size_bytes = budget;
            let (files, m) = scan_uploaded_files(&ct, &body, &cfg, Some(&e));
            let last = files.last().expect("files");
            assert!(m.is_none() && last.status == want, "{files:?}");
            if want == "not_scanned" {
                assert_eq!(last.sha256_hex, "");
            }
        }
    }

    // TestContentScanBoundsMetadata
    #[test]
    fn bounds_metadata() {
        let field = "f".repeat(1000);
        let filename = format!("{}.bin", "x".repeat(1000));
        let (ct, body) = multipart(&[(&field, &filename, b"ok")]);
        let (files, _) = scan_uploaded_files(
            &ct,
            &body,
            &standard_content_scan_config(),
            Some(&HashMatcher::new(10, 0.01)),
        );
        assert!(
            files.len() == 1 && files[0].filename.len() == 256 && files[0].field_name.len() == 256
        );
    }

    #[test]
    fn transfer_encoding_and_malformed() {
        let e = HashMatcher::new(10, 0.01);
        let cfg = standard_content_scan_config();
        let ct = format!("multipart/form-data; boundary={B}").into_bytes();
        let body = format!(
            "--{B}\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\neA==\r\n--{B}--\r\n"
        );
        let (files, _) = scan_uploaded_files(&ct, body.as_bytes(), &cfg, Some(&e));
        assert_eq!(
            (files[0].reason.as_str(), files[0].size),
            ("unsupported_transfer_encoding", 4)
        );
        let body =
            format!("--{B}\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nvalue-without-end");
        let (files, _) = scan_uploaded_files(&ct, body.as_bytes(), &cfg, Some(&e));
        let last = files.last().unwrap();
        assert_eq!(
            (last.reason.as_str(), last.field_name.as_slice(), last.size),
            ("incomplete_part", &b"f"[..], 17)
        );
    }

    #[test]
    fn a_clean_part_with_another_transfer_encoding_stays_not_scanned() {
        let e = engine(b"qp-payload", "fixture");
        let cfg = standard_content_scan_config();
        let ct = format!("multipart/form-data; boundary={B}").into_bytes();
        for cte in ["x-uuencode", "gzip", "base64, binary"] {
            let body = format!(
                "--{B}\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Transfer-Encoding: {cte}\r\n\r\nclean-payload\r\n--{B}--\r\n"
            );
            let (files, m) = scan_uploaded_files(&ct, body.as_bytes(), &cfg, Some(&e));
            assert!(m.is_none() && files.len() == 1, "{cte}: {files:?}");
            assert_eq!(
                (
                    files[0].status.as_str(),
                    files[0].reason.as_str(),
                    files[0].filename.as_slice()
                ),
                (
                    "not_scanned",
                    "unsupported_transfer_encoding",
                    &b"a.bin"[..]
                ),
                "{cte}"
            );
        }
    }

    // Encoding fails for a snapshot timestamp with a zone hour of 24 or more; the error is dropped.
    #[test]
    fn unmarshalable_database_timestamp_empties_the_detail() {
        let e = HashMatcher::new(10, 0.01);
        let text = format!(
            "# Updated: 2020-01-02T10:00:00+24:00\n{} fixture\n",
            "11".repeat(32)
        );
        e.replace_with_text(&mut text.as_bytes(), "fixture", Timestamp::ZERO)
            .unwrap();
        let (ct, body) = multipart(&[("f", "a.bin", b"clean")]);
        let (files, _) = scan_uploaded_files(&ct, &body, &standard_content_scan_config(), Some(&e));
        assert_eq!(files[0].status, "no_match");
        assert_eq!(render_scan_results(&files), b"content_scan:");
        // a database loaded with an ordinary offset keeps it in the detail
        let text = format!(
            "# Updated: 2020-01-02T10:00:00.5+07:00\n{} fixture\n",
            "11".repeat(32)
        );
        e.replace_with_text(&mut text.as_bytes(), "fixture", Timestamp::ZERO)
            .unwrap();
        let (files, _) = scan_uploaded_files(&ct, &body, &standard_content_scan_config(), Some(&e));
        let got = String::from_utf8(render_scan_results(&files)).unwrap();
        assert!(got.contains(r#""source":"fixture","updated_at":"2020-01-02T10:00:00.5+07:00","items":1,"stale":true,"degraded":false}"#), "{got}");
    }

    // Uploads as clients and tools write them, under both `on_incomplete` settings.
    #[test]
    fn upload_rows_under_both_on_incomplete_settings() {
        const CD: &str = r#"Content-Disposition: form-data; name="f"; filename="a.bin""#;
        const CT: &str = "\r\nContent-Type: application/octet-stream";
        const TE: &str = "\r\nContent-Transfer-Encoding: ";
        const LISTED: &[u8] = b"known-hash-fixture";
        const CLEAN: &[u8] = b"fine";
        // LISTED and CLEAN in base64.
        const LISTED64: &[u8] = b"a25vd24taGFzaC1maXh0dXJl";
        const CLEAN64: &[u8] = b"ZmluZQ==";
        let file = |extra: &str| format!("{CD}{CT}{extra}");
        let encoded = |te: &str| file(&format!("{TE}{te}"));
        let disposition =
            |rest: &str| format!("Content-Disposition: form-data; name=\"f\"; {rest}");
        let field = |te: &str| {
            format!(
                "Content-Disposition: form-data; name=\"t\"\r\nContent-Type: text/plain; charset=UTF-8{TE}{te}"
            )
        };
        let appended = [LISTED, b"\0"].concat();
        // (name, parts, action with on_incomplete log, action with block)
        type Row<'a> = (&'a str, Vec<(String, &'a [u8])>, &'a str, &'a str);
        #[rustfmt::skip]
        let rows: Vec<Row<'_>> = vec![
            ("clean file", vec![(file(""), CLEAN)], "allow", "allow"),
            ("listed file", vec![(file(""), LISTED)], "block", "block"),
            ("listed, binary", vec![(encoded("binary"), LISTED)], "block", "block"),
            ("listed, 8BIT", vec![(encoded("8BIT"), LISTED)], "block", "block"),
            ("clean, binary", vec![(encoded("binary"), CLEAN)], "allow", "allow"),
            ("clean, 8bit", vec![(encoded("8bit"), CLEAN)], "allow", "allow"),
            ("clean, 7bit", vec![(encoded("7bit"), CLEAN)], "allow", "allow"),
            ("8bit field, listed", vec![(field("8bit"), b"v"), (file(""), LISTED)], "block", "block"),
            ("clean, base64", vec![(encoded("base64"), CLEAN64)], "allow", "allow"),
            ("listed, base64", vec![(encoded("BASE64"), LISTED64)], "block", "block"),
            ("listed, base64 in lines", vec![(encoded("base64"), b"a25vd24taGFz\r\naC1maXh0dXJl")], "block", "block"),
            ("listed, quoted-printable", vec![(encoded("quoted-printable"), b"=6Bnown-hash=\r\n-fixture")], "block", "block"),
            ("listed as sent, base64 named", vec![(encoded("base64"), LISTED)], "block", "block"),
            ("listed, base64 among two", vec![(encoded("binary\r\nContent-Transfer-Encoding: base64"), LISTED64)], "block", "block"),
            ("not base64", vec![(encoded("base64"), b"fine!")], "log", "block"),
            ("not quoted-printable", vec![(encoded("quoted-printable"), b"a\x01")], "log", "block"),
            ("other encoding", vec![(encoded("x-uuencode"), CLEAN)], "log", "block"),
            ("listed, other encoding", vec![(encoded("x-uuencode"), LISTED)], "block", "block"),
            ("listed, misspelt encoding", vec![(encoded("bas64"), LISTED)], "block", "block"),
            ("two encodings, one other", vec![(encoded("binary\r\nContent-Transfer-Encoding: x-uuencode"), CLEAN)], "log", "block"),
            ("other encoding, then listed", vec![(encoded("x-uuencode"), CLEAN), (file(""), LISTED)], "block", "block"),
            ("quoted-printable field, clean", vec![(field("quoted-printable"), b"v"), (file(""), CLEAN)], "allow", "allow"),
            ("bad disposition", vec![(disposition(r#"filename="a.bin"; x"#), LISTED)], "block", "block"),
            ("bad disposition, typed", vec![(disposition(r#"filename="a.bin"; x"#) + CT, LISTED)], "block", "block"),
            ("empty filename* after filename", vec![(disposition(r#"filename="a.bin"; filename*=UTF-8''"#), LISTED)], "block", "block"),
            ("filename* alone, other charset", vec![(disposition("filename*=iso-8859-1''a.bin"), LISTED)], "block", "block"),
            ("backslashes in the name", vec![(disposition(r#"name="a\\"; x="; filename=b.bin; y=""#), LISTED)], "block", "block"),
            ("blank before the colon", vec![(file("").replace("Disposition:", "Disposition :").replace(CT, ""), LISTED)], "block", "block"),
            ("listed, base64 with a parameter", vec![(encoded("base64; x=y"), LISTED64)], "block", "block"),
            ("listed, one byte appended", vec![(file(""), &appended)], "allow", "allow"),
        ];
        let database = Arc::new(engine(LISTED, "fixture"));
        let mut wrong = Vec::new();
        for (name, parts, log, block) in rows {
            let mut body = Vec::new();
            for (head, data) in &parts {
                body.extend_from_slice(format!("--{B}\r\n{head}\r\n\r\n").as_bytes());
                body.extend_from_slice(data);
                body.extend_from_slice(b"\r\n");
            }
            body.extend_from_slice(format!("--{B}--\r\n").as_bytes());
            let request = IncomingRequest {
                method: "POST".into(),
                uri: "/up".into(),
                content_type: format!("multipart/form-data; boundary={B}").into_bytes(),
                body,
                ..Default::default()
            };
            for (on_incomplete, want) in [("log", log), ("block", block)] {
                let mut scan = standard_content_scan_config();
                scan.on_incomplete = on_incomplete.into();
                let cfg = AnalyzeConfig {
                    content_scan: Some(scan),
                    malware_hash_engine: Some(database.clone()),
                    ..Default::default()
                };
                let got = analyze(&request, &cfg).action;
                if got != want {
                    wrong.push(format!(
                        "{name}, on_incomplete {on_incomplete}: {got}, want {want}"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn render_matches_recorded_json() {
        let e = engine(EICAR, "EICAR.Standard.Test");
        let (ct, body) = multipart(&[("a<b", "e\u{2028}.com", EICAR)]);
        let (files, _) = scan_uploaded_files(&ct, &body, &standard_content_scan_config(), Some(&e));
        let got = String::from_utf8(render_scan_results(&files)).unwrap();
        let want = [
            r#"content_scan:[{"database":{"updated_at":"0001-01-01T00:00:00Z","items":1,"stale":true,"degraded":false},"#,
            r#""status":"match","source":"database","field":"a\u003cb","filename":"e\u2028.com","bytes_read":68,"#,
            r#""content_type":"application/octet-stream","sha256":""#,
            &hex_lower(&sum(EICAR)),
            r#"","matched":true,"signature":"EICAR.Standard.Test"}]"#,
        ]
        .concat();
        assert_eq!(got, want);
        assert_eq!(
            render_scan_results(&[FileScanResult { status: "not_scanned".into(), reason: "database_unavailable".into(), ..Default::default() }]),
            br#"content_scan:[{"status":"not_scanned","reason":"database_unavailable","bytes_read":0}]"#
        );
    }
}

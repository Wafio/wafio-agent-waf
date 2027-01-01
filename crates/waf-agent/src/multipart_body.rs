//! Multipart body parsing, installed at start into
//! engine-rules' `MULTIPART_PARSE_HOOK` hook (custom rules reading a multipart body; without
//! it such a request panics and fails open). Uses the domain crate's multipart reading.

use wafio_agent_pages::field_names::collect_multipart_part_names;
use wafio_domain::multipart::{MultipartParser, first_header_value, read_form, split_media_type};
use wafio_engine_rules::{
    FILE_PREVIEW_LIMIT_BYTES, MultipartPart, PART_VALUE_LIMIT_BYTES, ParsedBody,
};

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Duplicate field values are comma-joined.
fn append_map_entry(m: &mut std::collections::BTreeMap<String, String>, key: &str, value: &str) {
    match m.get_mut(key) {
        Some(prev) if !prev.is_empty() => {
            prev.push(',');
            prev.push_str(value);
        }
        _ => {
            m.insert(key.to_string(), value.to_string());
        }
    }
}

/// `parseMultipartBody(fullContentType, raw, p)`.
pub fn extract_multipart_fields(full_content_type: &[u8], raw: &[u8], p: &mut ParsedBody) {
    let Some(form) = read_form(full_content_type, raw) else {
        p.parse_error = "multipart boundary missing".into();
        return;
    };
    p.multipart.clear();
    p.multipart_filenames.clear();
    p.multipart_content_types.clear();
    if form.malformed {
        p.parse_error = "malformed multipart body".into();
    }
    for part in &form.parts {
        let mut file_names = part.base_names().into_iter();
        let filename = file_names.next().unwrap_or_default();
        if part.names.is_empty() && filename.is_empty() {
            continue;
        }
        let name = part.names.first().map(|n| s(n)).unwrap_or_default();
        let is_file = !filename.is_empty();
        p.multipart_content_types
            .insert(name.clone(), s(part.content_type()));
        if is_file {
            p.files_count += 1;
            p.multipart_filenames.insert(name.clone(), s(&filename));
        }
        let limit = if is_file && !part.is_field {
            FILE_PREVIEW_LIMIT_BYTES
        } else {
            PART_VALUE_LIMIT_BYTES
        };
        // The text of a quoted-printable part is the decoded one; the other readings follow it, for the
        // rules that test each value.
        let mut values = part.values();
        let quoted = part
            .encodings
            .first()
            .is_some_and(|e| e.eq_ignore_ascii_case(b"quoted-printable"));
        let value = values.remove(usize::from(quoted && values.len() > 1));
        let value = value[..value.len().min(limit)].to_vec();
        append_map_entry(&mut p.multipart, &name, &s(&value));
        p.multipart_parts.push(MultipartPart {
            names: part.names.clone(),
            value,
            filename,
            other_filenames: file_names.collect(),
            content_type: part.content_type().to_vec(),
        });
        for value in values {
            p.multipart_parts.push(MultipartPart {
                names: part.names.clone(),
                value: value[..value.len().min(limit)].to_vec(),
                ..Default::default()
            });
        }
    }
    let mut strict = ParsedBody {
        content_type: p.content_type.clone(),
        ..Default::default()
    };
    read_strictly(full_content_type, raw, &mut strict);
    if !same_parts(p, &strict) {
        p.strict = Some(Box::new(strict));
    }
}

/// Whether a rule reads the same from both.
fn same_parts(a: &ParsedBody, b: &ParsedBody) -> bool {
    a.files_count == b.files_count
        && a.multipart == b.multipart
        && a.multipart_parts == b.multipart_parts
        && a.multipart_filenames == b.multipart_filenames
        && a.multipart_content_types == b.multipart_content_types
}

/// Reads a part's content, at most `limit` bytes.
fn read_limited(r: &mut MultipartParser<'_>, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while out.len() < limit {
        let want = (limit - out.len()).min(buf.len());
        let (n, err) = r.part_read(&mut buf[..want]);
        out.extend_from_slice(&buf[..n]);
        if err.is_some() || n == 0 {
            break;
        }
    }
    out
}

/// The parts as the strict reader alone has them: one file name each, and one value, quoted-printable
/// decoded. A rule holds on this reading too, and a condition that says what a value is not holds on it alone.
fn read_strictly(full_content_type: &[u8], raw: &[u8], p: &mut ParsedBody) {
    let boundary = split_media_type(full_content_type)
        .and_then(|(_, mut params)| params.remove(&b"boundary"[..]))
        .unwrap_or_default();
    if boundary.is_empty() {
        return;
    }
    let mut reader = MultipartParser::new(raw, &boundary);
    while let Ok(mut part) = reader.next_decoded_part() {
        let dispositions = (part.header.get(&b"Content-Disposition"[..]))
            .cloned()
            .unwrap_or_default();
        let names = collect_multipart_part_names(&part.form_field_name(), &dispositions);
        let Some(name) = names.last().map(|n| s(n)) else {
            continue;
        };
        let content_type = first_header_value(&part.header, b"Content-Type").to_vec();
        let filename = part.client_file_name();
        p.multipart_content_types
            .insert(name.clone(), s(&content_type));
        let value = if !filename.is_empty() {
            p.files_count += 1;
            p.multipart_filenames.insert(name.clone(), s(&filename));
            read_limited(&mut reader, FILE_PREVIEW_LIMIT_BYTES)
        } else {
            read_limited(&mut reader, PART_VALUE_LIMIT_BYTES)
        };
        append_map_entry(&mut p.multipart, &name, &s(&value));
        p.multipart_parts.push(MultipartPart {
            names,
            value,
            filename,
            content_type,
            ..Default::default()
        });
    }
}

/// Installs the hooks engine-rules expects from the agent wiring.
pub fn install_engine_hooks() {
    let _ = wafio_engine_rules::MULTIPART_PARSE_HOOK.set(extract_multipart_fields);
    let _ = wafio_engine_rules::TRANSFORMS_HOOK.set(wafio_bytetext::transforms::transform_readings);
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use wafio_application::{AnalyzeConfig, analyze, cache_base_semantic_config};
    use wafio_bodyinspect::prepare_body_for_engines;
    use wafio_domain::IncomingRequest;
    use wafio_engine_rules::{CustomGuiRule, RuleCondition};

    use super::*;

    #[test]
    fn parses_fields_and_files_into_map_entries() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n2\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"/x/shell.php\"\r\nContent-Type: application/x-php\r\n\r\n<?php\r\n--b--\r\n";
        let mut p = ParsedBody::default();
        extract_multipart_fields(b"multipart/form-data; boundary=b", body, &mut p);
        assert_eq!(p.parse_error, "");
        assert_eq!(p.multipart["a"], "1,2");
        assert_eq!(p.multipart_filenames["f"], "shell.php");
        assert_eq!(p.multipart_content_types["f"], "application/x-php");
        assert_eq!(p.files_count, 1);
        assert_eq!(p.multipart_parts.len(), 3);
        let mut q = ParsedBody::default();
        extract_multipart_fields(b"multipart/form-data", body, &mut q);
        assert_eq!(q.parse_error, "multipart boundary missing");
    }

    #[test]
    fn rules_see_every_file_name_and_value_a_reader_takes() {
        use wafio_engine_rules::{RequestRuleContext, RuleBody, all_field_values};
        install_engine_hooks();
        let body = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"; filename*=UTF-8''s.php\r\n\r\nx\r\n--b--\r\n--b\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--\r\n";
        let ctx = RequestRuleContext {
            parsed: Some(RuleBody::new(
                b"multipart/form-data; boundary=b",
                body,
                false,
            )),
            ..Default::default()
        };
        let values = |field: &str| all_field_values(field, &ctx);
        assert_eq!(values("multipart:filename:f"), [&b"s.php"[..], b"a.jpg"]);
        assert_eq!(values("multipart:q"), [&b"aGVsbG8="[..], b"hello"]);
        assert_eq!(values("param:q"), [&b"aGVsbG8="[..], b"hello"]);
    }

    #[test]
    fn an_upload_over_the_parse_limit_is_read_to_it_without_a_mark() {
        use wafio_engine_rules::{BODY_PARSE_LIMIT_BYTES, RuleBody};
        install_engine_hooks();
        let body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n{}\r\n--b--\r\n",
            "x".repeat(BODY_PARSE_LIMIT_BYTES)
        );
        for cut in [false, true] {
            let parsed = RuleBody::new(b"multipart/form-data; boundary=b", body.as_bytes(), cut);
            assert_eq!(parsed.get().multipart_parts[0].value, b"1");
            assert!(!parsed.unread());
        }
    }

    #[test]
    fn rules_read_a_part_behind_any_number_of_fields() {
        use wafio_engine_rules::{
            CustomGuiRule, RequestRuleContext, RuleBody, RuleCondition, gui_rule_matches,
        };
        install_engine_hooks();
        let holds = |field: &str, operator: &str, value: &str, body: &str| {
            let rule = CustomGuiRule {
                id: "r".into(),
                enabled: true,
                action: "block".into(),
                conditions: vec![RuleCondition {
                    field: field.into(),
                    operator: operator.into(),
                    value: value.into(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let ctx = RequestRuleContext {
                parsed: Some(RuleBody::new(
                    b"multipart/form-data; boundary=b",
                    body.as_bytes(),
                    false,
                )),
                ..Default::default()
            };
            gui_rule_matches(&rule, &ctx)
        };
        for in_front in [63, 64, 500] {
            let fields: String = (0..in_front)
                .map(|i| {
                    format!("--b\r\nContent-Disposition: form-data; name=\"n{i}\"\r\n\r\n1\r\n")
                })
                .collect();
            let file = format!(
                "{fields}--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.zzz\"\r\n\r\nx\r\n--b--\r\n"
            );
            assert!(
                holds("multipart:filename", "ends_with", ".zzz", &file),
                "{in_front}"
            );
            let field = format!(
                "{fields}--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nevil\r\n--b--\r\n"
            );
            assert!(holds("multipart:q", "equals", "evil", &field), "{in_front}");
        }
    }

    #[test]
    fn a_rule_holds_on_the_strict_parts_too_and_a_not_condition_on_them_alone() {
        use wafio_engine_rules::{
            CustomGuiRule, RequestRuleContext, RuleBody, RuleCondition, gui_rule_matches,
        };
        install_engine_hooks();
        let holds = |action: &str, field: &str, operator: &str, value: &str, body: &str| {
            let (negate, operator) = match operator.strip_prefix("!") {
                Some(operator) => (true, operator),
                None => (false, operator),
            };
            let rule = CustomGuiRule {
                id: "r".into(),
                enabled: true,
                action: action.into(),
                conditions: vec![RuleCondition {
                    field: field.into(),
                    operator: operator.into(),
                    value: value.into(),
                    negate,
                    ..Default::default()
                }],
                ..Default::default()
            };
            let ctx = RequestRuleContext {
                parsed: Some(RuleBody::new(
                    b"multipart/form-data; boundary=b",
                    body.as_bytes(),
                    false,
                )),
                ..Default::default()
            };
            gui_rule_matches(&rule, &ctx)
        };
        // A later field holds lines that only some readers take for two more parts.
        let inner = |file: &str| {
            format!(
                "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"{file}\"\r\n\r\nx\r\n\
                 --b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nasked\r\n\
                 --b\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\na\
                 \r--b\rContent-Disposition: form-data; name=\"f\"; filename=\"x.jpg\"\r\rjunk\
                 \r--b\rContent-Disposition: form-data; name=\"q\"\r\rmore\r\n--b--\r\n"
            )
        };
        let body = inner("s.php");
        assert!(holds(
            "block",
            "multipart:filename",
            "contains",
            "s.php",
            &body
        ));
        assert!(holds(
            "block",
            "multipart:filename:f",
            "ends_with",
            ".php",
            &body
        ));
        assert!(holds("block", "multipart:q", "equals", "asked", &body));
        assert!(holds(
            "block",
            "multipart:filename",
            "contains",
            "x.jpg",
            &body
        ));
        assert!(!holds(
            "allow",
            "multipart:filename",
            "ends_with",
            ".jpg",
            &body
        ));
        assert!(!holds("allow", "multipart:q", "equals", "asked", &body));
        // One file name in the form that clients of .NET send it: two parameters, two spellings.
        let net = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"=?utf-8?B?eC5wbmc=?=\"; \
                   filename*=utf-8''x.png\r\n\r\nx\r\n--b--\r\n";
        assert!(!holds(
            "block",
            "multipart:filename:f",
            "!ends_with",
            ".png",
            net
        ));
        assert!(holds(
            "block",
            "multipart:filename:f",
            "!ends_with",
            ".jpg",
            net
        ));
        assert!(holds(
            "block",
            "multipart:filename:f",
            "ends_with",
            ".png",
            net
        ));
        assert!(!holds(
            "allow",
            "multipart:filename:f",
            "ends_with",
            ".jpg",
            net
        ));
    }

    // The smallest parts give the most of them that a body under the parse limit can hold.
    #[test]
    fn a_body_of_the_smallest_parts_is_read_whole_and_each_byte_kept_once() {
        use wafio_engine_rules::BODY_PARSE_LIMIT_BYTES;
        let read = |part: &str, last: &str| {
            let n = (BODY_PARSE_LIMIT_BYTES - last.len() - 6) / part.len();
            let body = format!("{}{last}--b--\n", part.repeat(n));
            assert!(body.len() <= BODY_PARSE_LIMIT_BYTES);
            let mut p = ParsedBody::default();
            extract_multipart_fields(b"multipart/form-data; boundary=b", body.as_bytes(), &mut p);
            let kept: usize = p
                .multipart_parts
                .iter()
                .map(|q| q.names.concat().len() + q.value.len() + q.filename.len())
                .sum::<usize>()
                + p.multipart.values().map(String::len).sum::<usize>();
            assert!(kept <= body.len(), "{kept} of {}", body.len());
            (n, p.multipart_parts.len(), p.parse_error)
        };
        let (n, kept, error) = read("--b\nContent-Disposition:a;name=a\n\nx\n", "");
        assert!(n > 1_500);
        assert_eq!((kept, error.as_str()), (n, ""));
        // A part without a name is passed over, and the one behind them all is still read.
        let (n, kept, _) = read("--b\n\n", "--b\nContent-Disposition:a;name=z\n\nv\n");
        assert!(n > 13_000);
        assert_eq!(kept, 1);
    }

    #[test]
    fn a_rule_on_a_part_reads_a_compressed_form() {
        wafio_engine_fake::install();
        install_engine_hooks();
        let mut cfg = AnalyzeConfig {
            custom_gui_rules: vec![CustomGuiRule {
                id: "role".into(),
                enabled: true,
                action: "block".into(),
                conditions: vec![RuleCondition {
                    field: "multipart:role".into(),
                    operator: "equals".into(),
                    value: "admin".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        cache_base_semantic_config(&mut cfg);
        let verdict = |role: &str| {
            let form = format!(
                "--b\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\n{role}\r\n--b--\r\n"
            );
            let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
            gzip.write_all(form.as_bytes()).unwrap();
            let mut req = IncomingRequest {
                method: "POST".into(),
                uri: "/u".into(),
                content_type: "multipart/form-data; boundary=b".into(),
                headers: [(b"Content-Encoding".to_vec(), vec![b"gzip".to_vec()])].into(),
                body: gzip.finish().unwrap(),
                ..Default::default()
            };
            prepare_body_for_engines(&mut req);
            analyze(&req, &cfg).action
        };
        assert_eq!(verdict("admin"), "block");
        assert_eq!(verdict("reader"), "allow");
    }
}

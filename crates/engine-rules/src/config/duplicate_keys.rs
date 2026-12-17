//! Objects that hold two keys the control plane's JSON decoder reads as the same field.

use std::collections::BTreeMap;

use crate::json_decode::{self, JsonDecodeError, Value};

// ---- folded duplicate keys --------------------------------------------------------------

/// The field-name folding of the control plane's JSON decoder.
pub fn fold_key_case(s: &[u8]) -> Vec<u8> {
    use wafio_bytetext::{unicode::next_case_fold_equivalent, utf8};
    let mut b = Vec::with_capacity(s.len());
    for mut r in utf8::to_code_points(s) {
        if r < 0x80 {
            let mut c = r as u8;
            c.make_ascii_uppercase();
            b.push(c);
            continue;
        }
        loop {
            let f = next_case_fold_equivalent(r);
            if f <= r {
                r = f;
                break;
            }
            r = f;
        }
        utf8::push_code_point(&mut b, r);
    }
    b
}

fn short_key(key: &[u8]) -> String {
    let mut k = key.to_vec();
    if k.len() > 48 {
        k.truncate(48);
        k.extend_from_slice("…".as_bytes());
    }
    use wafio_bytetext::{unicode, utf8};
    for r in utf8::to_code_points(&k) {
        if !(r == '_' as i32 || r == '-' as i32 || unicode::is_letter(r) || unicode::is_digit(r)) {
            return String::from_utf8_lossy(&wafio_bytetext::literal::quote(&k)).into_owned();
        }
    }
    String::from_utf8_lossy(&k).into_owned()
}

fn join_key_segments(path: &str, key: &[u8]) -> String {
    if path.is_empty() {
        short_key(key)
    } else {
        format!("{path}.{}", short_key(key))
    }
}

/// Rejects an object holding two keys the control plane's JSON decoder reads as
/// the same field. data must be valid JSON.
pub fn reject_folded_duplicate_keys(data: &[u8]) -> Result<(), JsonDecodeError> {
    let doc = json_decode::parse(data).map_err(|e| e.wrap("rules_json invalid"))?;
    fn walk(v: &Value, path: &str) -> Result<(), JsonDecodeError> {
        match v {
            Value::Object(members) => {
                // A duplicate is reported when its key is reached, after every earlier member's
                // value was walked.
                let mut keys: BTreeMap<Vec<u8>, &[u8]> = BTreeMap::new();
                for (k, child) in members {
                    let folded = fold_key_case(k);
                    if let Some(first) = keys.get(&folded) {
                        let shown = if path.is_empty() {
                            "the top level".to_string()
                        } else {
                            path.to_string()
                        };
                        return Err(JsonDecodeError::from_message(format!(
                            "duplicate key {} (also {}) in rules_json at {shown}; keys in one object may not differ only in case",
                            short_key(k),
                            short_key(first)
                        )));
                    }
                    keys.insert(folded, k);
                    walk(child, &join_key_segments(path, k))?;
                }
                Ok(())
            }
            Value::Array(items) => {
                for (i, child) in items.iter().enumerate() {
                    walk(child, &format!("{path}[{i}]"))?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    walk(&doc, "")
}

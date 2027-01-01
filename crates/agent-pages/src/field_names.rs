//! The form-name, multipart-name and JSON-path helpers field rules use. The names are
//! engine-rules', so a field rule binds a name as the other rules do.

use crate::json_tree::JValue;
use wafio_bytetext::strings::{cut, eq_ignore_case, trim_chars, trim_whitespace};

pub use wafio_engine_rules::field_names::{FormField, split_form_name, unescape_form_leniently};

/// The form name, or every `name` parameter of every Content-Disposition when no form name is
/// found.
pub fn collect_multipart_part_names(
    form_name: &[u8],
    content_dispositions: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    if !form_name.is_empty() {
        return vec![form_name.to_vec()];
    }
    let mut names = Vec::new();
    for param in content_dispositions
        .iter()
        .flat_map(|cd| cd.split(|&c| c == b';'))
    {
        let (key, value, found) = cut(param, b"=");
        if found && eq_ignore_case(trim_whitespace(key), b"name") {
            names.push(trim_chars(trim_whitespace(value), b"\"").to_vec());
        }
    }
    names
}

/// Replaces every value the dot path names with fn(value); with
/// whole, a named array is one value, otherwise each element (nested arrays too).
pub fn remap_json_path(
    node: &mut JValue,
    field: &[u8],
    whole: bool,
    f: &mut dyn FnMut(JValue) -> JValue,
) {
    match node {
        JValue::Object(m) => {
            for (key, child) in m.iter_mut() {
                if eq_ignore_case(key, field) {
                    let v = std::mem::replace(child, JValue::Null);
                    *child = remap_json_leaf(v, whole, f);
                } else if field.len() > key.len()
                    && field[key.len()] == b'.'
                    && eq_ignore_case(&field[..key.len()], key)
                {
                    remap_json_path(child, &field[key.len() + 1..], whole, f);
                }
            }
        }
        JValue::Array(a) => {
            for elem in a.iter_mut() {
                remap_json_path(elem, field, whole, f);
            }
        }
        _ => {}
    }
}

fn remap_json_leaf(v: JValue, whole: bool, f: &mut dyn FnMut(JValue) -> JValue) -> JValue {
    match v {
        JValue::Array(list) if !whole => JValue::Array(
            list.into_iter()
                .map(|e| remap_json_leaf(e, whole, f))
                .collect(),
        ),
        v => f(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_field_matches() {
        for (name, field, want) in [
            ("photo", "photo", true),
            ("photos[]", "photos[]", true),
            ("photos[]", "photos", true),
            ("employees[0][photo]", "employees.photo", true),
            ("employees[12][photo]", "employees[][photo]", true),
            ("employees[a][photo]", "employees.photo", true),
            ("Employees[0][Photo]", "employees.photo", true),
            ("user.email", "user.email", true),
            ("user[email]", "user.email", true),
            ("user_email", "user.email", true),
            ("user email", "user.email", true),
            ("ssn\x00x", "ssn", true),
            ("SSN", "ssn", true),
            ("employees[0][photo]", "photo", false),
            ("photography", "photo", false),
            ("employees[0][name]", "employees.photo", false),
        ] {
            let got =
                FormField::new(field).matches(name.as_bytes(), &split_form_name(name.as_bytes()));
            assert_eq!(got, want, "{field:?} matches {name:?}");
        }
    }
}

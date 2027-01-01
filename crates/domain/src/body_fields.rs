//! The text fields of a request body by name and place, for a rule that treats one of them differently. A name counts only
//! when every reader of the body finds the same single value under it.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use crate::json_text::{is_valid_json, unquote_json_string};
use crate::multipart::read_form;

/// Levels of a JSON document that are read.
const MAX_DEPTH: usize = 64;
/// Fields that are listed.
const MAX_FIELDS: usize = 100_000;
/// The bytes that the names of all of them, and of the fields around them, may take. A body that needs more is not read.
const MAX_NAMES: usize = 2 << 20;
/// Parts that a reading of a multipart body lists at most.
const MAX_PARTS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyField {
    /// `json:/posts/*/title` (a JSON pointer, `*` for the elements of a list), `form:title` or `multipart:title`.
    pub component: String,
    /// The value as sent. That of a JSON string has its quotes.
    pub range: Range<usize>,
    /// Another reader may find another value under this name.
    pub is_ambiguous: bool,
}

/// The fields of a body that is what its content type says. None for another one, and for one that is read in part.
pub fn body_fields(content_type: &[u8], body: &[u8]) -> Option<Vec<BodyField>> {
    let kind = String::from_utf8_lossy(content_type).to_ascii_lowercase();
    let mut parts = kind.split(';').map(str::trim);
    let media = parts.next()?;
    let charset = parts.find_map(|part| part.strip_prefix("charset="));
    if charset.is_some_and(|name| !matches!(name.trim_matches('"'), "utf-8" | "utf8")) {
        return None;
    }
    if media == "multipart/form-data" {
        return multipart_fields(content_type, body);
    }
    let text = std::str::from_utf8(body).ok()?;
    if media == "application/json" || media.starts_with("application/") && media.ends_with("+json")
    {
        json_fields(text)
    } else if media == "application/x-www-form-urlencoded" {
        form_fields(text)
    } else {
        None
    }
}

/// The body with the named fields empty. None when none of them is in it, and when it is not certain what they hold.
pub fn without_fields(content_type: &[u8], body: &[u8], components: &[String]) -> Option<Vec<u8>> {
    let fields = body_fields(content_type, body)?;
    let mut out = Vec::with_capacity(body.len());
    let mut kept = 0;
    for field in &fields {
        let is_named = |component: &String| field.component == *component;
        // An object or a list under the name is no text field.
        let is_inside = |component: &String| {
            field
                .component
                .strip_prefix(component.as_str())
                .is_some_and(|rest| component.starts_with("json:") && rest.starts_with('/'))
        };
        if components.iter().any(is_inside) {
            return None;
        }
        if components.iter().any(is_named) {
            if field.is_ambiguous {
                return None;
            }
            out.extend_from_slice(&body[kept..field.range.start]);
            if field.component.starts_with("json:") {
                out.extend_from_slice(b"\"\"");
            }
            kept = field.range.end;
        }
    }
    if kept == 0 {
        return None;
    }
    out.extend_from_slice(&body[kept..]);
    Some(out)
}

struct Json<'a> {
    text: &'a [u8],
    at: usize,
    fields: Vec<BodyField>,
    names_left: usize,
}

fn json_fields(text: &str) -> Option<Vec<BodyField>> {
    // Every step below relies on this.
    if !is_valid_json(text.as_bytes()) {
        return None;
    }
    let mut json = Json {
        text: text.as_bytes(),
        at: 0,
        fields: Vec::new(),
        names_left: MAX_NAMES,
    };
    json.value(&mut "json:".to_string(), 0)?;
    Some(json.fields)
}

impl Json<'_> {
    fn skip_blanks(&mut self) {
        while self.text.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            self.at += 1;
        }
    }

    /// The string that starts here, with its quotes.
    fn string(&mut self) -> Option<Range<usize>> {
        let start = self.at;
        self.at += 1;
        loop {
            match self.text.get(self.at)? {
                b'\\' => self.at += 2,
                b'"' => {
                    self.at += 1;
                    return Some(start..self.at);
                }
                _ => self.at += 1,
            }
        }
    }

    fn value(&mut self, path: &mut String, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH || self.fields.len() > MAX_FIELDS {
            return None;
        }
        self.skip_blanks();
        let len = path.len();
        match self.text.get(self.at)? {
            b'"' => {
                let range = self.string()?;
                self.names_left = self.names_left.checked_sub(path.len())?;
                self.fields.push(BodyField {
                    component: path.clone(),
                    range,
                    is_ambiguous: false,
                });
            }
            b'[' => {
                path.push_str("/*");
                self.members(b']', |json| json.value(path, depth + 1))?;
            }
            b'{' => {
                let mut names: HashMap<String, Range<usize>> = HashMap::new();
                self.members(b'}', |json| {
                    let key = json.string()?;
                    let key = String::from_utf8(unquote_json_string(&json.text[key])?).ok()?;
                    json.skip_blanks();
                    json.at += 1;
                    path.truncate(len);
                    path.push('/');
                    path.push_str(&key.replace('~', "~0").replace('/', "~1"));
                    let first = json.fields.len();
                    json.value(path, depth + 1)?;
                    let own = first..json.fields.len();
                    let is_star = key == "*";
                    let before = names.insert(key.to_lowercase(), own.clone());
                    if before.is_some() || is_star {
                        for i in before.into_iter().flatten().chain(own) {
                            json.fields[i].is_ambiguous = true;
                        }
                    }
                    Some(())
                })?;
            }
            // A number or a word.
            _ => {
                let end = |c: &u8| !matches!(c, b',' | b']' | b'}') && !c.is_ascii_whitespace();
                self.at += self.text[self.at..].iter().take_while(|c| end(c)).count();
            }
        }
        path.truncate(len);
        Some(())
    }

    /// The members of the list or the object that starts here.
    fn members(&mut self, close: u8, mut one: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
        self.at += 1;
        loop {
            self.skip_blanks();
            match self.text.get(self.at)? {
                b',' => self.at += 1,
                c if *c == close => {
                    self.at += 1;
                    return Some(());
                }
                _ => one(self)?,
            }
        }
    }
}

/// The names of a form, compared the way the loosest reader does: without case, and with the characters that PHP turns into
/// others.
struct FormNames {
    names_left: usize,
    count: HashMap<String, usize>,
    /// The names that others go on from: `a` and `a[b]` of `a[b][c]`.
    parents: HashSet<String>,
}

fn loose_name(name: &str) -> String {
    let name = name.split('\0').next().unwrap_or_default().trim();
    let root = name.find('[').unwrap_or(name.len());
    let root_name = name[..root].replace([' ', '.'], "_");
    (root_name + &name[root..]).to_lowercase()
}

fn parents(name: &str) -> impl Iterator<Item = &str> {
    name.match_indices('[').map(|(at, _)| &name[..at])
}

impl FormNames {
    fn new() -> Self {
        FormNames {
            names_left: MAX_NAMES,
            count: HashMap::new(),
            parents: HashSet::new(),
        }
    }

    /// None when the names are too long, or one of them says in which charset the others are.
    fn add(&mut self, name: &str) -> Option<()> {
        let name = loose_name(name);
        if name == "_charset_" {
            return None;
        }
        for parent in parents(&name) {
            self.names_left = self.names_left.checked_sub(parent.len())?;
            self.parents.insert(parent.to_string());
        }
        *self.count.entry(name).or_default() += 1;
        Some(())
    }

    fn is_ambiguous(&self, name: &str) -> bool {
        let name = loose_name(name);
        self.count.get(&name) != Some(&1)
            || self.parents.contains(&name)
            || parents(&name).any(|parent| self.count.contains_key(parent))
    }
}

fn decoded_name(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' => {
                // Readers do not agree on another escape, such as `%u0061`.
                let hex = name.get(at + 1..at + 3)?;
                if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                out.push(u8::from_str_radix(hex, 16).ok()?);
                at += 2;
            }
            c => out.push(c),
        }
        at += 1;
    }
    String::from_utf8(out).ok()
}

fn form_fields(text: &str) -> Option<Vec<BodyField>> {
    let mut names = FormNames::new();
    let mut found = Vec::new();
    let mut start = 0;
    for pair in text.split('&') {
        let from = start;
        start += pair.len() + 1;
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decoded_name(name)?;
        names.add(&name)?;
        if found.len() >= MAX_FIELDS {
            return None;
        }
        let end = from + pair.len();
        // Some readers start another pair at a semicolon.
        found.push((name, end - value.len()..end, value.contains(';')));
    }
    let fields = found
        .into_iter()
        .filter(|(_, range, _)| !range.is_empty())
        .map(|(name, range, is_split)| BodyField {
            is_ambiguous: is_split || names.is_ambiguous(&name),
            component: format!("form:{name}"),
            range,
        });
    Some(fields.collect())
}

fn multipart_fields(content_type: &[u8], body: &[u8]) -> Option<Vec<BodyField>> {
    let form = read_form(content_type, body)?;
    if form.malformed || form.differ || form.long_header || form.parts.len() >= MAX_PARTS {
        return None;
    }
    let mut names = FormNames::new();
    for name in form.parts.iter().flat_map(|part| &part.names) {
        names.add(std::str::from_utf8(name).ok()?)?;
    }
    let mut fields = Vec::new();
    for part in &form.parts {
        let is_text = part.content_types.iter().all(|kind| {
            let kind = String::from_utf8_lossy(kind).to_ascii_lowercase();
            let kind = kind.replace(' ', "");
            matches!(kind.as_str(), "text/plain" | "text/plain;charset=utf-8")
        });
        let is_plain = part.is_field
            && part.strict
            && !part.only_a_file
            && !part.truncated
            && !part.iso2022
            && part.file_names.is_empty()
            && part.encodings.is_empty();
        let [name] = part.names.as_slice() else {
            continue;
        };
        let name = std::str::from_utf8(name).ok()?;
        if part.body.is_empty() {
            continue;
        }
        fields.push(BodyField {
            component: format!("multipart:{name}"),
            range: part.offset..part.offset + part.body.len(),
            is_ambiguous: !is_text || !is_plain || names.is_ambiguous(name),
        });
    }
    Some(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &[u8] = b"application/json; charset=UTF-8";
    const FORM: &[u8] = b"application/x-www-form-urlencoded";
    const PARTS: &[u8] = b"multipart/form-data; boundary=b";

    fn without(kind: &[u8], body: &str, components: &[&str]) -> Option<String> {
        let components: Vec<String> = components.iter().map(|c| c.to_string()).collect();
        without_fields(kind, body.as_bytes(), &components)
            .map(|body| String::from_utf8(body).unwrap())
    }

    fn part(name: &str, value: &str) -> String {
        format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
    }

    #[test]
    fn the_named_field_is_empty_and_the_rest_stays() {
        let body = r#"{"id":5, "content" : "a \"b\" }", "meta":{"content":"c"},"title":"t"}"#;
        assert_eq!(
            without(JSON, body, &["json:/content"]).unwrap(),
            r#"{"id":5, "content" : "", "meta":{"content":"c"},"title":"t"}"#
        );
        let body = r#"{"posts":[{"text":"a","id":1},{"id":2,"text":"b"}],"text":"c"}"#;
        assert_eq!(
            without(JSON, body, &["json:/posts/*/text"]).unwrap(),
            r#"{"posts":[{"text":"","id":1},{"id":2,"text":""}],"text":"c"}"#
        );
        assert_eq!(
            without(JSON, r#"{"a/b":{"c~d":"x"}}"#, &["json:/a~1b/c~0d"]).unwrap(),
            r#"{"a/b":{"c~d":""}}"#
        );
        assert_eq!(
            without(FORM, "id=1&content=a%20b&x=2", &["form:content"]).unwrap(),
            "id=1&content=&x=2"
        );
        assert_eq!(
            without(FORM, "acf%5Bone%5D=a&acf%5Btwo%5D=b", &["form:acf[one]"]).unwrap(),
            "acf%5Bone%5D=&acf%5Btwo%5D=b"
        );
        let body = part("id", "1") + &part("content", "a\r\nb") + "--b--\r\n";
        assert_eq!(
            without(PARTS, &body, &["multipart:content"]).unwrap(),
            part("id", "1") + &part("content", "") + "--b--\r\n"
        );
    }

    #[test]
    fn a_name_with_more_than_one_value_names_no_field() {
        for body in [
            r#"{"content":"a","content":"b"}"#,
            r#"{"content":"a","Content":"b"}"#,
            r#"{"content":"a","CONTENT":5}"#,
            r#"{"content":"a","cont\u0065nt":"b"}"#,
            r#"{"content":{"raw":"a"}}"#,
            r#"{"content":["a"]}"#,
            r#"{"x":{"content":"a"}}"#,
            r#"[{"content":"a"}]"#,
            r#"{"content":"a"} "#,
            r#"{"content":"a"}x"#,
            r#"{"content":"a",}"#,
            "content=a",
            "",
        ] {
            let is_whole = body == r#"{"content":"a"} "#;
            assert_eq!(
                without(JSON, body, &["json:/content"]).is_some(),
                is_whole,
                "{body}"
            );
        }
        assert_eq!(without(JSON, r#"{"*":{"a":"b"}}"#, &["json:/*/a"]), None);
        for body in [
            "content=a&content=b",
            "content=a&Content=b",
            "content=a&content%5B%5D=b",
            "content=a&content%5Bx%5D=b",
            "content=a&%63ontent=b",
            "content=a&content%00x=b",
            "content=a&+content=b",
            "content=a;id=1",
            "content=a&%u0063ontent=b",
            "content=a&x%zz=b",
            "content",
            "content=",
            "x=content",
        ] {
            assert_eq!(without(FORM, body, &["form:content"]), None, "{body}");
        }
        assert_eq!(without(FORM, "a.b=1&a_b=2", &["form:a.b"]), None);
        assert_eq!(
            without(FORM, "a%5Bb%5D=1&a%5Bb%5D%5Bc%5D=2", &["form:a[b]"]),
            None
        );
        let end = "--b--\r\n";
        let file =
            "--b\r\nContent-Disposition: form-data; name=\"content\"; filename=\"a\"\r\n\r\nx\r\n";
        for body in [
            part("content", "a") + &part("content", "b") + end,
            part("content", "a") + &part("Content", "b") + end,
            part("content", "a") + &part("content[]", "b") + end,
            part("content", "a") + file + end,
            file.to_string() + end,
            part("content", "a"),
            part("content\"; name=\"x", "a") + end,
            part("content", "a")
                .replace("\r\n\r\n", "\r\nContent-Transfer-Encoding: base64\r\n\r\n")
                + end,
        ] {
            assert_eq!(
                without(PARTS, &body, &["multipart:content"]),
                None,
                "{body}"
            );
        }
    }

    #[test]
    fn long_names_take_no_more_than_their_room() {
        let brackets = format!("a{}=1&content=b", "[".repeat(100_000));
        assert_eq!(without(FORM, &brackets, &["form:content"]), None);
        let list = r#""","#.repeat(5_000);
        let body = format!(r#"{{"{}":[{list}1],"content":"b"}}"#, "k".repeat(5_000));
        assert_eq!(without(JSON, &body, &["json:/content"]), None);
        // An ordinary long list.
        let list = r#"{"name":"a","text":"b"},"#.repeat(20_000);
        let body = format!(r#"{{"items":[{list}1],"content":"b"}}"#);
        assert!(without(JSON, &body, &["json:/content"]).is_some());
    }

    #[test]
    fn a_body_of_another_type_has_no_fields() {
        let body = r#"{"content":"a"}"#;
        for kind in [
            "text/plain",
            "",
            "application/json; charset=utf-7",
            "application/xml",
        ] {
            assert_eq!(
                without(kind.as_bytes(), body, &["json:/content"]),
                None,
                "{kind}"
            );
        }
        assert!(without(b"application/vnd.api+json", body, &["json:/content"]).is_some());
        assert_eq!(
            without(JSON, body, &["form:content", "content", "json:content"]),
            None
        );
        assert_eq!(body_fields(JSON, b"{\"a\":\"\xff\"}"), None);
        assert_eq!(body_fields(FORM, b"content=a&_charset_=utf-7"), None);
        let deep = "[".repeat(80) + "\"a\"" + &"]".repeat(80);
        assert_eq!(body_fields(JSON, deep.as_bytes()), None);
    }
}

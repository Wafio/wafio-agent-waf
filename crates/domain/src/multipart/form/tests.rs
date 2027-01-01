use super::*;

const ATTACK: &str = "1' union select password from users-- -";
const CD: &str = "Content-Disposition: form-data; ";
const MP: &str = "multipart/form-data; boundary=b";

fn part(value: &str, head: &str) -> String {
    format!("--b\r\n{head}\r\n\r\n{value}\r\n")
}

fn cmd(value: &str) -> String {
    part(value, &format!("{CD}name=\"cmd\""))
}

fn with_params(value: &str, params: &str) -> String {
    part(value, &format!("{CD}{params}")) + "--b--\r\n"
}

/// True when some part named `name` is a field holding `needle`.
fn field_holds(content_type: &str, body: &[u8], name: &str, needle: &str) -> bool {
    read_form(content_type.as_bytes(), body).is_some_and(|form| {
        form.parts.iter().any(|p| {
            p.is_field
                && p.names.iter().any(|n| n == name.as_bytes())
                && p.values()
                    .iter()
                    .any(|v| memmem::find(v, needle.as_bytes()).is_some())
        })
    })
}

#[test]
fn every_shape_a_reader_takes_is_read() {
    let a = ATTACK;
    let ok = format!("--b\r\n{CD}name=\"a\"\r\n\r\n1\r\n");
    let end = "--b--\r\n";
    let plain = cmd(a) + end;
    let qp = format!("{CD}name=\"cmd\"\r\nContent-Transfer-Encoding: quoted-printable");
    let other = plain.replace("--b", "--A");
    let shapes: Vec<(&str, &str, String)> = vec![
        ("plain", MP, plain.clone()),
        ("after the closing line", MP, format!("{ok}{end}{plain}")),
        ("after, no last line", MP, format!("{ok}{end}{}", cmd(a))),
        (
            "after, text between",
            MP,
            format!("{ok}{end}hello\r\n{plain}"),
        ),
        ("after --b--x", MP, format!("{ok}--b--x\r\n{plain}")),
        ("after --b x", MP, format!("{ok}--b x\r\n{plain}")),
        (
            "quoted then text",
            "multipart/form-data; boundary=\"A\"b",
            other.clone(),
        ),
        (
            "QP, control first",
            MP,
            part(&format!("\x01{a}"), &qp) + end,
        ),
        (
            "QP, bad escape first",
            MP,
            part(&format!("=\x01{a}"), &qp) + end,
        ),
        (
            "QP, long value",
            MP,
            part(&("A".repeat(5000) + a), &qp) + end,
        ),
        ("QP, plain value", MP, part(a, &qp) + end),
        ("control first", MP, cmd(&format!("\x01{a}")) + end),
        (
            "filename* only",
            MP,
            with_params(a, "name=\"cmd\"; filename*=UTF-8''a.txt"),
        ),
        (
            "filename*0 only",
            MP,
            with_params(a, "name=\"cmd\"; filename*0=a.txt"),
        ),
        (
            "xfilename",
            MP,
            with_params(a, "name=\"cmd\"; xfilename=\"a.txt\""),
        ),
        (
            "file line, field line",
            MP,
            with_params(
                a,
                &format!("name=\"f\"; filename=\"a.txt\"\r\n{CD}name=\"cmd\""),
            ),
        ),
        (
            "field line, file line",
            MP,
            with_params(
                a,
                &format!("name=\"cmd\"\r\n{CD}name=\"f\"; filename=\"a.txt\""),
            ),
        ),
        (
            "empty filename",
            MP,
            with_params(a, "name=\"cmd\"; filename=\"\""),
        ),
        ("text after the quote", MP, with_params(a, "name=\"cmd\"x")),
        (
            "filename inside quotes",
            MP,
            with_params(a, "name=\"cmd\"; x='; filename=a.txt; '"),
        ),
        ("single quotes", MP, with_params(a, "name='cmd'")),
        ("LF lines", MP, plain.replace("\r\n", "\n")),
        ("CR lines", MP, plain.replace("\r\n", "\r")),
        (
            "first line LF",
            MP,
            format!("--b\n{CD}name=\"a\"\r\n\r\n1\r\n{plain}"),
        ),
        (
            "LF before a boundary",
            MP,
            format!("--b\r\n{CD}name=\"a\"\r\n\r\n1\n{plain}"),
        ),
        (
            "space after the boundary",
            MP,
            plain.replacen("--b\r\n", "--b \r\n", 1),
        ),
        (
            "folded header",
            MP,
            part(a, "Content-Disposition: form-data;\r\n name=\"cmd\"") + end,
        ),
        (
            "attachment",
            MP,
            part(a, "Content-Disposition: attachment; name=\"cmd\"") + end,
        ),
        (
            "no type",
            MP,
            part(a, "Content-Disposition: name=\"cmd\"") + end,
        ),
        (
            "line without a colon",
            MP,
            part(a, &format!("X\r\n{CD}name=\"cmd\"")) + end,
        ),
        (
            "NUL in a header",
            MP,
            with_params(a, "name=\"cmd\"; x=\"\0\""),
        ),
        (
            "long header",
            MP,
            part(a, &format!("X: {}\r\n{CD}name=\"cmd\"", "a".repeat(9000))) + end,
        ),
        (
            "multipart/mixed",
            "multipart/mixed; boundary=b",
            plain.clone(),
        ),
        ("capitals", "Multipart/Form-Data; Boundary=b", plain.clone()),
        (
            "no semicolon",
            "multipart/form-data boundary=b",
            plain.clone(),
        ),
        (
            "before any boundary",
            MP,
            format!("{CD}name=\"cmd\"\r\n\r\n{a}\r\n--b--\r\n"),
        ),
        (
            "boundary after a long line",
            MP,
            format!("{ok}{end}{}{plain}", "x".repeat(5120)),
        ),
        (
            "header line of the buffer size",
            MP,
            format!(
                "--b\r\n{CD}name=\"cmd\"\r\nX: {}\r\n{a}\r\n\r\nok\r\n--b--\r\n",
                "a".repeat(5120 - 3)
            ),
        ),
    ];
    for (label, content_type, body) in shapes {
        assert!(
            field_holds(content_type, body.as_bytes(), "cmd", a),
            "{label}"
        );
    }
    // These name a part that PHP reads under another name, or not at all: the value is read all the same.
    for params in ["name=\"cmd\\\"; filename=\\\"a.txt\"", "name=cmd\\"] {
        let body = with_params(a, params);
        let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
        assert!(
            form.parts
                .iter()
                .any(|p| p.is_field && p.body == a.as_bytes()),
            "{params}"
        );
    }
}

/// The boundaries of the header that more than one kind of reader takes.
fn shared(content_type: &str) -> Vec<Vec<u8>> {
    let all = form_boundaries(content_type.as_bytes()).into_iter();
    all.filter(Boundary::is_shared).map(|b| b.value).collect()
}

#[test]
fn a_header_with_two_boundaries() {
    for two in [
        "multipart/form-data; xboundary=A; boundary=b",
        "multipart/form-data; boundary=A; boundary=b",
        "multipart/form-data; boundary=A,x",
        "multipart/form-data; boundary*=UTF-8''b; boundary=A",
        "multipart/form-data; a=\"boundary=A\"; boundary=b",
        "multipart/form-data; boundary= b",
        "multipart/form-data; boundary=\"b\" x",
        "multipart/form-data; boundary=\"b",
    ] {
        assert!(shared(two).len() > 1, "{two}");
    }
    for (one, boundary) in [
        (MP, "b"),
        (
            "multipart/form-data; boundary=----=_Part_1_16.17",
            "----=_Part_1_16.17",
        ),
        (
            "multipart/form-data; boundary=\"----=_Part_1\"",
            "----=_Part_1",
        ),
        (
            "multipart/form-data;boundary=----WebKitFormBoundaryAbC",
            "----WebKitFormBoundaryAbC",
        ),
        ("multipart/form-data; charset=utf-8; boundary=abc;", "abc"),
        (
            "multipart/form-data; boundary=\"a;b\"; charset=utf-8",
            "a;b",
        ),
        ("multipart/form-data; boundary=b; boundary=b", "b"),
        ("multipart/form-data; Boundary=b", "b"),
        ("multipart/form-data; boundary=abc ; charset=utf-8", "abc"),
        ("multipart/form-data; boundary=b x", "b x"),
        ("multipart/form-data; boundary=b/c", "b/c"),
    ] {
        assert_eq!(shared(one), [boundary.as_bytes()], "{one}");
    }
    assert!(form_boundaries(b"multipart/form-data").is_empty());
    assert!(read_form(b"multipart/form-data; boundary=", b"x").is_none());
}

#[test]
fn file_names_a_reader_takes() {
    for params in [
        "filename=\"s.php\"",
        "filename=\"s.php\"; x",
        "filename='s.php'",
        "filename=\"a.txt\"; filename=\"s.php\"",
        "filename=\"s.php\"; filename=\"a.txt\"",
        "filename=\"a.jpg\"; filename*=UTF-8''s.php",
        "filename=\"s.php\"; filename*=UTF-8''a.jpg",
        "filename*=UTF-8''s%2Ephp",
        "filename*0=s; filename*1=.php",
        "filename*1=hp; filename*0=s.p",
        "filename=\"C:\\x\\s.php\"",
        "filename=\"/tmp/s.php\"",
        "filename=\"s.ph&#112;\"",
        "filename=\"s.ph\\p\"",
    ] {
        let body = with_params("hello", &format!("name=\"f\"; {params}"));
        let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
        assert!(
            form.parts[0].base_names().iter().any(|n| n == b"s.php"),
            "{params}: {:?}",
            form.parts[0].file_names
        );
    }
    let body = with_params("v", "name=\"us\\er\"; filename=\"x.jpg\"y.php\"");
    let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
    assert!(form.parts[0].names.iter().any(|n| n == b"user"));
    let files = &form.parts[0].file_names;
    assert!(files.iter().any(|n| n == b"x.jpg\"y.php"), "{files:?}");
}

#[test]
fn a_file_name_is_cleaned_as_django_unescapes_it() {
    let body = with_params("v", "name=\"f\"; filename=\"s&ltx.php\"");
    let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
    let names = form.parts[0].base_names();
    assert!(names.iter().any(|n| n == b"s<x.php"), "{names:?}");
}

#[test]
fn field_and_file() {
    let read = |params: &str| {
        let body = with_params("v", params);
        let part = read_form(MP.as_bytes(), body.as_bytes())
            .unwrap()
            .parts
            .remove(0);
        (part.is_field, !part.file_names.is_empty())
    };
    assert_eq!(read("name=\"a\""), (true, false));
    assert_eq!(read("name=\"a\"; filename=\"x\""), (false, true));
    assert_eq!(read("name=\"a\"; filename=\"\""), (true, false));
    assert_eq!(read("name=\"a\"; filename*=UTF-8''x"), (true, true));
    assert_eq!(
        read("name=\"a\"; filename=\"x\"; filename*=''"),
        (true, true)
    );
    assert_eq!(
        read("name=\"a\"; filename=\"x\"; filename*=UTF-8''x"),
        (false, true)
    );
}

#[test]
fn an_honest_body_is_read_once() {
    // As Chrome, curl and Postman send a form with a file.
    let file = "<p>it's text -- with dashes\r\n\r\nSELECT 1; --\n</p>";
    for boundary in [
        "----WebKitFormBoundary7MA4YWxkTrZu0gW",
        "------------------------d74496d66958873e",
        "--------------------------564928715",
    ] {
        let content_type = format!("multipart/form-data; boundary={boundary}");
        let body = format!(
            "--{boundary}\r\n{CD}name=\"a\"\r\n\r\none\r\n--{boundary}\r\n{CD}name=\"b\"\r\n\r\n\r\n--{boundary}\r\n{CD}name=\"f\"; filename=\"r\u{e9}sum\u{e9}.html\"\r\nContent-Type: text/html\r\n\r\n{file}\r\n--{boundary}--\r\n"
        );
        let form = read_form(content_type.as_bytes(), body.as_bytes()).unwrap();
        assert!(!form.malformed && !form.differ);
        assert!(!form.parts.iter().any(FormPart::may_be_field));
        let got: Vec<(&[u8], &[u8], bool)> = form
            .parts
            .iter()
            .map(|p| (p.names[0].as_slice(), p.body, p.is_field))
            .collect();
        assert_eq!(
            got,
            [
                (&b"a"[..], &b"one"[..], true),
                (b"b", b"", true),
                (b"f", file.as_bytes(), false),
            ]
        );
        assert!(
            form.parts
                .iter()
                .all(|p| p.names.len() == 1 && p.values().len() == 1)
        );
        assert_eq!(
            form.parts[2].file_names,
            ["r\u{e9}sum\u{e9}.html".as_bytes()]
        );
    }
}

#[test]
fn a_part_is_a_field_unless_every_reading_names_a_file() {
    let read = |disposition: &str| {
        let body = format!("--b\r\n{CD}{disposition}\r\n\r\nv\r\n--b--\r\n");
        let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
        let part = &form.parts[0];
        (part.is_field, part.names.clone(), part.file_names.clone())
    };
    for disposition in [
        "name=\"a\"; filename=\"x.php\"; filename=\"\"",
        "name=\"a\"; filename=\\x.txt",
        "name=\"a\"; filename =\"x.txt\"",
        "name=\"a\"; filename=\"\"",
    ] {
        assert!(read(disposition).0, "{disposition}");
    }
    for disposition in [
        "name=\"a\"; filename=\"x.php\"",
        "name=a; filename=x.php",
        "name=\"a\"; filename=\"O'Brien; final.pdf\"",
        "name=\"a\"; filename=\"q\\\"uote.txt\"",
        "name=\"a\"; filename=report.pdf; filename*=utf-8''report.pdf",
        "name=\"a\"; filename=\"r\u{e9}sum\u{e9}.pdf\"",
    ] {
        assert!(!read(disposition).0, "{disposition}");
    }
    // A quote no reader expects: one reading still finds the file name after it, and the name before it.
    let (_, _, files) = read("name=\"cmd\"\"; filename=\"s.php\"");
    assert!(files.contains(&b"s.php".to_vec()), "{files:?}");
    let (_, names, _) = read("name=a\"");
    assert!(names.contains(&b"a".to_vec()), "{names:?}");
}

#[test]
fn a_last_value_ends_as_php_ends_it_when_the_body_stops() {
    for end in ["", "\r\n", "\n", "\r\n--", "\r\n--b"] {
        let body = format!("--b\r\n{CD}name=\"cmd\"\r\n\r\nv{end}");
        assert!(field_holds(MP, body.as_bytes(), "cmd", "v"), "{end:?}");
        let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
        assert!(
            form.parts
                .iter()
                .flat_map(|p| p.values())
                .any(|v| *v == *b"v"),
            "{end:?}"
        );
    }
}

#[test]
fn a_value_in_a_declared_iso_2022_charset_is_read_without_its_escapes_too() {
    let part = |headers: &str| {
        format!("--b\r\n{CD}name=\"q\"\r\n{headers}\r\n<scr\x1b(Bipt>\r\n--b--\r\n")
    };
    let values = |content_type: &str, body: &str| {
        let form = read_form(content_type.as_bytes(), body.as_bytes()).unwrap();
        form.parts
            .iter()
            .flat_map(|p| p.values())
            .map(|v| v.into_owned())
            .collect::<Vec<_>>()
    };
    let plain = b"<script>".to_vec();
    let request = format!("{MP}; charset=iso-2022-jp");
    assert!(values(&request, &part("")).contains(&plain));
    let own = part("Content-Type: text/plain; charset=ISO-2022-KR\r\n");
    assert!(values(MP, &own).contains(&plain));
    assert_eq!(values(MP, &part("")), [b"<scr\x1b(Bipt>".to_vec()]);
}

#[test]
fn utf16_values_are_read_as_text_too() {
    let text = "1' or 1";
    let le: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let be: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    for (head, value) in [
        ("Content-Type: text/plain; charset=utf-16le\r\n", le.clone()),
        (
            "Content-Type: text/plain; charset=\"UCS-2\"\r\n",
            le.clone(),
        ),
        ("", [&[0xff, 0xfe][..], &le].concat()),
        ("", [&[0xfe, 0xff][..], &be].concat()),
    ] {
        let head = format!("--b\r\n{CD}name=\"a\"\r\n{head}\r\n");
        let body = [head.as_bytes(), &value, b"\r\n--b--\r\n"].concat();
        let form = read_form(MP.as_bytes(), &body).unwrap();
        let values = form.parts[0].values();
        assert_eq!(values.len(), 2, "{head:?}");
        assert_eq!(*values[1], *text.as_bytes(), "{head:?}");
    }
}

#[test]
fn transfer_encodings_are_read_both_ways() {
    let values = |label: &str, body: &str| {
        let body = part(
            body,
            &format!("{CD}name=\"a\"\r\nContent-Transfer-Encoding: {label}"),
        ) + "--b--\r\n";
        let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
        form.parts[0]
            .values()
            .iter()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(values("quoted-printable", "a=3Db"), ["a=3Db", "a=b"]);
    assert_eq!(
        values("Quoted-Printable ; x", "\x01=3D"),
        ["\x01=3D", "\x01="]
    );
    assert_eq!(values("base64", "aGVsbG8="), ["aGVsbG8=", "hello"]);
    assert_eq!(values("base64", "aGV\x01sbG8"), ["aGV\x01sbG8", "hello"]);
    assert_eq!(values("base64", "aGU=bGxv"), ["aGU=bGxv", "he", "hello"]);
    assert_eq!(values("binary", "aGVsbG8="), ["aGVsbG8="]);
}

#[test]
fn a_body_the_strict_reading_cannot_finish() {
    let read = |body: &str| {
        let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
        (form.malformed, form.parts.iter().any(|p| p.truncated))
    };
    assert_eq!(read(&(cmd("1") + "--b--\r\n")), (false, false));
    assert_eq!(
        read(&format!("--b\r\n{CD}name=\"a\"\r\n\r\n1")),
        (true, true)
    );
    assert_eq!(
        read("--b\r\nbad header\r\n\r\n1\r\n--b--\r\n"),
        (true, false)
    );
}

/// The bound on work: each reading's parts do not overlap, whatever the body.
#[test]
fn work_is_bounded_by_the_body() {
    let boundaries = [b"b".to_vec(), b"-".to_vec()];
    for shape in [
        "--b\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n",
        "--b\n\n",
        "--b\r\r",
        "\r\n--b\r\n\r\n\r\n--b--\r\n",
        "Content-Disposition: form-data; name=\"a\"\r\n",
        "\r\n\r\n--b",
        "----------\r\n",
    ] {
        let head = format!("--b\r\n{CD}name=\"a\"\r\n\r\n");
        for body in [shape.repeat(3000), head + &shape.repeat(3000)] {
            for boundary in &boundaries {
                let boundary = Boundary::shared(boundary.clone());
                let form = read_parts(body.as_bytes(), &[boundary]);
                let bytes: usize = form.parts.iter().map(|p| p.body.len()).sum();
                assert!(bytes <= READINGS * body.len(), "{shape:?}: {bytes}");
                assert!(form.parts.len() <= READINGS * (body.len() / 3), "{shape:?}");
                assert!(form.parts.iter().all(|p| p.names.len() <= PART_NAME_LIMIT));
            }
        }
    }
    // Ordinary parts are read once each, so what a caller copies or scans is the body once.
    let body = cmd(&"x".repeat(100)).repeat(500) + "--b--\r\n";
    let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
    assert_eq!(form.parts.len(), 500);
    assert_eq!(
        form.parts.iter().map(|p| p.body.len()).sum::<usize>(),
        500 * 100
    );
}

/// busboy reads on after a closing line, python-multipart passes over line breaks before the first one.
/// True when some field part has exactly `value` for one of its values.
fn has_value(content_type: &str, body: &str, value: &str) -> bool {
    let form = read_form(content_type.as_bytes(), body.as_bytes()).unwrap();
    let mut fields = form.parts.iter().filter(|p| p.is_field);
    fields.any(|p| p.values().iter().any(|v| **v == *value.as_bytes()))
}

#[test]
fn a_reader_that_ends_lines_with_crlf_only() {
    let tail = format!("{CD}name=\"q\"\r\n\r\nx\n--b\n{ATTACK}\r\n--b--\r\n");
    let first = format!("--b\r\n{CD}name=\"p\"\r\n\r\n1\r\n--b\r\n");
    let value = format!("x\n--b\n{ATTACK}");
    for body in [
        format!("--b--\r\n{first}{tail}"),
        format!("{first}y\r\n--b--\r\n--b\r\n{tail}"),
        format!("\r\n\n--b\r\n{tail}"),
    ] {
        assert!(field_holds(MP, body.as_bytes(), "q", &value), "{body:?}");
        let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
        assert!(form.differ, "{body:?}");
    }
    // A CR alone before the first boundary: only the reader that passes over it has this value.
    let value = format!("\r--b\r\n--b{ATTACK}");
    let body = format!("\r--b\r\n{CD}name=\"q\"\r\n\r\n{value}\r\n--b--\r\n");
    assert!(has_value(MP, &body, &value));
}

/// Werkzeug and `@fastify/busboy` stop an unquoted boundary where a token ends.
#[test]
fn a_boundary_one_reader_takes_from_the_header() {
    for (header, dash) in [("b x", "--b x"), ("b/c", "--b/c"), ("b:", "--b:")] {
        let content_type = format!("multipart/form-data; boundary={header}");
        let body = format!(
            "--b\r\n{CD}name=\"q\"\r\n\r\nx\r\n{dash}\r\nX: {ATTACK}\r\n\r\n\r\n{dash}--\r\n--b--\r\n"
        );
        assert!(
            field_holds(&content_type, body.as_bytes(), "q", ATTACK),
            "{header}"
        );
        let form = read_form(content_type.as_bytes(), body.as_bytes()).unwrap();
        assert!(form.differ, "{header}");
    }
    // Lines that end in CR alone are one value to a reader of CRLF.
    let value = format!("x\r--b\r{ATTACK}");
    let body = format!("--b\r\n{CD}name=\"q\"\r\n\r\n{value}\r\n--b--\r\n");
    let content_type = "multipart/form-data; boundary=b\"";
    assert!(has_value(content_type, &body, &value));
}

#[test]
fn a_header_or_a_body_far_past_what_a_client_sends_is_read_up_to_the_limits() {
    fn read(body: &str) -> Form<'_> {
        read_form(MP.as_bytes(), body.as_bytes()).unwrap()
    }
    // Thousands of parameters in front of a name hide it from no reading.
    for params in [
        format!("name=\"f\"{}; filename=\"x.php\"", "; a=1".repeat(2000)),
        format!("x=\"{}\"; name=\"f\"; filename=\"x.php\"", ";".repeat(2000)),
    ] {
        let body = with_params("v", &params);
        let form = read(&body);
        assert!(!form.malformed && !form.long_header);
        assert_eq!(form.parts[0].file_names, [b"x.php"]);
    }
    let body = with_params(
        "v",
        &format!("name=\"a\"; x=\"{}\"", "y".repeat(HEADER_VALUE_BYTES)),
    );
    let form = read(&body);
    assert!(form.malformed && form.long_header);
    let part = &form.parts[0];
    assert_eq!(part.names, [b"a"]);
    assert!(
        part.dispositions
            .iter()
            .all(|d| d.len() <= HEADER_VALUE_BYTES)
    );
    let parts = cmd("v").repeat(PART_LIMIT + 1) + "--b--\r\n";
    let form = read(&parts);
    assert!(form.malformed);
    assert_eq!(form.parts.len(), PART_LIMIT);
    let parts = cmd("v").repeat(PART_LIMIT) + "--b--\r\n";
    let form = read(&parts);
    assert!(!form.malformed && !form.differ);
}

#[test]
fn a_file_every_reader_takes_as_the_same_file() {
    let only = |body: &str| -> Vec<bool> {
        let form = read_form(MP.as_bytes(), body.as_bytes()).unwrap();
        form.parts.iter().map(|p| p.only_a_file).collect()
    };
    let head = format!("{CD}name=\"f\"; filename=\"p.html\"\r\nContent-Type: text/html");
    let note = "--b\r\nContent-Type: text/plain\r\n\r\nx\r\n";
    let file = part("v", &head);
    assert_eq!(only(&format!("{note}{file}--b--\r\n")), [false, true]);
    for body in [
        // No Content-Type: formidable takes it as a field.
        with_params("v", "name=\"f\"; filename=\"p\""),
        // A reader that does not join folded lines takes it as a field.
        file.replace("\"; filename", "\";\r\n filename") + "--b--\r\n",
        // The body ends inside it.
        format!("--b\r\n{head}\r\n\r\nv"),
        // The readers end it at different places.
        part("v\n--b\nx", &head) + "--b--\r\n",
        // Behind the closing line, where not every reader gets to.
        format!("{note}--b--\r\n{file}--b--\r\n"),
    ] {
        assert!(!only(&body).contains(&true), "{body:?}");
    }
    // Werkzeug takes `b` for the boundary of `b x` and finds a field inside the file.
    let inner = part("y", &format!("{CD}name=\"q\""));
    let body = format!("--b x\r\n{head}\r\n\r\nv\r\n{inner}--b--\r\n\r\n--b x--\r\n");
    let form = read_form(b"multipart/form-data; boundary=b x", body.as_bytes()).unwrap();
    assert!(form.parts.len() > 1);
    assert!(!form.parts.iter().any(|p| p.only_a_file));
}

#[test]
fn a_file_with_no_content_type_may_be_a_field() {
    let may = |head: &str| {
        let body = format!("--b\r\n{CD}{head}\r\n\r\nv\r\n--b--\r\n");
        read_form(MP.as_bytes(), body.as_bytes()).unwrap().parts[0].may_be_field()
    };
    assert!(may("name=\"a\"; filename=\"x\""));
    assert!(!may(
        "name=\"a\"; filename=\"x\"\r\nContent-Type: text/plain"
    ));
    assert!(!may("name=\"a\""));
}

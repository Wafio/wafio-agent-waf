//! Paths of an app that another backend answers (`proxy_config.path_upstreams`), and the folders of
//! a FastCGI site that run their own index file, through the public API.

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use wafio_proxy::{AppSpec, Proxy, ProxyOptions, StaticSpec};

/// A folder of its own for a test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("wafio-paths-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn file(&self, path: &str) -> &Dir {
        let path = self.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "").unwrap();
        self
    }

    fn root(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn with_paths(mut a: AppSpec, entries: &str) -> AppSpec {
    a.proxy_config = format!(r#"{{"path_upstreams":[{entries}]}}"#).into_bytes();
    a
}

fn at(addr: SocketAddr) -> String {
    format!("http://{addr}")
}

#[tokio::test]
async fn the_longest_path_that_matches_names_the_backend() {
    let (main, api, v2) = (
        http_upstream_with("", b"main").await,
        http_upstream_with("", b"api").await,
        http_upstream_with("", b"v2").await,
    );
    let (h, addr) = Harness::serve(vec![with_paths(
        app("web", free_port(), &at(main.addr)),
        &format!(
            r#"{{"path":"/api","upstream_url":"{}"}},{{"path":"/api/v2","upstream_url":"{}","strip_path":true}}"#,
            at(api.addr),
            at(v2.addr)
        ),
    )]);
    let mut c = Client::connect(addr).await.unwrap();
    for (sent, body, seen) in [
        ("/", "main", "/"),
        ("/apis", "main", "/apis"),
        ("/API/x", "main", "/API/x"),
        ("/x/api", "main", "/x/api"),
        ("/api/../x", "main", "/x"),
        ("/api", "api", "/api"),
        ("/api/", "api", "/api/"),
        ("/api/users?a=1", "api", "/api/users?a=1"),
        ("/x/%2e%2e/api/y", "api", "/api/y"),
        ("/%61pi/y", "api", "/api/y"),
        ("/api/v22", "api", "/api/v22"),
        ("/api/v2", "v2", "/"),
        ("/api/v2/a%20b?x=%20", "v2", "/a%20b?x=%20"),
    ] {
        let r = c.send(&get(sent)).await.unwrap();
        assert_eq!((r.status, r.text().as_str()), (200, body), "{sent}");
        let up = match body {
            "main" => &main,
            "api" => &api,
            _ => &v2,
        };
        assert_eq!(up.last().line, format!("GET {seen} HTTP/1.1"), "{sent}");
        assert_eq!(s(&h.last_event().uri), sent, "the event keeps the target");
    }
}

/// The main backend keeps its prefix rule. A path of the list is served beside it, untouched by it.
#[tokio::test]
async fn a_path_outside_the_prefix_of_the_app_may_have_a_backend() {
    let (shop, blog) = (http_upstream().await, http_upstream().await);
    let mut a = app("web", free_port(), &at(shop.addr));
    a.proxy_config = format!(
        r#"{{"strip_path_prefix":"/shop","path_upstreams":[{{"path":"/blog","upstream_url":"{0}"}},{{"path":"/shop/live","upstream_url":"{0}"}}]}}"#,
        at(blog.addr)
    )
    .into_bytes();
    let (_h, addr) = Harness::serve(vec![a]);
    let mut c = Client::connect(addr).await.unwrap();
    assert_eq!(c.send(&get("/shop/cart")).await.unwrap().status, 200);
    assert_eq!(shop.last().line, "GET /cart HTTP/1.1");
    for path in ["/blog/post", "/shop/live/1"] {
        assert_eq!(c.send(&get(path)).await.unwrap().status, 200);
        assert_eq!(blog.last().line, format!("GET {path} HTTP/1.1"));
    }
    assert_eq!(c.send(&get("/blogs")).await.unwrap().status, 404);
    assert_eq!((shop.count(), blog.count()), (1, 2));
}

/// The rules of the app are for every path of it, whoever answers.
#[tokio::test]
async fn a_blocked_request_reaches_no_backend() {
    let (main, api) = (http_upstream().await, http_upstream().await);
    let mut a = with_paths(
        app("web", free_port(), &at(main.addr)),
        &format!(
            r#"{{"path":"/api","upstream_url":"{}","strip_path":true}}"#,
            at(api.addr)
        ),
    );
    a.analysis = analysis_setup(r#"{"path_exceptions":[{"path":"/api/admin","block":{}}]}"#);
    let (h, addr) = Harness::serve(vec![a]);
    assert_eq!(one(addr, &get("/api/admin/x")).await.status, 403);
    assert_eq!(s(&h.last_event().action), "block");
    assert_eq!((main.count(), api.count()), (0, 0));
}

#[tokio::test]
async fn fastcgi_and_http_backends_stand_side_by_side() {
    let (php, php_calls) = fake_fcgi().await;
    let (perl, perl_calls) = fake_fcgi().await;
    let node = http_upstream().await;
    let dir = Dir::new();
    dir.file("public/about.txt")
        .file("public/live/a.txt")
        .file("tools/index.pl")
        .file("tools/report/index.pl");
    let mut a = with_paths(
        fcgi_app(
            free_port(),
            format!("fcgi://{php}"),
            &format!("{}/public", dir.root()),
            "",
        ),
        &format!(
            r#"{{"path":"/live","upstream_url":"{}"}},{{"path":"/tools","upstream_url":"fcgi://{perl}","strip_path":true,"fcgi_doc_root":"{}/tools","fcgi_index":"index.pl","fcgi_keep_conn":true}}"#,
            at(node.addr),
            dir.root()
        ),
    );
    a.static_files = Some(
        StaticSpec::check_against(&format!("{}/public", dir.root()), "not_found", 0, &["/etc"])
            .unwrap(),
    );
    let (h, addr) = Harness::serve(vec![a]);
    let mut c = Client::connect(addr).await.unwrap();
    // The folder of files belongs to the app's own upstream: it neither answers nor refuses a path
    // that has a backend.
    assert_eq!(c.send(&get("/about.txt")).await.unwrap().status, 200);
    assert_eq!(c.send(&get("/live/a.txt")).await.unwrap().status, 200);
    assert_eq!(node.last().line, "GET /live/a.txt HTTP/1.1");
    let form = post("/form", "text/plain", b"x");
    assert_eq!(c.send(&form).await.unwrap().status, 405);
    for (sent, script, uri) in [
        ("/tools/report/?a=1", "/report/index.pl", "/report/?a=1"),
        ("/tools/run.pl", "/run.pl", "/run.pl"),
        ("/tools/none/", "/index.pl", "/none/"),
        ("/tools", "/index.pl", "/"),
    ] {
        assert_eq!(c.send(&get(sent)).await.unwrap().status, 201, "{sent}");
        let p = perl_calls.params.lock().unwrap().last().unwrap().clone();
        assert_eq!(
            (p["SCRIPT_NAME"].as_str(), p["REQUEST_URI"].as_str()),
            (script, uri),
            "{sent}"
        );
        assert_eq!(
            p["SCRIPT_FILENAME"],
            format!("{}/tools{script}", dir.root()),
            "{sent}"
        );
    }
    let r = c.send(&get("/tools/report")).await.unwrap();
    assert_eq!(
        (r.status, r.header("location")),
        (308, Some("/tools/report/"))
    );
    assert!(php_calls.params.lock().unwrap().is_empty());
    // The pool of a path is closed with its route.
    assert_eq!(perl_calls.open.load(Ordering::SeqCst), 1);
    h.proxy.apply(vec![]).unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while perl_calls.open.load(Ordering::SeqCst) != 0 && std::time::Instant::now() < end {
        settle().await;
    }
    assert_eq!(perl_calls.open.load(Ordering::SeqCst), 0);
}

/// Every backend has its own `max_conns`: one that hangs does not hold up another.
#[tokio::test]
async fn a_slow_backend_does_not_take_the_connections_of_another() {
    let slow = http_upstream_delayed("", b"slow", std::time::Duration::from_secs(3)).await;
    let fast = http_upstream().await;
    let mut a = app("web", free_port(), &at(fast.addr));
    a.proxy_config = format!(
        r#"{{"max_conns":1,"conn_wait_ms":200,"path_upstreams":[{{"path":"/slow","upstream_url":"{}"}}]}}"#,
        at(slow.addr)
    )
    .into_bytes();
    let (_h, addr) = Harness::serve(vec![a]);
    let held = tokio::spawn(async move { one(addr, &get("/slow")).await.status });
    settle().await;
    assert_eq!(one(addr, &get("/slow")).await.status, 502, "its cap is 1");
    assert_eq!(one(addr, &get("/")).await.status, 200);
    assert_eq!(held.await.unwrap(), 200);
}

#[tokio::test]
async fn an_entry_that_is_not_valid_refuses_the_apply() {
    let h = Harness::new();
    for bad in [
        r#"{"upstream_url":"http://127.0.0.1:1"}"#,
        r#"{"path":"/","upstream_url":"http://127.0.0.1:1"}"#,
        r#"{"path":"/a/../b","upstream_url":"http://127.0.0.1:1"}"#,
        r#"{"path":"/a"}"#,
        r#"{"path":"/a","upstream_url":"ws://127.0.0.1:1"}"#,
        r#"{"path":"/a","upstream_url":"fcgi:unix:"}"#,
    ] {
        let a = with_paths(app("web", free_port(), "http://127.0.0.1:1"), bad);
        assert!(h.proxy.apply(vec![a]).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn a_folder_of_the_site_runs_its_own_index_file() {
    let (fcgi, calls) = fake_fcgi().await;
    let dir = Dir::new();
    dir.file("index.php")
        .file("wp-admin/index.php")
        .file("caf\u{e9} 1/index.php")
        .file("img/a.png");
    let (_h, addr) = Harness::serve(vec![fcgi_app(
        free_port(),
        format!("fcgi://{fcgi}"),
        dir.root(),
        "",
    )]);
    let mut c = Client::connect(addr).await.unwrap();
    for (sent, script) in [
        ("/wp-admin/?x=1", "/wp-admin/index.php"),
        ("//wp-admin//", "/wp-admin/index.php"),
        ("/caf%C3%A9%201/", "/caf\u{e9} 1/index.php"),
        // Everything else is the front controller's, as before.
        ("/", "/index.php"),
        ("/img/", "/index.php"),
        ("/img", "/index.php"),
        ("/none/", "/index.php"),
        ("/wp-admin/none", "/index.php"),
        ("/wp-admin/edit.php", "/wp-admin/edit.php"),
    ] {
        assert_eq!(c.send(&get(sent)).await.unwrap().status, 201, "{sent}");
        let p = calls.params.lock().unwrap().last().unwrap().clone();
        assert_eq!(p["SCRIPT_NAME"], script, "{sent}");
        assert_eq!(p["SCRIPT_FILENAME"], format!("{}{script}", dir.root()));
    }
    // The server finds the script of these itself, from the path as it was asked for. A byte that
    // would end the file name for the server stays escaped.
    for (sent, name, file) in [
        ("/index.php/", "/index.php/", "/index.php"),
        ("/index.php/.", "/index.php/", "/index.php"),
        ("/index.php/a.php", "/index.php/a.php", "/index.php/a.php"),
        (
            "/index.php%00.php/",
            "/index.php%00.php/",
            "/index.php%00.php",
        ),
        (
            "/index.php%00.php",
            "/index.php%00.php",
            "/index.php%00.php",
        ),
    ] {
        assert_eq!(c.send(&get(sent)).await.unwrap().status, 201, "{sent}");
        let p = calls.params.lock().unwrap().last().unwrap().clone();
        assert_eq!(p["SCRIPT_NAME"], name, "{sent}");
        assert_eq!(p["SCRIPT_FILENAME"], format!("{}{file}", dir.root()));
    }
    let asked = calls.params.lock().unwrap().len();
    let r = c.send(&get("/wp-admin?x=1")).await.unwrap();
    assert_eq!(
        (r.status, r.header("location")),
        (308, Some("/wp-admin/?x=1"))
    );
    assert_eq!(calls.params.lock().unwrap().len(), asked);
}

/// A script that a rule closes under its own name does not open under the name of its folder.
#[tokio::test]
async fn a_rule_on_the_script_holds_for_the_folder_that_runs_it() {
    let (fcgi, calls) = fake_fcgi().await;
    let dir = Dir::new();
    dir.file("uploads/evil/index.php")
        .file("uploads/evil.php")
        .file("blog/index.php");
    let mut a = fcgi_app(
        free_port(),
        format!("fcgi://{fcgi}"),
        dir.root(),
        r#"{"strip_path_prefix":"/site"}"#,
    );
    a.analysis = analysis_setup(
        r#"{"path_exceptions":[{"path":"^/site/uploads/.*\\.php$","match":"regex","block":{}}]}"#,
    );
    let (h, addr) = Harness::serve(vec![a]);
    let mut c = Client::connect(addr).await.unwrap();
    for closed in [
        "/site/uploads/evil/index.php",
        "/site/uploads/evil/",
        "/site/uploads/%65vil/?a=1",
        "/site/uploads/evil.php",
        "/site/uploads/evil.php/",
        "/site/uploads/evil.php/.",
        "/site/uploads/evil.php/%2e",
    ] {
        assert_eq!(c.send(&get(closed)).await.unwrap().status, 403, "{closed}");
        assert_eq!(s(&h.last_event().action), "block", "{closed}");
    }
    assert!(calls.params.lock().unwrap().is_empty());
    assert_eq!(c.send(&get("/site/blog/")).await.unwrap().status, 201);
    let p = calls.params.lock().unwrap()[0].clone();
    assert_eq!(p["SCRIPT_NAME"], "/blog/index.php");
}

/// Other spellings of a path that run the same script, against rules that name the script exactly.
#[tokio::test]
async fn a_rule_that_names_a_script_exactly_sees_every_path_that_runs_it() {
    let (fcgi, calls) = fake_fcgi().await;
    let (blog, blog_calls) = fake_fcgi().await;
    let dir = Dir::new();
    dir.file("index.php")
        .file("xmlrpc.php")
        .file("office/index.php");
    let mut a = with_paths(
        fcgi_app(free_port(), format!("fcgi://{fcgi}"), dir.root(), ""),
        // The site roots of both are in containers: this process sees nothing there.
        &format!(
            r#"{{"path":"/blog","upstream_url":"fcgi://{blog}","strip_path":true,"fcgi_doc_root":"/srv/none"}},{{"path":"/shop","upstream_url":"fcgi://{blog}","fcgi_doc_root":"/srv/none","fcgi_index":"shop/index.php"}}"#
        ),
    );
    let mut setup = wafio_proxy::testing::analysis_setup(
        br#"{"path_exceptions":[
            {"path":"\\.php$","match":"regex","rate_limit":{"max_requests":1000,"window_sec":60}},
            {"path":"/office","ip_rules":{"mode":"allowlist","ips":["203.0.113.7"]}}]}"#,
    );
    setup.analyze.custom_gui_rules = closed_scripts(&[
        "/xmlrpc.php",
        "/index.php",
        "/blog/index.php",
        "/shop/index.php",
    ]);
    a.analysis = Arc::new(setup);
    let (h, addr) = Harness::serve(vec![a]);
    let mut c = Client::connect(addr).await.unwrap();
    for closed in [
        "/xmlrpc.php",
        "/xmlrpc.php/",
        "/xmlrpc.php/.",
        "/xmlrpc.php/x.php",
        "/xmlrpc.php/x.php/",
        "/xmlrpc.php%2Fx.php",
        "/index.php/",
        "/blog",
        "/blog/",
        "/blog/index.php/",
        "/shop/",
        // The allowlist of the folder holds although the script comes under an earlier exception.
        "/office/",
        "/office",
    ] {
        assert_eq!(c.send(&get(closed)).await.unwrap().status, 403, "{closed}");
        assert_eq!(s(&h.last_event().action), "block", "{closed}");
    }
    assert!(calls.params.lock().unwrap().is_empty());
    assert!(blog_calls.params.lock().unwrap().is_empty());
    // A rule on the index of a site root is not about the pages that index answers.
    for open in ["/", "/about", "/blog/a-post", "/xmlrpc.php/x"] {
        assert_eq!(c.send(&get(open)).await.unwrap().status, 201, "{open}");
    }
}

/// When the disk does not say whether a path is a folder, the index of the site root answers, and
/// the request is counted.
#[tokio::test]
async fn a_site_root_that_does_not_answer_leaves_the_path_to_the_front_controller() {
    use wafio_proxy::metrics::STATIC_UNAVAILABLE;
    let (fcgi, calls) = fake_fcgi().await;
    let dir = Dir::new();
    dir.file("blog/index.php");
    let mut opts = ProxyOptions::new(Arc::new(|_| {}));
    opts.disk_slots = 0;
    let proxy = Proxy::new(opts);
    let port = free_port();
    proxy
        .apply(vec![fcgi_app(
            port,
            format!("fcgi://{fcgi}"),
            dir.root(),
            "",
        )])
        .unwrap();
    let addr = format!("127.0.0.1:{port}").parse().unwrap();
    let before = STATIC_UNAVAILABLE.load(Ordering::Relaxed);
    assert_eq!(one(addr, &get("/blog/")).await.status, 201);
    assert!(STATIC_UNAVAILABLE.load(Ordering::Relaxed) > before);
    assert_eq!(calls.params.lock().unwrap()[0]["SCRIPT_NAME"], "/index.php");
}

/// The case table of the control plane, a copy kept by `scripts/sync-proto.sh`. A list the control
/// plane accepts must be taken here, or a bundle it sends would be refused whole. Of the lists it
/// refuses, the ones with a path that is not valid are refused here too. It is stricter about the
/// rest: an address that only fails to connect, or a path used twice, harms no other app.
#[tokio::test]
async fn the_cases_of_the_control_plane_get_the_same_answer() {
    let table: serde_json::Value =
        serde_json::from_slice(include_bytes!("data/delivery-checks.json")).unwrap();
    let h = Harness::new();
    let port = free_port();
    let (mut taken, mut refused) = (0, 0);
    for case in table["path_upstreams"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut a = app("web", port, "http://127.0.0.1:1");
        let config = serde_json::json!({"path_upstreams": case["in"]});
        a.proxy_config = config.to_string().into_bytes();
        let got = h.proxy.apply(vec![a]);
        match case["field"].as_str() {
            None => {
                assert!(got.is_ok(), "{name}: {:?}", got.err());
                taken += 1;
            }
            Some(field) if field.ends_with(".path") && !name.contains("twice") => {
                assert!(got.is_err(), "{name}");
                refused += 1;
            }
            Some(_) => {}
        }
    }
    assert!(
        taken >= 30 && refused >= 15,
        "{taken} taken, {refused} refused"
    );
}

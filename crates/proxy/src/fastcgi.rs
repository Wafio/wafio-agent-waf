//! FastCGI routes: which script a request runs, the agent-io pool behind the pipeline,
//! and the conversion of its response into an outbound response.

use std::sync::Arc;

use wafio_agent_io::fastcgi_client::{FastCgiBody, FastCgiConnectionPool, normalize_path};
use wafio_domain::Headers;

use crate::answer_room::{AnswerRoom, Room};
use crate::config::{Route, Target};
use crate::proxy::Shared;
use crate::request::InboundRequest;
use crate::response::OutboundResponse;
use crate::spool::Payload;
use crate::static_files::LOOKUP_WAIT;
use crate::upstream::{NO_ROOM, RESPONSE_TOO_LARGE, WHOLE_BODY_MAX};

/// What a FastCGI backend runs when the path alone does not say it. Looked up once, before the
/// verdict: the rules see the script that runs. Scripts are public paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FcgiScript {
    /// The path names this script and goes on after it: `/a.php` for `/a.php/` and `/a.php/b.php`.
    /// The backend gets the path as it is and finds the script itself.
    Named(Vec<u8>),
    /// The index file of the folder the path names: `/blog/index.php` for `/blog/`.
    Index(Vec<u8>),
    /// The folder has an index file and was asked for without its final slash. The client is sent
    /// to the path with one, or the relative links of the page would miss the folder.
    AddSlash,
    /// The disk did not say whether the path is a folder with an index file. The index of the site
    /// root answers, which may be the wrong page: the answer is not kept.
    Unknown,
    /// The path ends like a script but leads through a file that is none: `404`.
    NoScript,
}

impl FcgiScript {
    pub fn path(&self) -> Option<&[u8]> {
        match self {
            FcgiScript::Named(script) | FcgiScript::Index(script) => Some(script),
            FcgiScript::AddSlash | FcgiScript::Unknown | FcgiScript::NoScript => None,
        }
    }
}

/// What runs for `req` beyond what its path says. `None` when its backend is not FastCGI, the path
/// is a script, or the index of the site root answers, as it does for every folder of a site root
/// this process cannot see.
pub(crate) async fn fcgi_script(
    shared: &Shared,
    route: &Route,
    req: &InboundRequest,
) -> Option<FcgiScript> {
    let Target::Fcgi(pool) = &route.backend(&req.forward_path).target else {
        return None;
    };
    if pool.site_root.is_empty() {
        return None;
    }
    let path = crate::redirect::app_path(route, req);
    // Only a script below a folder can have a file on its way.
    let named = normalize_path(path);
    if pool.names_script(&named) && named.iter().skip(1).any(|&c| c == b'/') {
        let target = crate::redirect::upstream_target(route, req).into_owned();
        let looking = pool.clone();
        let through_file = shared
            .site_roots
            .run(LOOKUP_WAIT, move || looking.runs_no_script(&target))
            .await;
        if through_file == Some(true) {
            return Some(FcgiScript::NoScript);
        }
    }
    if let Some(script) = pool.script_on(path) {
        let after = path.len() - script.len();
        let script = &req.forward_path[..req.forward_path.len() - after];
        return (after > 0).then(|| FcgiScript::Named(script.to_vec()));
    }
    if path != b"/" {
        let (looking, folder) = (pool.clone(), path.to_vec());
        let found = shared
            .site_roots
            .run(LOOKUP_WAIT, move || looking.has_folder_index(&folder))
            .await;
        match found {
            None => return Some(FcgiScript::Unknown),
            Some(true) if !path.ends_with(b"/") => return Some(FcgiScript::AddSlash),
            Some(true) => {
                let script = [&req.forward_path, pool.index_file()].concat();
                return Some(FcgiScript::Index(script));
            }
            Some(false) => {}
        }
    }
    own_index(route, &req.forward_path, pool).map(FcgiScript::Index)
}

/// The public path of the script that runs for `req`, empty when that cannot be told: a redirect, a
/// refusal or a disk that did not answer. `None` when its backend is not FastCGI. The choice is that
/// of [`FastCgiConnectionPool::build_cgi_variables`].
pub(crate) fn runs_script(route: &Route, req: &InboundRequest) -> Option<Vec<u8>> {
    let backend = route.backend(&req.forward_path);
    let Target::Fcgi(pool) = &backend.target else {
        return None;
    };
    Some(match &req.fcgi_script {
        Some(script) => script.path().unwrap_or_default().to_vec(),
        None => {
            let path = normalize_path(crate::redirect::app_path(route, req));
            // With no site root every path runs `/index.php`.
            if pool.site_root.is_empty() {
                [backend.strip.as_bytes(), b"/index.php"].concat()
            } else if pool.names_script(&path) {
                req.forward_path.clone()
            } else {
                [backend.strip.as_bytes(), b"/", &pool.index].concat()
            }
        }
    })
}

/// The index of a path's backend, when `path` is the folder that index is in: `/blog/index.php` for
/// `/blog/` at a backend of `/blog`. The app's own upstream has none: its index answers every path
/// that names nothing, the front page included, and a rule on `/index.php` was never about those.
fn own_index(route: &Route, path: &[u8], pool: &FastCgiConnectionPool) -> Option<Vec<u8>> {
    let backend = route.path_backend(path)?;
    let index = [backend.strip.as_bytes(), b"/", &pool.index].concat();
    let folder = path.strip_suffix(b"/").unwrap_or(path);
    (index == [folder, b"/", pool.index_file()].concat()).then_some(index)
}

/// Sends the request through the FastCGI pool and converts the response. `headers` are the
/// client headers, already set; `script` is the index file a folder runs. A body longer than
/// `most`, or without room in `answers`, is not read here: the response has none, and the second
/// value gives it as PHP-FPM sends it. With no `most` the caller needs it whole: it waits its turn.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_fcgi(
    pool: &Arc<FastCgiConnectionPool>,
    method: &[u8],
    request_uri: &[u8],
    script: Option<&[u8]>,
    host: &[u8],
    remote: &str,
    headers: &Headers,
    body: &Payload,
    answers: &AnswerRoom,
    most: Option<usize>,
) -> Result<(OutboundResponse, Option<FastCgiBody>), String> {
    let lines: Vec<(Vec<u8>, Vec<u8>)> = headers
        .iter()
        .flat_map(|(k, vs)| vs.iter().map(move |v| (k.clone(), v.clone())))
        .collect();
    let mut room = Room::default();
    let mut resp = pool
        .send_request(
            method,
            request_uri,
            script,
            host,
            remote.as_bytes(),
            &lines,
            body,
            |len| most.is_none_or(|most| len <= most) && room.grow(answers, len),
        )
        .await?;
    if most.is_none()
        && let Some(mut rest) = resp.rest.take()
    {
        while let Some(piece) = rest.next().await? {
            let len = resp.body.len() + piece.len();
            if len > WHOLE_BODY_MAX {
                return Err(RESPONSE_TOO_LARGE.into());
            }
            if !room.wait(answers, len).await {
                return Err(NO_ROOM.into());
            }
            resp.body.extend_from_slice(&piece);
        }
    }
    // shortcut: a FastCGI status outside 100..=999 (http::StatusCode's range) becomes 502.
    let mut out = OutboundResponse::new(
        u16::try_from(resp.status)
            .ok()
            .filter(|s| (100..=999).contains(s))
            .unwrap_or(502),
    );
    for (k, vs) in resp.headers {
        for v in vs {
            out.add(&k, &v);
        }
    }
    out.body = resp.body.into();
    out.room = room;
    match resp.rest.as_ref().map(FastCgiBody::length) {
        Some(Some(length)) => out.declare_length(length),
        Some(None) => out.declare_unframed(),
        None => {}
    }
    Ok((out, resp.rest))
}

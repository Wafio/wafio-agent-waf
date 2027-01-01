//! The stock challenge and block pages. `*_FMT` constants are format strings (verbs %s, %d, %%).

/// What every challenge page carries for a visitor who cannot pass it: the text without JavaScript,
/// the message without cookies or after three rounds in a minute, and the functions its script asks.
/// It stands before that script. No percent sign: it is part of format strings.
macro_rules! cannot_pass {
    () => {
        r####"<style>
.wafio-note{margin:1rem auto;max-width:32rem;padding:1rem;border:1px solid #b45309;border-radius:8px;background:#fffbeb;color:#451a03;font:16px/1.5 system-ui,sans-serif;text-align:start}
#wafio-late{visibility:hidden;animation:wafio-late 0s 5s forwards}
@keyframes wafio-late{to{visibility:visible}}
#wafio-stop[hidden]{display:none!important}
#wafio-why{margin:0;color:inherit}
#wafio-again{margin-top:.75rem;min-height:44px;padding:0 1.25rem;border:0;border-radius:8px;background:#451a03;color:#fff;font:inherit;cursor:pointer}
@media (prefers-reduced-motion:reduce){.spinner-row *,.prog,.prog *{animation:none!important;transition:none!important}}
</style>
<p id="wafio-late" class="wafio-note">This check has not started. Your browser may be blocking the scripts of this page. Allow them for this site, then reload the page.</p>
<noscript><style>.spinner-row,.prog,#st,#wafio-check,#wafio-late{display:none}</style><p class="wafio-note">This check needs JavaScript. Turn on JavaScript for this site, then reload the page.</p></noscript>
<div id="wafio-stop" class="wafio-note" role="alert" hidden>
  <p id="wafio-why"></p>
  <button type="button" id="wafio-again" data-wafio="retry">Try again</button>
</div>
<script>
(function(){
  var key='_wafio_rounds';
  var late=document.getElementById('wafio-late');
  if(late)late.parentNode.removeChild(late);
  function stop(name,why){
    var say=document.getElementById('wafio-why');
    say.textContent=why;
    say.setAttribute('data-wafio',name);
    if(window.wafioText){wafioText(say);wafioText(document.getElementById('wafio-again'));}
    document.getElementById('wafio-stop').hidden=false;
    var busy=document.querySelectorAll('.spinner-row,.prog,#st,#wafio-check');
    for(var i=0;i<busy.length;i++)busy[i].style.display='none';
    return false;
  }
  window.wafioCannotRun=function(){
    stop('cannot-run','The check could not run in this browser. Update the browser or use another one, then try again.');
  };
  window.wafioForgetRounds=function(){
    try{sessionStorage.removeItem(key);}catch(e){}
  };
  window.wafioCookies=function(){
    try{
      document.cookie='_wafio_t=1; path=/; SameSite=Lax';
      var kept=document.cookie.indexOf('_wafio_t=1')>=0;
      document.cookie='_wafio_t=; max-age=0; path=/; SameSite=Lax';
      if(kept)return true;
    }catch(e){}
    return stop('no-cookies','This check needs cookies. Allow cookies for this site, then try again.');
  };
  window.wafioRound=function(){
    try{
      var now=Date.now();
      var to=document.querySelector('#f input[name=redirect]').value;
      var recent=JSON.parse(sessionStorage.getItem(key)||'[]').filter(function(r){return now-r[0]<60000;});
      if(recent.filter(function(r){return r[1]===to;}).length>=3)return stop('rounds','This check ran three times in the last minute and did not let you through. Your browser may not be keeping the cookie of this site. Allow cookies, turn off add-ons that remove them, then try again.');
      recent.push([now,to]);
      sessionStorage.setItem(key,JSON.stringify(recent));
    }catch(e){}
    return true;
  };
  document.getElementById('wafio-again').addEventListener('click',function(){
    wafioForgetRounds();
    location.replace(document.querySelector('#f input[name=redirect]').value);
  });
})();
</script>
"####
    };
}

pub const STOCK_JS_CHALLENGE_HTML: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Check | WAFio</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    min-height: 100vh;
    background: linear-gradient(135deg, #0f0f1a 0%, #1a1a2e 50%, #0d1117 100%);
    display: flex; align-items: center; justify-content: center;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
    color: #e2e8f0;
  }
  .card {
    background: rgba(26, 26, 46, 0.9);
    border: 1px solid rgba(20, 184, 166, 0.25);
    border-radius: 16px;
    padding: 2.5rem 2rem;
    width: 100%; max-width: 620px;
    backdrop-filter: blur(12px);
  }
  .logo { font-size: 1.5rem; font-weight: 800; letter-spacing: -.02em; color: #f1f5f9; margin: 0 auto 1.5rem; display: block; text-align: center; }
  .shield-wrap {
    width: 64px; height: 64px; border-radius: 50%;
    background: linear-gradient(135deg, rgba(20,184,166,0.2), rgba(20,184,166,0.05));
    border: 1px solid rgba(20,184,166,0.3);
    display: flex; align-items: center; justify-content: center;
    margin: 0 auto 1.25rem;
  }
  .shield-wrap svg { width: 30px; height: 30px; }
  h1 { font-size: 1.25rem; font-weight: 700; color: #f0f0f8; margin-bottom: .5rem; }
  .sub { font-size: .875rem; color: #94a3b8; line-height: 1.5; margin-bottom: 1.75rem; }
  .spinner-row {
    display: flex; align-items: center; gap: .75rem;
    background: rgba(20,184,166,0.08);
    border: 1px solid rgba(20,184,166,0.2);
    border-radius: 10px;
    padding: .875rem 1rem;
    margin-bottom: 1.25rem;
  }
  .dot { width: 10px; height: 10px; border-radius: 50%; background: #14b8a6; flex-shrink: 0; animation: pulse 1.4s ease-in-out infinite; }
  .dot:nth-child(2) { animation-delay: .2s; }
  .dot:nth-child(3) { animation-delay: .4s; }
  @keyframes pulse { 0%,80%,100% { opacity: .25; transform: scale(.8); } 40% { opacity: 1; transform: scale(1); } }
  .status-text { font-size: .8125rem; color: #94a3b8; }
  .footer { font-size: .75rem; color: #94a3b8; margin-top: 1.5rem; }
  .footer a { color: #14b8a6; text-decoration: none; }
</style>
</head>
<body>
<div class="card">
  <div class="logo">WAF<span style="color:#14b8a6">io</span></div>
  <div class="shield-wrap">
    <svg viewBox="0 0 24 24" fill="none" stroke="#14b8a6" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
    </svg>
  </div>
  <h1>Checking Your Browser</h1>
  <p class="sub">We check your browser before the page opens.</p>
  <div class="spinner-row">
    <div class="dot"></div><div class="dot"></div><div class="dot"></div>
    <span class="status-text">Running security checks...</span>
  </div>
  {{WAFIO_INJECT}}
  <p class="footer">Protected by <a href="https://wafio.cloud">WAFio</a> Web Application Firewall</p>
</div>
</body>
</html>"####;

pub const STOCK_IP_REP_BLOCK_HTML: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Access Blocked | WAFio</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    min-height: 100vh;
    background: linear-gradient(135deg, #1a0a0a 0%, #1e1010 50%, #0d0909 100%);
    display: flex; align-items: center; justify-content: center;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
    color: #e2e8f0;
  }
  .card {
    background: rgba(30, 16, 16, 0.9);
    border: 1px solid rgba(239, 68, 68, 0.3);
    border-radius: 16px;
    padding: 2.5rem 2rem;
    width: 100%; max-width: 620px;
    backdrop-filter: blur(12px);
  }
  .logo { font-size: 1.5rem; font-weight: 800; letter-spacing: -.02em; color: #f1f5f9; margin: 0 auto 1.5rem; display: block; text-align: center; }
  .icon-wrap {
    width: 64px; height: 64px; border-radius: 50%;
    background: linear-gradient(135deg, rgba(239,68,68,0.2), rgba(239,68,68,0.05));
    border: 1px solid rgba(239,68,68,0.35);
    display: flex; align-items: center; justify-content: center;
    margin: 0 auto 1.25rem;
  }
  .icon-wrap svg { width: 30px; height: 30px; }
  h1 { font-size: 1.25rem; font-weight: 700; color: #fca5a5; margin-bottom: .5rem; }
  .sub { font-size: .875rem; color: #94a3b8; line-height: 1.6; margin-bottom: 1.75rem; }
  .ip-box {
    display: flex; align-items: center; justify-content: space-between;
    background: rgba(239,68,68,0.06);
    border: 1px solid rgba(239,68,68,0.2);
    border-radius: 10px;
    padding: .75rem 1rem;
    margin-bottom: 1.25rem;
    font-size: .8125rem;
  }
  .ip-label { color: #94a3b8; }
  .ip-val { color: #fca5a5; font-family: monospace; font-weight: 600; }
  .ref-box { background: rgba(0,0,0,0.2); border-radius: 8px; padding: .625rem .875rem; font-size: .75rem; color: #94a3b8; margin-bottom: 1.5rem; }
  .footer { font-size: .75rem; color: #94a3b8; }
  .footer a { color: #ef4444; text-decoration: none; }
</style>
</head>
<body>
<div class="card">
  <div class="logo">WAF<span style="color:#ef4444">io</span></div>
  <div class="icon-wrap">
    <svg viewBox="0 0 24 24" fill="none" stroke="#ef4444" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="12" cy="12" r="10"/>
      <line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>
    </svg>
  </div>
  <h1>Access Blocked</h1>
  <p class="sub">Your IP address has been flagged by our<br>threat intelligence system. Access to this<br>resource has been denied.</p>
  <div class="ip-box">
    <span class="ip-label">Your IP Address</span>
    <span class="ip-val">{{WAFIO_IP}}</span>
  </div>
  <div class="ref-box">If you believe this is an error, contact the site administrator and provide this page as reference.</div>
  <p class="footer">Protected by <a href="https://wafio.cloud">WAFio</a> &mdash; Web Application Firewall</p>
</div>
</body>
</html>"####;

pub const STOCK_POLICY_BLOCK_HTML: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Access Temporarily Suspended — WAFio</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#0b0b17;background-image:radial-gradient(ellipse 80% 50% at 50% -5%,rgba(245,158,11,.07),transparent);color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:1.5rem}
  .card{background:#131325;border:1px solid rgba(245,158,11,.22);border-radius:20px;padding:2.75rem 2.5rem;text-align:center;max-width:720px;width:100%;box-shadow:0 24px 64px rgba(0,0,0,.65),0 0 60px rgba(245,158,11,.04)}
  .logo{display:block;margin:0 auto 2rem;font-size:1.75rem;font-weight:800;letter-spacing:-.03em;color:#f1f5f9;text-align:center}
  .badge{display:inline-flex;align-items:center;background:rgba(245,158,11,.1);border:1px solid rgba(245,158,11,.3);color:#fcd34d;border-radius:6px;font-size:.72rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;padding:.3rem .75rem;margin-bottom:1.35rem}
  h1{font-size:1.6rem;font-weight:700;color:#f1f5f9;margin-bottom:.6rem;letter-spacing:-.02em}
  .sub{color:#94a3b8;font-size:.9rem;line-height:1.65;margin-bottom:1.75rem;max-width:560px;margin-left:auto;margin-right:auto}
  .detail{background:#0d0d1e;border:1px solid #1c1c3a;border-radius:12px;padding:1.25rem 1.5rem;text-align:left;margin-bottom:.5rem}
  .row{display:flex;justify-content:space-between;align-items:baseline;padding:.5rem 0;border-bottom:1px solid #151527;gap:1rem}
  .row:last-child{border-bottom:none;padding-bottom:0}
  .row:first-child{padding-top:0}
  .lbl{font-size:.7rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:#94a3b8;flex-shrink:0}
  .val{font-size:.82rem;font-weight:600;color:#fbbf24;text-align:right;word-break:break-all}
  .foot{color:#94a3b8;font-size:.72rem;margin-top:2rem}
  .foot a{color:#cbd5e1;text-decoration:none}
  .foot a:hover{color:#14b8a6}
</style>
</head>
<body>
<div class="card">
  <div class="logo">WAF<span style="color:#f59e0b">io</span></div>
  <div class="badge">⚠️ Access Suspended</div>
  <h1>Access Temporarily Suspended</h1>
  <p class="sub">Your access to this resource has been temporarily suspended due to a block policy violation. Please wait and try again later.</p>
  <div class="detail">
    <div class="row"><span class="lbl">Reason</span><span class="val">{{WAFIO_MESSAGE}}</span></div>
  </div>
</div>
<p class="foot">Protected by <a href="https://wafio.cloud" target="_blank" rel="noopener">WAFio</a> Web Application Firewall</p>
</body>
</html>"####;

pub const STOCK_BLOCK_HTML: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Request Blocked — WAFio</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#0b0b17;background-image:radial-gradient(ellipse 80% 50% at 50% -5%,rgba(239,68,68,.08),transparent);color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:1.5rem}
  .card{background:#131325;border:1px solid rgba(239,68,68,.22);border-radius:20px;padding:2.75rem 2.5rem;text-align:center;max-width:720px;width:100%;box-shadow:0 24px 64px rgba(0,0,0,.65),0 0 60px rgba(239,68,68,.05)}
  .logo{display:block;margin:0 auto 2rem;font-size:1.75rem;font-weight:800;letter-spacing:-.03em;color:#f1f5f9;text-align:center}
  .badge{display:inline-flex;align-items:center;background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);color:#fca5a5;border-radius:6px;font-size:.72rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;padding:.3rem .75rem;margin-bottom:1.35rem}
  h1{font-size:1.6rem;font-weight:700;color:#f1f5f9;margin-bottom:.6rem;letter-spacing:-.02em}
  .sub{color:#94a3b8;font-size:.9rem;line-height:1.65;margin-bottom:1.75rem;max-width:560px;margin-left:auto;margin-right:auto}
  .detail{background:#0d0d1e;border:1px solid #1c1c3a;border-radius:12px;padding:1.25rem 1.5rem;text-align:left;margin-bottom:.5rem}
  .row{display:flex;justify-content:space-between;align-items:baseline;padding:.5rem 0;border-bottom:1px solid #151527;gap:1rem}
  .row:last-child{border-bottom:none;padding-bottom:0}
  .row:first-child{padding-top:0}
  .lbl{font-size:.7rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:#94a3b8;flex-shrink:0}
  .val{font-size:.82rem;font-weight:600;color:#f87171;text-align:right;word-break:break-all}
  .foot{color:#94a3b8;font-size:.72rem;margin-top:2rem}
  .foot a{color:#cbd5e1;text-decoration:none}
  .foot a:hover{color:#14b8a6}
</style>
</head>
<body>
<div class="card">
  <div class="logo">WAF<span style="color:#ef4444">io</span></div>
  <div class="badge">🔴 Request Blocked</div>
  <h1>Potential Threat Detected</h1>
  <p class="sub">WAFio has detected suspicious patterns in your request and blocked it to protect this resource.</p>
  <div class="detail">
    <div class="row"><span class="lbl">Threat Score</span><span class="val">{{WAFIO_SCORE}}</span></div>
    <div class="row"><span class="lbl">Categories</span><span class="val">{{WAFIO_CATEGORIES}}</span></div>
    <div class="row"><span class="lbl">Detection Method</span><span class="val">{{WAFIO_METHOD}}</span></div>
    <div class="row"><span class="lbl">Match Detail</span><span class="val">{{WAFIO_DETAIL}}</span></div>
    <div class="row"><span class="lbl">CWE</span><span class="val">{{WAFIO_CWE}}</span></div>
    <div class="row"><span class="lbl">Message</span><span class="val">{{WAFIO_MESSAGE}}</span></div>
  </div>
</div>
<p class="foot">Protected by <a href="https://wafio.cloud" target="_blank" rel="noopener">WAFio</a> Web Application Firewall</p>
</body>
</html>"####;

pub const STOCK_GEO_BLOCK_HTML: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Region Access Restricted — WAFio</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#0b0b17;background-image:radial-gradient(ellipse 80% 50% at 50% -5%,rgba(59,130,246,.08),transparent);color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:1.5rem}
  .card{background:#131325;border:1px solid rgba(59,130,246,.22);border-radius:20px;padding:2.75rem 2.5rem;text-align:center;max-width:720px;width:100%;box-shadow:0 24px 64px rgba(0,0,0,.65),0 0 60px rgba(59,130,246,.04)}
  .logo{display:block;margin:0 auto 2rem;font-size:1.75rem;font-weight:800;letter-spacing:-.03em;color:#f1f5f9;text-align:center}
  .globe{font-size:3rem;margin-bottom:1rem;line-height:1}
  .badge{display:inline-flex;align-items:center;background:rgba(59,130,246,.1);border:1px solid rgba(59,130,246,.3);color:#93c5fd;border-radius:6px;font-size:.72rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;padding:.3rem .75rem;margin-bottom:1.35rem}
  h1{font-size:1.6rem;font-weight:700;color:#f1f5f9;margin-bottom:.6rem;letter-spacing:-.02em}
  .sub{color:#94a3b8;font-size:.9rem;line-height:1.65;margin-bottom:1.75rem;max-width:560px;margin-left:auto;margin-right:auto}
  .detail{background:#0d0d1e;border:1px solid #1c1c3a;border-radius:12px;padding:1.25rem 1.5rem;text-align:left;margin-bottom:.5rem}
  .row{display:flex;justify-content:space-between;align-items:baseline;padding:.5rem 0;border-bottom:1px solid #151527;gap:1rem}
  .row:last-child{border-bottom:none;padding-bottom:0}
  .row:first-child{padding-top:0}
  .lbl{font-size:.7rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:#94a3b8;flex-shrink:0}
  .val{font-size:.82rem;font-weight:600;color:#60a5fa;text-align:right;word-break:break-all}
  .foot{color:#94a3b8;font-size:.72rem;margin-top:2rem}
  .foot a{color:#cbd5e1;text-decoration:none}
  .foot a:hover{color:#14b8a6}
</style>
</head>
<body>
<div class="card">
  <div class="logo">WAF<span style="color:#3b82f6">io</span></div>
  <div class="globe">🌍</div>
  <div class="badge">🚫 Region Restricted</div>
  <h1>Region Access Restricted</h1>
  <p class="sub">Access to this resource is not available in your region. This restriction is enforced by the site's geographic access policy.</p>
  <div class="detail">
    <div class="row"><span class="lbl">Reason</span><span class="val">{{WAFIO_MESSAGE}}</span></div>
  </div>
</div>
<p class="foot">Protected by <a href="https://wafio.cloud" target="_blank" rel="noopener">WAFio</a> Web Application Firewall</p>
</body>
</html>"####;

pub const STOCK_WAF_BLOCK_JSON: &str = r####"{
  "blocked": true,
  "status": 403,
  "threat_score": {{WAFIO_SCORE}},
  "categories": "{{WAFIO_CATEGORIES}}",
  "method": "{{WAFIO_METHOD}}",
  "detail": "{{WAFIO_DETAIL}}",
  "cwe": "{{WAFIO_CWE}}",
  "message": "{{WAFIO_MESSAGE}}"
}"####;

pub const STOCK_POLICY_BLOCK_JSON: &str = r####"{
  "blocked": true,
  "status": 403,
  "message": "{{WAFIO_MESSAGE}}"
}"####;

pub const STOCK_GEO_BLOCK_JSON: &str = r####"{
  "blocked": true,
  "status": 403,
  "message": "{{WAFIO_MESSAGE}}"
}"####;

pub const STOCK_IP_REP_BLOCK_JSON: &str = r####"{
  "blocked": true,
  "status": 403,
  "ip": "{{WAFIO_IP}}",
  "message": "Access denied: your IP address has been flagged by the WAFio threat intelligence system."
}"####;

pub const STOCK_WAF_BLOCK_XML: &str = r####"<?xml version="1.0" encoding="UTF-8"?>
<block>
  <status>403</status>
  <blocked>true</blocked>
  <threat_score>{{WAFIO_SCORE}}</threat_score>
  <categories>{{WAFIO_CATEGORIES}}</categories>
  <method>{{WAFIO_METHOD}}</method>
  <detail>{{WAFIO_DETAIL}}</detail>
  <cwe>{{WAFIO_CWE}}</cwe>
  <message>{{WAFIO_MESSAGE}}</message>
</block>"####;

pub const STOCK_POLICY_BLOCK_XML: &str = r####"<?xml version="1.0" encoding="UTF-8"?>
<block>
  <status>403</status>
  <blocked>true</blocked>
  <message>{{WAFIO_MESSAGE}}</message>
</block>"####;

pub const STOCK_GEO_BLOCK_XML: &str = r####"<?xml version="1.0" encoding="UTF-8"?>
<block>
  <status>403</status>
  <blocked>true</blocked>
  <message>{{WAFIO_MESSAGE}}</message>
</block>"####;

pub const STOCK_IP_REP_BLOCK_XML: &str = r####"<?xml version="1.0" encoding="UTF-8"?>
<block>
  <status>403</status>
  <blocked>true</blocked>
  <ip>{{WAFIO_IP}}</ip>
  <message>Access denied: your IP address has been flagged by the WAFio threat intelligence system.</message>
</block>"####;

pub const BUILD_TURNSTILE_CHALLENGE_PAGE_FMT: &str = concat!(
    r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Check — WAFio</title>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0b0b17;background-image:radial-gradient(ellipse 80%% 50%% at 50%% -5%%,rgba(20,184,166,.1),transparent);color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:1.5rem}
.card{background:#131325;border:1px solid #1c1c3a;border-radius:20px;padding:2.75rem 2.5rem;text-align:center;max-width:460px;width:100%%;box-shadow:0 24px 64px rgba(0,0,0,.65),inset 0 0 0 1px rgba(255,255,255,.04)}
.logo{display:block;margin:0 auto 2rem;font-size:1.75rem;font-weight:800;letter-spacing:-.03em;color:#f1f5f9}
h1{font-size:1.6rem;font-weight:700;color:#f1f5f9;margin-bottom:.5rem;letter-spacing:-.02em}
.sub{color:#94a3b8;font-size:.9rem;line-height:1.65;margin-bottom:1.75rem}
.divider{width:40px;height:2px;background:linear-gradient(90deg,transparent,#14b8a6,transparent);margin:.1rem auto 1.75rem;border-radius:2px}
.widget-wrap{display:flex;justify-content:center;margin-bottom:.5rem}
.foot{color:#94a3b8;font-size:.72rem;margin-top:2rem}
.foot a{color:#cbd5e1;text-decoration:none}
.foot a:hover{color:#14b8a6}
</style>
</head>
<body>
<div class="card">
  <div class="logo">WAF<span style="color:#14b8a6">io</span></div>
  <h1>Security Check</h1>
  <p class="sub">Please complete the CAPTCHA below to verify you're a human and continue to this resource.</p>
  <div class="divider"></div>
"####,
    cannot_pass!(),
    r####"  <div class="widget-wrap">
    <div class="cf-turnstile" data-sitekey="%s" data-callback="onVerify" data-theme="dark"></div>
  </div>
</div>
<p class="foot">Protected by <a href="https://wafio.cloud" target="_blank" rel="noopener">WAFio</a> Web Application Firewall</p>
<form id="f" method="POST" action="%s" style="display:none">
  <input name="token" id="tk">
  <input name="redirect" value="%s">
  <input name="nonce" value="%s">
</form>
<script>
var wafioKept=wafioCookies();
function onVerify(token){
  if(!wafioKept||!wafioRound())return;
  document.getElementById('tk').value = token;
  document.getElementById('f').submit();
}
</script>
</body>
</html>"####
);

pub const BUILD_H_CAPTCHA_CHALLENGE_PAGE_FMT: &str = concat!(
    r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Check — WAFio</title>
<script src="https://js.hcaptcha.com/1/api.js" async defer></script>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0b0b17;background-image:radial-gradient(ellipse 80%% 50%% at 50%% -5%%,rgba(20,184,166,.1),transparent);color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:1.5rem}
.card{background:#131325;border:1px solid #1c1c3a;border-radius:20px;padding:2.75rem 2.5rem;text-align:center;max-width:460px;width:100%%;box-shadow:0 24px 64px rgba(0,0,0,.65),inset 0 0 0 1px rgba(255,255,255,.04)}
.logo{display:block;margin:0 auto 2rem;font-size:1.75rem;font-weight:800;letter-spacing:-.03em;color:#f1f5f9}
h1{font-size:1.6rem;font-weight:700;color:#f1f5f9;margin-bottom:.5rem;letter-spacing:-.02em}
.sub{color:#94a3b8;font-size:.9rem;line-height:1.65;margin-bottom:1.75rem}
.divider{width:40px;height:2px;background:linear-gradient(90deg,transparent,#14b8a6,transparent);margin:.1rem auto 1.75rem;border-radius:2px}
.widget-wrap{display:flex;justify-content:center;margin-bottom:.5rem}
.foot{color:#94a3b8;font-size:.72rem;margin-top:2rem}
.foot a{color:#cbd5e1;text-decoration:none}
.foot a:hover{color:#14b8a6}
</style>
</head>
<body>
<div class="card">
  <div class="logo">WAF<span style="color:#14b8a6">io</span></div>
  <h1>Security Check</h1>
  <p class="sub">Please complete the CAPTCHA below to verify you're a human and continue to this resource.</p>
  <div class="divider"></div>
"####,
    cannot_pass!(),
    r####"  <div class="widget-wrap">
    <div class="h-captcha" data-sitekey="%s" data-callback="onVerify" data-theme="dark"></div>
  </div>
</div>
<p class="foot">Protected by <a href="https://wafio.cloud" target="_blank" rel="noopener">WAFio</a> Web Application Firewall</p>
<form id="f" method="POST" action="%s" style="display:none">
  <input name="token" id="tk">
  <input name="redirect" value="%s">
  <input name="nonce" value="%s">
</form>
<script>
var wafioKept=wafioCookies();
function onVerify(token){
  if(!wafioKept||!wafioRound())return;
  document.getElementById('tk').value = token;
  document.getElementById('f').submit();
}
</script>
</body>
</html>"####
);

pub const BUILD_SIMULATION_SUCCESS_PAGE_FMT: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Simulation — WAFio</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0b0b17;background-image:radial-gradient(ellipse 80%% 50%% at 50%% -5%%,rgba(20,184,166,.1),transparent);color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:1.5rem}
.card{background:#131325;border:1px solid rgba(20,184,166,.25);border-radius:20px;padding:2.75rem 2.5rem;text-align:center;max-width:480px;width:100%%;box-shadow:0 24px 64px rgba(0,0,0,.65),inset 0 0 0 1px rgba(255,255,255,.04)}
.logo{display:block;margin:0 auto 2rem;font-size:1.75rem;font-weight:800;letter-spacing:-.03em;color:#f1f5f9}
.check{font-size:2.5rem;margin-bottom:.5rem;color:#14b8a6}
h1{font-size:1.5rem;font-weight:700;color:#f1f5f9;margin-bottom:.6rem;letter-spacing:-.02em}
.badge{display:inline-block;background:rgba(245,158,11,.12);color:#f59e0b;border:1px solid rgba(245,158,11,.35);border-radius:6px;font-size:.72rem;font-weight:700;padding:.25rem .65rem;letter-spacing:.06em;text-transform:uppercase;margin-bottom:1.25rem}
.sub{color:#94a3b8;font-size:.9rem;line-height:1.65;margin-bottom:1.5rem}
.detail{background:#0d0d1e;border:1px solid #1c1c3a;border-radius:12px;padding:1.1rem 1.25rem;font-size:.82rem;color:#94a3b8;text-align:left;margin-bottom:1.75rem;line-height:1.7}
.detail strong{color:#e2e8f0;display:block;margin-bottom:.2rem}
.detail p{margin-bottom:.75rem}
.detail p:last-child{margin-bottom:0}
.btn{display:inline-block;background:#14b8a6;color:#0d1117;border:none;border-radius:10px;padding:.65rem 1.75rem;font-size:.9rem;font-weight:700;cursor:pointer;text-decoration:none;letter-spacing:.01em;transition:background .15s}
.btn:hover{background:#0d9488}
.foot{color:#94a3b8;font-size:.72rem;margin-top:2rem}
.foot a{color:#cbd5e1;text-decoration:none}
.foot a:hover{color:#14b8a6}
</style>
</head>
<body>
<div class="card">
  <div class="logo">WAF<span style="color:#14b8a6">io</span></div>
  <div class="check">✓</div>
  <h1>Challenge Passed</h1>
  <div class="badge">Simulation Mode</div>
  <p class="sub">The visitor successfully completed the security challenge.</p>
  <div class="detail">
    <p><strong>What happens in production?</strong>A signed session cookie is issued and the visitor is transparently redirected to their destination. They won't see this challenge again until the cookie expires.</p>
    <p><strong>Why am I seeing this page?</strong>Simulation mode is enabled — the challenge cookie is intentionally ignored so you can test the challenge flow without affecting real traffic. Disable simulation mode in WAF settings when done testing.</p>
  </div>
  <a href="%s" class="btn">Try Again →</a>
</div>
<p class="foot">Protected by <a href="https://wafio.cloud" target="_blank" rel="noopener">WAFio</a> Web Application Firewall</p>
<script>try{sessionStorage.removeItem('_wafio_rounds')}catch(e){}</script>
</body>
</html>"####;

/// What every check page puts before its form: the failure texts of `cannot_pass!` and the look of
/// the check. On a page of the customer's own, the CSS property `--wafio-<name>-text` changes a
/// text (`wait`, `press`, `slow`, `program`, `again`, `go`, `retry`, `id`, `cannot-run`,
/// `no-cookies`, `rounds`), and `--wafio-btn-bg`, `-fg`, `-radius` and `-text` the button.
pub const CHECK_HEAD: &str = concat!(
    cannot_pass!(),
    r####"<style>
#wafio-say{margin:0 0 1rem;font:inherit;color:inherit}
#wafio-say:empty{margin:0}
#wafio-go,#wafio-check a{display:inline-block;min-height:44px;min-width:10rem;padding:.75rem 1.5rem;border:0;border-radius:var(--wafio-btn-radius,10px);background:var(--wafio-btn-bg,#0d9488);color:var(--wafio-btn-fg,#0d1117);font:600 1rem/1.25 system-ui,sans-serif;text-align:center;text-decoration:none;cursor:pointer}
#wafio-go[hidden]{display:none!important}
#wafio-go:focus-visible,#wafio-check a:focus-visible{outline:3px solid #d97706;outline-offset:3px}
.wafio-id{margin:1rem 0 0;font:.75rem/1.5 system-ui,sans-serif;overflow-wrap:anywhere}
</style>
<script>
window.wafioText=function(el){
  var css=getComputedStyle(el),name=el.getAttribute('data-wafio');
  var t=css.getPropertyValue('--wafio-'+name+'-text')||name==='go'&&css.getPropertyValue('--wafio-btn-text')||'';
  t=t.trim().replace(/^["']|["']$/g,'');
  if(t)el.textContent=t;
};
window.wafioTexts=function(){
  var all=document.querySelectorAll('#wafio-check [data-wafio]');
  for(var i=0;i<all.length;i++)wafioText(all[i]);
};
</script>
"####
);

/// Runs the proof of work and `wafioCheck`, and sends both answers. It keeps its own hold of the
/// button from before the check starts and looks nothing up after that.
pub const CHECK_DRIVER: &str = r####"<script>
(function(){
  window.wafioRan=true;
  var f=document.getElementById('f'),go=document.getElementById('wafio-go'),say=document.getElementById('wafio-say');
  wafioTexts();
  if(!wafioCookies()||f.getAttribute('data-round')&&!wafioRound())return;
  var busy=document.querySelectorAll('.spinner-row,.prog'),solution,answer;
  function tell(name,text){say.setAttribute('data-wafio',name);say.textContent=text;wafioText(say);}
  function send(){
    if(solution===undefined||answer===undefined)return;
    f.elements.solution.value=solution;
    f.elements.answer.value=answer;
    f.submit();
  }
  // The check shows the button when it wants a press: then the page waits for the visitor.
  if(go)new MutationObserver(function(){
    if(go.hidden)return;
    wafioForgetRounds();
    for(var i=0;i<busy.length;i++)busy[i].style.display='none';
    tell('press','Press Continue to open the page.');
  }).observe(go,{attributes:true,attributeFilter:['hidden']});
  function sha256_sync(ascii) {
    function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
    var mathPow = Math.pow, maxWord = mathPow(2, 32), lp = 'length', i, j, words = [];
    var abl = ascii[lp] * 8;
    var hash = sha256_sync.h = sha256_sync.h || [];
    var k = sha256_sync.k = sha256_sync.k || [];
    var pc = k[lp];
    var comp = {};
    for (var cand = 2; pc < 64; cand++) {
      if (!comp[cand]) {
        for (i = 0; i < 313; i += cand) comp[i] = cand;
        hash[pc] = (mathPow(cand, .5) * maxWord) | 0;
        k[pc++] = (mathPow(cand, 1/3) * maxWord) | 0;
      }
    }
    hash = hash.slice(0);
    for (i = 0; i < ascii[lp]; i++) {
      j = i >> 2;
      words[j] = (words[j] || 0) | ((ascii.charCodeAt(i) & 0xFF) << (24 - (i % 4) * 8));
    }
    words[abl >> 5] = (words[abl >> 5] || 0) | (0x80 << (24 - (abl % 32)));
    words[(((abl + 64) >> 9) << 4) + 15] = abl;
    for (i = 0; i < words[lp]; i += 16) {
      var w = words.slice(i, i + 16), oh = hash.slice(0);
      for (j = 0; j < 64; j++) {
        var w15 = w[j - 15], w2 = w[j - 2];
        var s0 = rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3);
        var s1 = rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10);
        w[j] = j < 16 ? (w[j] || 0) : ((w[j - 16] + s0 + (w[j - 7] || 0) + s1) | 0);
        var ch = (oh[4] & oh[5]) ^ (~oh[4] & oh[6]);
        var s1_ch = (rr(oh[4], 6) ^ rr(oh[4], 11) ^ rr(oh[4], 25)) + ch + k[j] + w[j];
        var t1 = (oh[7] + s1_ch) | 0;
        var s1_maj = (rr(oh[0], 2) ^ rr(oh[0], 13) ^ rr(oh[0], 22)) + ((oh[0] & oh[1]) ^ (oh[0] & oh[2]) ^ (oh[1] & oh[2]));
        oh[7] = oh[6]; oh[6] = oh[5]; oh[5] = oh[4];
        oh[4] = (oh[3] + t1) | 0; oh[3] = oh[2]; oh[2] = oh[1];
        oh[1] = oh[0]; oh[0] = (t1 + s1_maj) | 0;
      }
      for (j = 0; j < 8; j++) hash[j] = (hash[j] + oh[j]) | 0;
    }
    var out = new Uint8Array(32);
    for (i = 0; i < 8; i++) {
      out[i * 4] = (hash[i] >>> 24) & 0xFF;
      out[i * 4 + 1] = (hash[i] >>> 16) & 0xFF;
      out[i * 4 + 2] = (hash[i] >>> 8) & 0xFF;
      out[i * 4 + 3] = hash[i] & 0xFF;
    }
    return out;
  }
  var salt=f.getAttribute('data-salt'),bits=+f.getAttribute('data-bits'),n=0;
  function zeros(h){
    for(var i=0;i<bits;i++)if(h[i>>3]&(128>>(i&7)))return false;
    return true;
  }
  function work(){
    for(var end=n+500;n<end;n++)if(zeros(sha256_sync(salt+':'+n))){solution=n;send();return;}
    setTimeout(work,0);
  }
  // A check that never answers says so. While the button stands untouched it waits for the visitor.
  var late,pressed=false;
  function wait(){
    clearTimeout(late);
    late=setTimeout(function(){if(answer===undefined&&(pressed||!go||go.hidden))wafioCannotRun();},30000);
  }
  if(go)go.addEventListener('click',function(){pressed=true;wait();});
  try{
    wafioCheck(go,function(a){
      answer=a;
      if(go&&!go.hidden){go.hidden=true;tell('wait','Checking your browser.');}
      send();
    });
    wait();
    work();
  }catch(e){wafioCannotRun();}
})();
</script>
<script>if(!window.wafioRan&&window.wafioCannotRun)wafioCannotRun();</script>
"####;

/// The slow way: the form goes by itself after the wait the agent holds it to. The text is set
/// again once the page stands, so that a screen reader says it.
pub const CHECK_SLOW: &str = r####"<script>
(function(){
  window.wafioRan=true;
  wafioTexts();
  if(!wafioCookies())return;
  var say=document.getElementById('wafio-say'),text=say.textContent;
  say.textContent='';
  setTimeout(function(){say.textContent=text;},200);
  setTimeout(function(){document.getElementById('f').submit();},10500);
})();
</script>
<script>if(!window.wafioRan&&window.wafioCannotRun)wafioCannotRun();</script>
"####;

/// A refusal waits for the visitor, so it starts the count of rounds again.
pub const CHECK_REFUSED: &str = r####"<script>
(function(){
  window.wafioRan=true;
  wafioTexts();
  wafioForgetRounds();
  var busy=document.querySelectorAll('.spinner-row,.prog');
  for(var i=0;i<busy.length;i++)busy[i].style.display='none';
})();
</script>
"####;

pub const WAF_BLOCK_DEFAULT_HTML_FMT: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Request Blocked — WAFio</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0b0b17;background-image:radial-gradient(ellipse 80%% 50%% at 50%% -5%%,rgba(239,68,68,.08),transparent);color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:1.5rem}
.card{background:#131325;border:1px solid rgba(239,68,68,.22);border-radius:20px;padding:2.75rem 2.5rem;text-align:center;max-width:720px;width:100%%;box-shadow:0 24px 64px rgba(0,0,0,.65),0 0 60px rgba(239,68,68,.05)}
.logo{display:block;margin:0 auto 2rem;font-size:1.75rem;font-weight:800;letter-spacing:-.03em;color:#f1f5f9;text-align:center}
.badge{display:inline-flex;align-items:center;background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);color:#fca5a5;border-radius:6px;font-size:.72rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;padding:.3rem .75rem;margin-bottom:1.35rem}
h1{font-size:1.6rem;font-weight:700;color:#f1f5f9;margin-bottom:.6rem;letter-spacing:-.02em}
.sub{color:#94a3b8;font-size:.9rem;line-height:1.65;margin-bottom:1.75rem;max-width:560px;margin-left:auto;margin-right:auto}
.detail{background:#0d0d1e;border:1px solid #1c1c3a;border-radius:12px;padding:1.25rem 1.5rem;text-align:left;margin-bottom:.5rem}
.row{display:flex;justify-content:space-between;align-items:baseline;padding:.5rem 0;border-bottom:1px solid #151527;gap:1rem}
.row:last-child{border-bottom:none;padding-bottom:0}
.row:first-child{padding-top:0}
.lbl{font-size:.7rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:#94a3b8;flex-shrink:0}
.val{font-size:.82rem;font-weight:600;color:#f87171;text-align:right;word-break:break-all}
.foot{color:#94a3b8;font-size:.72rem;margin-top:2rem}
.foot a{color:#cbd5e1;text-decoration:none}
.foot a:hover{color:#14b8a6}
</style>
</head>
<body>
<div class="card">
  <div class="logo">WAF<span style="color:#14b8a6">io</span></div>
  <div class="badge">🔴 Request Blocked</div>
  <h1>Potential Threat Detected</h1>
  <p class="sub">WAFio has detected suspicious patterns in your request and blocked it to protect this resource.</p>
  <div class="detail">
    <div class="row"><span class="lbl">Threat Score</span><span class="val">%d</span></div>
    <div class="row"><span class="lbl">Categories</span><span class="val">%s</span></div>
    <div class="row"><span class="lbl">Detection Method</span><span class="val">%s</span></div>
    <div class="row"><span class="lbl">Match Detail</span><span class="val">%s</span></div>
    <div class="row"><span class="lbl">CWE</span><span class="val">%s</span></div>
    <div class="row"><span class="lbl">Message</span><span class="val">%s</span></div>
  </div>
</div>
<p class="foot">Protected by <a href="https://wafio.cloud" target="_blank" rel="noopener">WAFio</a> Web Application Firewall</p>
</body>
</html>"####;

pub const IP_REP_BLOCK_DEFAULT_HTML: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Access Denied — WAFio</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0b0b17;background-image:radial-gradient(ellipse 80% 50% at 50% -5%,rgba(239,68,68,.08),transparent);color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:1.5rem}
.card{background:#131325;border:1px solid rgba(239,68,68,.22);border-radius:20px;padding:2.75rem 2.5rem;text-align:center;max-width:480px;width:100%;box-shadow:0 24px 64px rgba(0,0,0,.65),0 0 60px rgba(239,68,68,.05)}
.logo{display:block;margin:0 auto 2rem;font-size:1.75rem;font-weight:800;letter-spacing:-.03em;color:#f1f5f9}
.badge{display:inline-flex;align-items:center;gap:.4rem;background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);color:#fca5a5;border-radius:6px;font-size:.72rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;padding:.3rem .75rem;margin-bottom:1.35rem}
h1{font-size:1.6rem;font-weight:700;color:#f1f5f9;margin-bottom:.6rem;letter-spacing:-.02em}
.sub{color:#94a3b8;font-size:.9rem;line-height:1.65;margin-bottom:1.75rem;max-width:360px;margin-left:auto;margin-right:auto}
.info{background:#0d0d1e;border:1px solid #1c1c3a;border-radius:12px;padding:1.25rem 1.5rem;text-align:left;margin-bottom:.5rem}
.info-row{padding:.55rem 0;border-bottom:1px solid #151527}
.info-row:last-child{border-bottom:none;padding-bottom:0}
.info-row:first-child{padding-top:0}
.info-lbl{font-size:.7rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:#94a3b8;margin-bottom:.25rem}
.info-val{font-size:.85rem;color:#cbd5e1;line-height:1.55}
.foot{color:#94a3b8;font-size:.72rem;margin-top:2rem}
.foot a{color:#cbd5e1;text-decoration:none}
.foot a:hover{color:#14b8a6}
</style>
</head>
<body>
<div class="card">
  <div class="logo">WAF<span style="color:#ef4444">io</span></div>
  <div class="badge">⛔ Access Denied</div>
  <h1>Your Access Has Been Blocked</h1>
  <p class="sub">Your IP address has been identified in threat intelligence databases as a source of malicious activity.</p>
  <div class="info">
    <div class="info-row">
      <div class="info-lbl">Reason</div>
      <div class="info-val">IP address flagged by FireHOL threat intelligence (associated with malware distribution, scanning, or spam activity)</div>
    </div>
    <div class="info-row">
      <div class="info-lbl">What can you do?</div>
      <div class="info-val">If you believe this is a mistake, please contact the website administrator and provide your current IP address and the time of this request.</div>
    </div>
  </div>
</div>
<p class="foot">Protected by <a href="https://wafio.cloud" target="_blank" rel="noopener">WAFio</a> Web Application Firewall</p>
</body>
</html>"####;

/// The page served in maintenance mode when an app has no custom one: `{{WAFIO_MESSAGE}}` is the
/// message (HTML escaped), `{{WAFIO_END_TIME}}` the expected end as `YYYY-MM-DDTHH:MM:SSZ` or empty.
/// The control plane keeps a byte for byte copy (`StockMaintenanceHTML`); change both together.
pub const STOCK_MAINTENANCE_HTML: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>Down for maintenance</title>
<style>
  :root{color-scheme:dark;--bg:#0b0b17;--card:#131325;--line:rgba(245,158,11,.28);--tint:rgba(245,158,11,.1);--text:#f1f5f9;--muted:#94a3b8;--accent:#fbbf24}
  @media (prefers-color-scheme:light){:root{color-scheme:light;--bg:#f8fafc;--card:#fff;--line:rgba(180,83,9,.25);--tint:rgba(245,158,11,.1);--text:#0f172a;--muted:#475569;--accent:#92400e}}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:1.5rem}
  .card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:2.5rem 2rem;text-align:center;max-width:560px;width:100%;box-shadow:0 24px 64px rgba(0,0,0,.18)}
  .icon{width:64px;height:64px;border-radius:50%;background:var(--tint);border:1px solid var(--line);color:var(--accent);display:flex;align-items:center;justify-content:center;margin:0 auto 1.25rem}
  .icon svg{width:30px;height:30px}
  .badge{display:inline-block;background:var(--tint);border:1px solid var(--line);color:var(--accent);border-radius:6px;font-size:.72rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;padding:.3rem .75rem;margin-bottom:1.25rem}
  h1{font-size:1.5rem;font-weight:700;letter-spacing:-.02em;margin-bottom:.75rem}
  .msg{color:var(--muted);font-size:.95rem;line-height:1.65;white-space:pre-line;overflow-wrap:anywhere}
  .eta{margin-top:1.5rem;padding:.875rem 1rem;border-radius:12px;background:var(--tint);border:1px solid var(--line);font-size:.9rem;line-height:1.5}
  .eta time{font-weight:700;color:var(--accent)}
  .foot{color:var(--muted);font-size:.75rem;margin-top:1.5rem}
  @media (max-width:480px){.card{padding:2rem 1.25rem}h1{font-size:1.3rem}}
</style>
</head>
<body>
<main class="card">
  <div class="icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg></div>
  <p class="badge">Scheduled maintenance</p>
  <h1>We'll be back soon</h1>
  <p class="msg">{{WAFIO_MESSAGE}}</p>
  <p class="eta" id="eta" hidden>Expected back by <time id="eta-time" datetime="{{WAFIO_END_TIME}}"></time></p>
</main>
<p class="foot">Thank you for your patience.</p>
<script>
(function(){var t=document.getElementById('eta-time'),v=t.getAttribute('datetime'),d=new Date(v);if(!v||isNaN(d.getTime()))return;try{t.textContent=d.toLocaleString(undefined,{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',timeZoneName:'short'})}catch(e){t.textContent=v}document.getElementById('eta').hidden=false})();
</script>
</body>
</html>"####;

pub const STOCK_MAINTENANCE_JSON: &str = r####"{
  "status": 503,
  "maintenance": true,
  "message": "{{WAFIO_MESSAGE}}",
  "expected_end": "{{WAFIO_END_TIME}}"
}"####;

pub const STOCK_MAINTENANCE_XML: &str = r####"<?xml version="1.0" encoding="UTF-8"?>
<maintenance>
  <status>503</status>
  <message>{{WAFIO_MESSAGE}}</message>
  <expected_end>{{WAFIO_END_TIME}}</expected_end>
</maintenance>"####;

#[cfg(test)]
mod tests {
    use super::*;

    /// Slate 600 and 500 give less than 4.5 to 1 on the dark cards.
    #[test]
    fn the_labels_of_the_dark_block_pages_can_be_read() {
        let pages = [
            STOCK_IP_REP_BLOCK_HTML,
            STOCK_POLICY_BLOCK_HTML,
            STOCK_BLOCK_HTML,
            STOCK_GEO_BLOCK_HTML,
            WAF_BLOCK_DEFAULT_HTML_FMT,
            IP_REP_BLOCK_DEFAULT_HTML,
        ];
        for (i, page) in pages.into_iter().enumerate() {
            for dim in ["#475569", "#64748b"] {
                assert!(!page.contains(dim), "page {i} uses {dim}");
            }
        }
    }
}

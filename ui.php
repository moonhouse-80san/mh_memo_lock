<?php
/**
 * 메모 게시판 이중잠금 (mh_memo_lock) — 화면 조각 v1.1.1
 *
 *   mhml_lock_screen($args)  : 잠금 화면 독립 HTML 문자열 (메모 제목·본문은 절대 넣지 않는다)
 *                              입장 비밀번호 칸은 type=text + -webkit-text-security:disc + fetch POST 로 보내
 *                              브라우저 비밀번호 자동완성·저장 제안이 뜨지 않게 한다(폼 안에 type=password 없음).
 *                              v1.1.1: 지문을 등록한 기기(이 브라우저 localStorage 에 저장한 자격증명 id 가 서버 등록 목록에 있음)에서는
 *                              비밀번호 입력칸을 숨기고(html.mhml-bio) 페이지 로드 즉시 지문 인증을 자동 호출한다.
 *                              자동 호출이 막히거나 취소·실패하면 큰 [👆 지문으로 열기] 버튼으로 다시 시도하고,
 *                              하단의 작은 [비밀번호로 열기] 링크를 누를 때만 비밀번호 입력칸이 나타난다.
 *   mhml_overlay($args)      : 잠금 해제한 관리자에게 대상 게시판 화면 상단 바(다크모드 토글 왼쪽)에 주입할 [잠그기]·[지문 등록] + 패널
 *
 * 두 함수 모두 $args['mid'](잠금 대상 게시판 mid, 기본 memo)를 받아 안내문·기본 경로를 그 게시판 기준으로 그린다.
 */

if (!defined('RX_VERSION') && !defined('__XE__'))
{
	exit;
}

function mhml_h($s)
{
	return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function mhml_js_json($v)
{
	return json_encode($v, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
}

/**
 * 잠금 화면 (독립 HTML — 레이아웃·스킨을 거치지 않고 곧바로 출력 후 exit)
 */
function mhml_lock_screen($args)
{
	$csrf = isset($args['csrf']) ? (string)$args['csrf'] : '';
	$mid = isset($args['mid']) ? strtolower(trim((string)$args['mid'])) : MHML_DEFAULT_MID;
	if ($mid === '' || !preg_match('/^[a-z0-9_-]+$/', $mid))
	{
		$mid = MHML_DEFAULT_MID;
	}
	$boardTitle = isset($args['boardTitle']) ? trim((string)$args['boardTitle']) : '';
	$lockTitle = ($mid === MHML_DEFAULT_MID) ? '생활 메모 잠금' : (($boardTitle !== '' ? $boardTitle : $mid) . ' 잠금');
	$base = '/' . $mid;
	$return = isset($args['return']) ? mhml_safe_return($args['return'], $base) : $base;
	$action = isset($args['action']) ? mhml_safe_return($args['action'], $base) : $return;
	$api = isset($args['api']) ? (string)$args['api'] : '/addons/mh_memo_lock/api.php';
	$message = isset($args['message']) ? (string)$args['message'] : '';
	$credCount = isset($args['credCount']) ? (int)$args['credCount'] : 0;
	$credIds = array();
	if (isset($args['credIds']) && is_array($args['credIds']))
	{
		foreach ($args['credIds'] as $cid)
		{
			if (is_string($cid) && $cid !== '')
			{
				$credIds[] = $cid;
			}
		}
	}
	$noPass = !empty($args['noPass']);

	ob_start();
	?>
<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>🔒 <?php echo mhml_h($lockTitle); ?></title>
<script>
(function(){
  /* 지문 등록 기기 판별 — 이 브라우저(localStorage)에 저장해 둔 자격증명 id 가 서버 등록 목록(credIds)에 있으면
     '지문 등록 기기'로 본다. 등록·지문 인증 성공 때 localStorage 에 저장하고, 서버에서 기기를 지우면 목록에 없어 자동으로 해제된다. */
  var CFG = <?php echo mhml_js_json(array('mid' => $mid, 'credIds' => array_values($credIds), 'bioKey' => 'mhml_bio_' . $mid)); ?>;
  window.MHML_LOCK_CFG = CFG;
  window.mhmlHasRegisteredBiometric = function(){
    try {
      var id = localStorage.getItem(CFG.bioKey || '');
      if (!id) return false;
      var ids = CFG.credIds || [];
      for (var i = 0; i < ids.length; i++){ if (ids[i] === id) return true; }
      return false;
    } catch (e){ return false; }
  };
  if (window.mhmlHasRegisteredBiometric()) document.documentElement.className += ' mhml-bio';
})();
</script>
<style>
:root{
  --bg1:#eef2f8; --bg2:#e3e9f4; --card:#ffffff; --ink:#1b2230; --sub:#5b667a; --line:#dfe5ef;
  --field:#f7f9fc; --accent:#2f6fed; --accent-ink:#ffffff; --accent-soft:#e8f0ff; --danger:#c93b3b;
  --danger-bg:#fdecec; --danger-line:#f3c4c4; --shadow:0 18px 50px rgba(24,40,80,.16);
}
@media (prefers-color-scheme: dark){
  :root{
    --bg1:#0e131b; --bg2:#0a0e14; --card:#161d28; --ink:#e9eef7; --sub:#9aa7ba; --line:#273244;
    --field:#0f151e; --accent:#5b8ff5; --accent-ink:#081020; --accent-soft:#1b2a45; --danger:#ff9a9a;
    --danger-bg:#3a1c1f; --danger-line:#6a3036; --shadow:0 18px 50px rgba(0,0,0,.5);
  }
}
*{box-sizing:border-box}
html,body{min-height:100%}
body{
  margin:0; min-height:100vh; min-height:100dvh; display:flex; align-items:center; justify-content:center; padding:24px 16px;
  font-family:system-ui,-apple-system,"Apple SD Gothic Neo","Malgun Gothic","Noto Sans KR",sans-serif;
  color:var(--ink); background:radial-gradient(1200px 600px at 15% 0%, var(--bg1), var(--bg2));
  -webkit-text-size-adjust:100%;
}
.card{
  width:100%; max-width:400px; background:var(--card); border:1px solid var(--line); border-radius:22px;
  padding:34px 28px 26px; box-shadow:var(--shadow); text-align:center;
}
.lock-ico{
  width:64px; height:64px; margin:0 auto 14px; border-radius:50%; display:flex; align-items:center;
  justify-content:center; font-size:30px; background:var(--accent-soft);
}
h1{font-size:23px; margin:0 0 6px; letter-spacing:-.02em}
.lead{margin:0 0 18px; color:var(--sub); font-size:14px}
.msg{
  margin:0 0 14px; padding:11px 13px; border-radius:12px; font-size:14px; line-height:1.5;
  color:var(--danger); background:var(--danger-bg); border:1px solid var(--danger-line);
  text-align:left; word-break:keep-all;
}
button{font:inherit; cursor:pointer; -webkit-tap-highlight-color:transparent}
button:disabled{opacity:.6; cursor:default}
.fp{
  width:100%; padding:15px 16px; border-radius:14px; border:0; font-size:17px; font-weight:700;
  background:var(--accent); color:var(--accent-ink); box-shadow:0 6px 16px rgba(47,111,237,.28);
}
.fp:active{transform:translateY(1px)}
.fp-note{margin:8px 0 0; color:var(--sub); font-size:12.5px}
.hint{
  margin:0; padding:12px 14px; border-radius:12px; background:var(--field); border:1px dashed var(--line);
  color:var(--sub); font-size:13.5px; line-height:1.55; word-break:keep-all;
}
.hint b{color:var(--ink)}
.or{display:flex; align-items:center; gap:10px; margin:20px 0 14px; color:var(--sub); font-size:12.5px}
.or::before,.or::after{content:""; flex:1; height:1px; background:var(--line)}
form{margin:0}
.pw-row{display:flex; gap:8px}
/* 입장 비밀번호 칸 — 브라우저 비밀번호 자동완성·저장 제안을 막으려고 type=text 로 두고 글자만 가린다 */
#mh_memo_lock_pw{
  width:100%; min-width:0; padding:14px 14px; font:inherit; font-size:16px; color:var(--ink);
  background:var(--field); border:1px solid var(--line); border-radius:13px; outline:none;
  -webkit-text-security:disc; text-security:disc;
}
#mh_memo_lock_pw:focus{border-color:var(--accent); box-shadow:0 0 0 3px var(--accent-soft)}
.open{
  flex:none; padding:0 22px; border-radius:13px; border:1px solid var(--line); background:var(--card);
  color:var(--ink); font-size:16px; font-weight:700;
}
.open:hover{border-color:var(--accent); color:var(--accent)}
.note{margin:18px 0 0; color:var(--sub); font-size:12.5px}
.err{margin:10px 0 0; color:var(--danger); font-size:13.5px; text-align:left; word-break:keep-all}
/* 지문 등록 기기: 비밀번호 입력 영역은 숨기고, 하단의 작은 [비밀번호로 열기]로만 펼친다 */
#mhml-pwblock{display:block}
#mhml-pwlink{display:none; margin:14px auto 0; padding:6px 10px; border:0; background:none; color:var(--sub); font-size:13px; text-decoration:underline; text-underline-offset:3px}
#mhml-pwlink:hover{color:var(--ink)}
html.mhml-bio #mhml-pwblock{display:none}
html.mhml-bio #mhml-pwlink{display:inline-block}
html.mhml-bio.mhml-pw #mhml-pwblock{display:block}
html.mhml-bio.mhml-pw #mhml-pwlink{display:none}
.sr{position:absolute; width:1px; height:1px; overflow:hidden; clip:rect(0 0 0 0); white-space:nowrap}
@media (max-width:380px){
  .card{padding:28px 20px 22px; border-radius:18px}
  h1{font-size:21px}
}
</style>
</head>
<body>
<main class="card" role="main">
  <div class="lock-ico" aria-hidden="true">🔒</div>
  <h1><?php echo mhml_h($lockTitle); ?></h1>
  <p class="lead">관리자 전용 공간입니다</p>
  <?php if ($message !== ''): ?>
  <div class="msg" role="alert"><?php echo mhml_h($message); ?></div>
  <?php endif; ?>
  <?php if ($noPass): ?>
  <?php if ($credCount > 0): ?>
  <button type="button" id="mhml-fp" class="fp">👆 지문으로 열기</button>
  <p class="fp-note">등록된 기기 <?php echo (int)$credCount; ?>개 · 갤럭시 지문 / Windows Hello</p>
  <div id="mhml-fperr" class="err" role="alert" hidden></div>
  <?php endif; ?>
  <p class="hint" id="mhml-nopass"><b>잠금 비밀번호가 아직 설정되지 않았습니다.</b><br>관리자 애드온 설정(mh_memo_lock)에서 비밀번호를 먼저 설정해 주세요.</p>
  <?php else: ?>
  <?php if ($credCount > 0): ?>
  <button type="button" id="mhml-fp" class="fp">👆 지문으로 열기</button>
  <p class="fp-note">등록된 기기 <?php echo (int)$credCount; ?>개 · 갤럭시 지문 / Windows Hello</p>
  <div id="mhml-fperr" class="err" role="alert" hidden></div>
  <?php else: ?>
  <p class="hint">등록된 지문이 없습니다.<br>잠금 해제 후 상단 바 오른쪽 <b>👆 지문 등록</b>으로 등록하세요.</p>
  <?php endif; ?>
  <div id="mhml-pwblock">
  <div class="or"><span>또는 비밀번호</span></div>
  <form method="post" action="<?php echo mhml_h($action); ?>" autocomplete="off" id="mhml-pwform" novalidate>
    <input type="hidden" name="mh_memo_lock_csrf" value="<?php echo mhml_h($csrf); ?>">
    <input type="hidden" name="mh_memo_lock_return" value="<?php echo mhml_h($return); ?>">
    <div class="pw-row">
      <label class="sr" for="mh_memo_lock_pw">입장 비밀번호</label>
      <input type="text" id="mh_memo_lock_pw" name="mlk_entry_code" placeholder="입장 비밀번호" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" required maxlength="200">
      <button type="submit" class="open" id="mhml-open">열기</button>
    </div>
    <div id="mhml-err" class="err" role="alert" hidden></div>
  </form>
  </div>
  <button type="button" id="mhml-pwlink" class="pw-link">비밀번호로 열기</button>
  <p class="note">30분 미사용 시 자동 잠금 · 게시판 나가면 즉시 다시 잠김</p>
  <script>
  (function(){
    /* 입장 비밀번호 전송 — 폼 안에 type=password 칸이 없으므로 브라우저가 비밀번호를 저장·자동완성하지 않는다.
       전송은 fetch 로 직접 하며, 서버가 검증하는 POST 키(mh_memo_lock_pw)에 값을 넣는다.
       성공: 서버가 302 로 원래 페이지로 보낸다(fetch 가 따라가면 res.redirected=true).
       실패: 서버가 잠금 화면 HTML(401/403/429, .msg 에 안내문)을 돌려준다 → .msg 를 #mhml-err 에 옮겨 보여 준다. */
    var FORM = document.getElementById('mhml-pwform');
    if (!FORM) return;
    var PW = document.getElementById('mh_memo_lock_pw');
    var ERRB = document.getElementById('mhml-err');
    var BTN = document.getElementById('mhml-open');
    var CSRF = FORM.querySelector('input[name="mh_memo_lock_csrf"]');
    var RET = FORM.querySelector('input[name="mh_memo_lock_return"]');
    if (!PW || !BTN) return;
    var busy = false;
    function showErr(msg){ if (ERRB){ ERRB.textContent = msg; ERRB.hidden = false; } }
    function clearErr(){ if (ERRB){ ERRB.textContent = ''; ERRB.hidden = true; } }
    PW.addEventListener('input', clearErr);
    FORM.addEventListener('submit', function(e){
      e.preventDefault();
      if (busy) return;
      clearErr();
      var val = PW.value || '';
      if (val === ''){
        showErr('입장 비밀번호를 입력해 주세요.');
        try { PW.focus(); } catch (x){}
        return;
      }
      var fd = new FormData();
      fd.append('mh_memo_lock_csrf', CSRF ? CSRF.value : '');
      fd.append('mh_memo_lock_return', RET ? RET.value : '');
      fd.append('mh_memo_lock_pw', val);
      busy = true;
      var prev = BTN.textContent;
      BTN.disabled = true; BTN.textContent = '여는 중…';
      function done(){
        busy = false; BTN.disabled = false; BTN.textContent = prev;
      }
      fetch(FORM.getAttribute('action') || '/memo', {
        method: 'POST', credentials: 'same-origin', cache: 'no-store', body: fd
      }).then(function(res){
        if (res.redirected){
          location.replace(res.url || (RET && RET.value) || '/memo');
          return;
        }
        return res.text().then(function(html){
          var doc = null;
          try { doc = new DOMParser().parseFromString(html, 'text/html'); } catch (x){}
          if (doc && !doc.getElementById('mhml-pwform')){
            location.replace((RET && RET.value) || '/memo');
            return;
          }
          var msg = '';
          if (doc){
            var m = doc.querySelector('.msg');
            if (m) msg = (m.textContent || '').replace(/\s+/g, ' ').trim();
            var nc = doc.querySelector('input[name="mh_memo_lock_csrf"]');
            if (nc && CSRF && nc.value) CSRF.value = nc.value;
          }
          if (!msg) msg = '잠금을 열지 못했습니다.' + (res.status ? ' (' + res.status + ')' : '');
          done();
          showErr(msg);
          PW.value = '';
          try { PW.focus(); } catch (x){}
        });
      }).catch(function(){
        done();
        showErr('서버에 연결하지 못했습니다. 잠시 후 다시 시도해 주세요.');
        try { PW.focus(); } catch (x){}
      });
    });
    /* 지문 등록 기기에서는 평소 비밀번호 칸을 숨기고, 하단의 작은 [비밀번호로 열기]를 누를 때만 펼친다 */
    var PWLINK = document.getElementById('mhml-pwlink');
    if (PWLINK){
      PWLINK.addEventListener('click', function(){
        document.documentElement.classList.add('mhml-pw');
        var FP = document.getElementById('mhml-fperr');
        if (FP){ FP.textContent = ''; FP.hidden = true; }
        clearErr();
        try { PW.focus(); } catch (x){}
      });
    }
    /* 지문 등록 기기가 아니면 예전처럼 비밀번호 칸에 바로 입력할 수 있게 포커스한다(지문 등록 기기는 자동 지문 인증을 먼저 띄운다) */
    if (!(window.mhmlHasRegisteredBiometric && window.mhmlHasRegisteredBiometric())){
      try { PW.focus(); } catch (x){}
    }
  })();
  </script>
  <?php endif; ?>
</main>
<?php if ($credCount > 0): ?>
<script>
(function(){
  var BTN = document.getElementById('mhml-fp');
  if (!BTN) return;
  var CSRF = <?php echo mhml_js_json($csrf); ?>;
  var API = <?php echo mhml_js_json($api); ?>;
  var RETURN = <?php echo mhml_js_json($return); ?>;
  var RP = <?php echo mhml_js_json(mhml_rp_id()); ?>;
  var BIO_KEY = <?php echo mhml_js_json('mhml_bio_' . $mid); ?>;
  var ERRB = document.getElementById('mhml-fperr');
  var ROOT = document.documentElement;
  var SUPPORTED = !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.get);
  var busy = false;
  function b64uToBuf(s){
    s = String(s).replace(/-/g,'+').replace(/_/g,'/');
    var pad = s.length % 4; if (pad) s += '===='.slice(pad);
    var bin = atob(s), u = new Uint8Array(bin.length);
    for (var i=0;i<bin.length;i++) u[i] = bin.charCodeAt(i);
    return u.buffer;
  }
  function bufToB64u(buf){
    var b = new Uint8Array(buf), s = '';
    for (var i=0;i<b.length;i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  }
  function post(action, body){
    return fetch(API + '?action=' + encodeURIComponent(action), {
      method:'POST', credentials:'same-origin', cache:'no-store',
      headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},
      body: JSON.stringify(body || {})
    }).then(function(r){ return r.json().catch(function(){ return {ok:false,message:'서버 응답을 읽을 수 없습니다.'}; }); });
  }
  function showErr(msg){ if (ERRB){ ERRB.textContent = msg; ERRB.hidden = false; } }
  function revealPassword(focus){
    ROOT.classList.add('mhml-pw');
    if (ERRB){ ERRB.hidden = true; }
    if (focus){
      var pw = document.getElementById('mh_memo_lock_pw');
      if (pw){ try { pw.focus(); } catch (x){} }
    }
  }
  function startAuth(){
    if (busy) return;
    if (!SUPPORTED){
      if (ROOT.classList.contains('mhml-bio')) revealPassword(true);
      showErr('이 브라우저는 지문·패스키를 지원하지 않습니다. 비밀번호로 열어 주세요.');
      return;
    }
    if (ERRB) ERRB.hidden = true;
    busy = true;
    BTN.disabled = true; var prev = BTN.textContent; BTN.textContent = '👆 지문 확인 중…';
    post('auth_options', {}).then(function(opt){
      if (!opt.ok) throw new Error(opt.message || '지문 인증을 시작할 수 없습니다.');
      var pk = {
        challenge: b64uToBuf(opt.challenge),
        rpId: opt.rpId,
        allowCredentials: (opt.allowCredentials || []).map(function(c){
          return { id: b64uToBuf(c.id), type: c.type || 'public-key', transports: c.transports };
        }),
        userVerification: opt.userVerification || 'required',
        timeout: opt.timeout || 60000
      };
      return navigator.credentials.get({ publicKey: pk });
    }).then(function(cred){
      if (!cred) throw new Error('지문 인증이 취소되었습니다.');
      var usedId = bufToB64u(cred.rawId);
      /* 이 기기에서 지문이 통과했음을 기억해 둔다 → 다음 입장부터 비밀번호 칸 없이 지문 인증을 자동으로 띄운다 */
      try { localStorage.setItem(BIO_KEY, usedId); } catch (x){}
      return post('auth_verify', {
        id: usedId,
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        authenticatorData: bufToB64u(cred.response.authenticatorData),
        signature: bufToB64u(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null
      });
    }).then(function(res){
      if (!res.ok) throw new Error(res.message || '지문 인증에 실패했습니다.');
      location.replace(res.redirect || RETURN);
    }).catch(function(err){
      busy = false; BTN.disabled = false; BTN.textContent = prev;
      var name = err && err.name ? err.name : '';
      if (name === 'NotAllowedError') showErr('취소되었거나 일치하는 지문을 찾지 못했습니다.');
      else if (name === 'SecurityError') showErr('이 주소에서는 지문을 쓸 수 없습니다. https://' + RP + ' 로 접속해 주세요.');
      else showErr((err && err.message) || '지문 인증에 실패했습니다.');
    });
  }
  BTN.addEventListener('click', function(){
    if (ERRB) ERRB.hidden = true;
    startAuth();
  });

  /* 지문 등록 기기(이 브라우저)라면 페이지 로드 즉시 지문 인증을 자동으로 호출한다.
     브라우저 정책으로 자동 팝업이 막히거나 사용자가 취소·실패해도 영구 잠금되지 않도록
     큰 [👆 지문으로 열기] 버튼은 그대로 두고, 하단의 작은 [비밀번호로 열기] 링크로 비번 칸을 펼칠 수 있다. */
  if (window.mhmlHasRegisteredBiometric && window.mhmlHasRegisteredBiometric()){
    if (!SUPPORTED){
      revealPassword(true);
      showErr('이 브라우저는 지문·패스키를 지원하지 않습니다. 비밀번호로 열어 주세요.');
    } else {
      var autoStart = function(){
        if (document.visibilityState === 'hidden'){
          document.addEventListener('visibilitychange', function once(){
            if (document.visibilityState !== 'hidden'){
              document.removeEventListener('visibilitychange', once);
              startAuth();
            }
          });
        } else {
          startAuth();
        }
      };
      setTimeout(autoStart, 120);
    }
  }
})();
</script>
<?php endif; ?>
</body>
</html>
	<?php
	return ob_get_clean();
}

/**
 * 잠금 해제한 관리자에게 대상 게시판 화면 상단 바(다크모드 토글 왼쪽)에 넣는 [잠그기] + [지문 등록] 버튼과 지문 관리 패널
 */
function mhml_overlay($args)
{
	$csrf = isset($args['csrf']) ? (string)$args['csrf'] : '';
	$api = isset($args['api']) ? (string)$args['api'] : '/addons/mh_memo_lock/api.php';
	$creds = isset($args['credentials']) && is_array($args['credentials']) ? $args['credentials'] : array();
	$mid = isset($args['mid']) ? strtolower(trim((string)$args['mid'])) : MHML_DEFAULT_MID;
	if ($mid === '' || !preg_match('/^[a-z0-9_-]+$/', $mid))
	{
		$mid = MHML_DEFAULT_MID;
	}
	$base = '/' . $mid;
	$action = isset($args['action']) ? mhml_safe_return($args['action'], $base) : $base;
	$keepalive = !empty($args['keepalive']);

	ob_start();
	?>
<style id="mhml-style">
/* 기본은 폴백 — 상단 바(mh_viewer .vrs-hd-set)를 못 찾은 화면에서만 오른쪽 위에 고정으로 보인다 */
#mhml-ui{position:fixed; z-index:2147482000; top:calc(12px + env(safe-area-inset-top, 0px)); right:12px; display:flex; gap:8px; align-items:center;
  font-family:system-ui,-apple-system,"Apple SD Gothic Neo","Malgun Gothic","Noto Sans KR",sans-serif;}
#mhml-ui form{margin:0; display:contents}
#mhml-ui button{font:inherit; cursor:pointer; -webkit-tap-highlight-color:transparent; border-radius:999px; border:1px solid rgba(20,30,50,.16);
  background:rgba(255,255,255,.94); color:#1b2230; box-shadow:0 4px 14px rgba(10,20,40,.18); padding:0 14px; height:40px; font-size:13.5px; font-weight:700;
  display:inline-flex; align-items:center; gap:5px; white-space:nowrap; backdrop-filter:blur(6px);}
#mhml-ui button:hover{border-color:#2f6fed; color:#2f6fed}
#mhml-ui button:active{transform:translateY(1px)}
#mhml-ui #mhml-fpbtn[aria-expanded="true"]{background:#2f6fed; color:#fff; border-color:#2f6fed}
#mhml-ui .mhml-ic{line-height:1}
/* 상단 바(mh_viewer .vrs-hd-set) 안에 들어간 모양 — 뷰어 상단 버튼(.vrs-btn)과 같은 높이·테두리·색을 쓰고,
   색은 뷰어 CSS 변수(--vrs-*)를 따르므로 라이트/다크 테마가 저절로 맞는다 */
#mhml-ui.mhml-hd{position:static; top:auto; right:auto; bottom:auto; z-index:auto; display:inline-flex; gap:6px; margin:0}
#mhml-ui.mhml-hd button{height:34px; padding:0 10px; border-radius:9px; border:1px solid var(--vrs-line, rgba(20,30,50,.16));
  background:var(--vrs-surface, #fff); color:var(--vrs-ink-2, #57503f); box-shadow:none; backdrop-filter:none;
  font-size:13px; font-weight:600; gap:5px; transition:background .15s, border-color .15s, color .15s, transform .1s}
#mhml-ui.mhml-hd .mhml-ic{font-size:13px}
#mhml-ui.mhml-hd button:hover{color:var(--vrs-ink, #221f1a); border-color:var(--vrs-ink-3, #8b8375); background:var(--vrs-surface-2, #f6f2e9)}
#mhml-ui.mhml-hd #mhml-fpbtn[aria-expanded="true"]{color:var(--vrs-accent, #b06a34); border-color:var(--vrs-accent, #b06a34); background:var(--vrs-accent-soft, rgba(176,106,52,.10))}
#mhml-ui.mhml-hd button:focus-visible{outline:2px solid var(--vrs-accent, #b06a34); outline-offset:2px}
/* 좁은 화면(<=900px): 아이콘만 보여 준다 — 721~900px 구간은 뷰어 상단 바 폭이 빡빡해 글자 라벨까지 들어가면 넘친다 */
@media (max-width:900px){
  #mhml-ui.mhml-hd{gap:2px}
  #mhml-ui.mhml-hd button{width:30px; padding:0; gap:0; justify-content:center}
  #mhml-ui.mhml-hd .mhml-tx{display:none}
  #mhml-ui.mhml-hd .mhml-ic{font-size:15px}
}
/* 721~780px 글 화면(스크롤·책넘김·글자·전체화면·목록 버튼이 다 있는 상단 바)에서도 한 줄에 들어가게 조금 더 줄인다 */
@media (min-width:721px) and (max-width:780px){
  #mhml-ui.mhml-hd{gap:0; margin-right:-4px}
  #mhml-ui.mhml-hd button{width:28px}
}
@media (max-width:360px){
  #mhml-ui.mhml-hd button{width:28px}
}
#mhml-panel{position:fixed; z-index:2147482001; top:calc(56px + env(safe-area-inset-top, 0px)); right:12px; width:320px; max-width:calc(100vw - 16px); box-sizing:border-box;
  background:#fff; color:#1b2230; border:1px solid rgba(20,30,50,.14); border-radius:16px; box-shadow:0 14px 40px rgba(10,20,40,.28); padding:14px 14px 12px;
  font-family:system-ui,-apple-system,"Apple SD Gothic Neo","Malgun Gothic","Noto Sans KR",sans-serif; font-size:13.5px; text-align:left;}
#mhml-panel[hidden]{display:none}
#mhml-panel .mhml-ph{display:flex; align-items:center; justify-content:space-between; margin:0 0 6px}
#mhml-panel .mhml-pt{font-size:15px; font-weight:800; margin:0}
#mhml-panel .mhml-x{border:0; background:none; font-size:18px; line-height:1; cursor:pointer; color:#5b667a; padding:4px 6px}
#mhml-panel .mhml-desc{margin:0 0 10px; color:#5b667a; font-size:12.5px; line-height:1.5; word-break:keep-all}
#mhml-panel .mhml-row{display:flex; gap:6px; margin:0 0 10px}
#mhml-panel input[type=text]{flex:1; min-width:0; padding:9px 10px; font:inherit; font-size:13.5px; border:1px solid #dfe5ef; border-radius:10px; background:#f7f9fc; color:#1b2230}
#mhml-panel .mhml-reg{flex:none; padding:0 12px; border:0; border-radius:10px; background:#2f6fed; color:#fff; font:inherit; font-weight:700; cursor:pointer}
#mhml-panel .mhml-reg:disabled{opacity:.6}
#mhml-panel ul{list-style:none; margin:0; padding:0; display:flex; flex-direction:column; gap:6px}
#mhml-panel li{display:flex; align-items:center; gap:8px; padding:8px 10px; border:1px solid #e6ebf3; border-radius:10px; background:#fafbfe}
#mhml-panel li .mhml-lb{flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-weight:600}
#mhml-panel li .mhml-dt{flex:none; color:#8a95a8; font-size:11.5px}
#mhml-panel li .mhml-del{flex:none; border:1px solid #f0c9c9; background:#fff5f5; color:#c93b3b; border-radius:8px; padding:3px 8px; font:inherit; font-size:12px; cursor:pointer}
#mhml-panel .mhml-empty{margin:0; padding:10px; border:1px dashed #dfe5ef; border-radius:10px; color:#8a95a8; font-size:12.5px; text-align:center}
#mhml-panel .mhml-foot{display:flex; align-items:center; justify-content:space-between; margin-top:10px; gap:8px}
#mhml-panel .mhml-msg{flex:1; min-width:0; color:#2f6fed; font-size:12.5px; line-height:1.45; word-break:keep-all}
#mhml-panel .mhml-msg.err{color:#c93b3b}
#mhml-panel .mhml-clear{border:0; background:none; color:#c93b3b; font:inherit; font-size:12px; cursor:pointer; text-decoration:underline; padding:0}
/* 폴백(상단 바 밖에 떠 있는 상태)에서만 버튼 색을 바꾼다 — 상단 바 안(.mhml-hd)은 뷰어 변수(--vrs-*)를 따른다 */
body.mhml-dark #mhml-ui:not(.mhml-hd) button, body:is(.mhj-dark,.color_scheme_dark) #mhml-ui:not(.mhml-hd) button{background:rgba(22,29,40,.94); color:#e9eef7; border-color:rgba(140,170,220,.25)}
body.mhml-dark #mhml-ui:not(.mhml-hd) #mhml-fpbtn[aria-expanded="true"], body:is(.mhj-dark,.color_scheme_dark) #mhml-ui:not(.mhml-hd) #mhml-fpbtn[aria-expanded="true"]{background:#5b8ff5; color:#081020; border-color:#5b8ff5}
body.mhml-dark #mhml-panel, body:is(.mhj-dark,.color_scheme_dark) #mhml-panel,
html.vrs-dark #mhml-panel, :root[color-theme='dark'] #mhml-panel{background:#161d28; color:#e9eef7; border-color:#273244}
body.mhml-dark #mhml-panel .mhml-desc, body:is(.mhj-dark,.color_scheme_dark) #mhml-panel .mhml-desc,
html.vrs-dark #mhml-panel .mhml-desc, :root[color-theme='dark'] #mhml-panel .mhml-desc,
body.mhml-dark #mhml-panel .mhml-x, body:is(.mhj-dark,.color_scheme_dark) #mhml-panel .mhml-x,
html.vrs-dark #mhml-panel .mhml-x, :root[color-theme='dark'] #mhml-panel .mhml-x{color:#9aa7ba}
body.mhml-dark #mhml-panel input[type=text], body:is(.mhj-dark,.color_scheme_dark) #mhml-panel input[type=text],
html.vrs-dark #mhml-panel input[type=text], :root[color-theme='dark'] #mhml-panel input[type=text]{background:#0f151e; color:#e9eef7; border-color:#273244}
body.mhml-dark #mhml-panel li, body:is(.mhj-dark,.color_scheme_dark) #mhml-panel li,
html.vrs-dark #mhml-panel li, :root[color-theme='dark'] #mhml-panel li{background:#1b2331; border-color:#2a3548}
body.mhml-dark #mhml-panel li .mhml-del, body:is(.mhj-dark,.color_scheme_dark) #mhml-panel li .mhml-del,
html.vrs-dark #mhml-panel li .mhml-del, :root[color-theme='dark'] #mhml-panel li .mhml-del{background:#3a1c1f; border-color:#6a3036; color:#ff9a9a}
body.mhml-dark #mhml-panel .mhml-empty, body:is(.mhj-dark,.color_scheme_dark) #mhml-panel .mhml-empty,
html.vrs-dark #mhml-panel .mhml-empty, :root[color-theme='dark'] #mhml-panel .mhml-empty{border-color:#273244; color:#8a95a8}
@media (max-width:420px){
  #mhml-ui{right:10px; gap:6px}
  #mhml-ui button{height:38px; padding:0 11px; font-size:13px}
  #mhml-panel{right:10px}
}
</style>
<div id="mhml-ui">
  <form method="post" action="<?php echo mhml_h($action); ?>" id="mhml-lockform">
    <input type="hidden" name="mh_memo_lock_action" value="lock">
    <input type="hidden" name="mh_memo_lock_csrf" value="<?php echo mhml_h($csrf); ?>">
    <button type="submit" id="mhml-lockbtn" title="메모 잠금 화면으로 돌아갑니다" aria-label="메모 잠그기"><span class="mhml-ic" aria-hidden="true">🔒</span><span class="mhml-tx">잠그기</span></button>
  </form>
  <button type="button" id="mhml-fpbtn" aria-expanded="false" aria-controls="mhml-panel" title="지문·패스키 등록" aria-label="지문·패스키 등록"><span class="mhml-ic" aria-hidden="true">👆</span><span class="mhml-tx">지문 등록</span></button>
</div>
<div id="mhml-panel" hidden role="dialog" aria-label="지문·패스키 관리">
  <div class="mhml-ph">
    <p class="mhml-pt">👆 지문·패스키 관리</p>
    <button type="button" class="mhml-x" id="mhml-close" aria-label="닫기">✕</button>
  </div>
  <p class="mhml-desc">이 기기의 지문(갤럭시 지문 · Windows Hello)으로 <?php echo mhml_h($base); ?> 잠금을 열 수 있습니다. 여러 기기를 등록할 수 있습니다.</p>
  <div class="mhml-row">
    <input type="text" id="mhml-label" maxlength="40" placeholder="이 기기 이름 (예: 갤럭시 S21)" aria-label="이 기기 이름">
    <button type="button" class="mhml-reg" id="mhml-reg">이 기기 등록</button>
  </div>
  <ul id="mhml-list"></ul>
  <div class="mhml-foot">
    <div class="mhml-msg" id="mhml-msg" role="status"></div>
    <button type="button" class="mhml-clear" id="mhml-clear">전체 삭제</button>
  </div>
</div>
<script>
(function(){
  var UI = document.getElementById('mhml-ui');
  if (!UI) return;
  var CSRF = <?php echo mhml_js_json($csrf); ?>;
  var API = <?php echo mhml_js_json($api); ?>;
  var CREDS = <?php echo mhml_js_json(array_values($creds)); ?>;
  var MID = <?php echo mhml_js_json($mid); ?>;
  var BIO_KEY = 'mhml_bio_' + MID;
  var KEEPALIVE = <?php echo $keepalive ? 'true' : 'false'; ?>;
  var panel = document.getElementById('mhml-panel');
  var fpBtn = document.getElementById('mhml-fpbtn');
  var listEl = document.getElementById('mhml-list');
  var msgEl = document.getElementById('mhml-msg');
  var regBtn = document.getElementById('mhml-reg');
  var labelEl = document.getElementById('mhml-label');
  var clearBtn = document.getElementById('mhml-clear');

  /* 위치: mh_viewer 상단 바(.vrs-hd-set)에서 다크모드 토글(#vrs-scheme) 바로 왼쪽에 넣는다.
     상단 바를 못 찾은 화면에서는 CSS 기본값(오른쪽 위 고정) 그대로 둔다. */
  function placeInHeader(){
    var darkBtn = document.getElementById('vrs-scheme');
    var set = darkBtn ? darkBtn.parentNode : null;
    if (!set || (' ' + (set.className || '') + ' ').indexOf(' vrs-hd-set ') < 0){
      set = document.querySelector('.vrs-hd-set');
      darkBtn = null;
    }
    if (!set) return false;
    set.insertBefore(UI, darkBtn || set.firstChild);
    UI.className = (UI.className ? UI.className + ' ' : '') + 'mhml-hd';
    return true;
  }
  placeInHeader();

  /* 지문·패스키 패널 위치: 상단 바 버튼 바로 아래. 오른쪽 끝을 지문 버튼 오른쪽에 맞추고 화면 안으로 가둔다 */
  function placePanel(){
    if (panel.hidden) return;
    var vw = document.documentElement.clientWidth || window.innerWidth || 360;
    if (UI.className.indexOf('mhml-hd') >= 0){
      var r = fpBtn.getBoundingClientRect();
      var w = panel.offsetWidth || 320;
      var left = Math.round(r.right - w);
      var maxLeft = vw - w - 8;
      if (left > maxLeft) left = maxLeft;
      if (left < 8) left = 8;
      panel.style.left = left + 'px';
      panel.style.right = 'auto';
      panel.style.top = Math.round(r.bottom + 8) + 'px';
      panel.style.bottom = 'auto';
    } else {
      panel.style.left = 'auto';
      panel.style.right = '12px';
      panel.style.top = 'calc(56px + env(safe-area-inset-top, 0px))';
      panel.style.bottom = 'auto';
    }
  }
  window.addEventListener('resize', placePanel);
  window.addEventListener('scroll', placePanel, true);

  function b64uToBuf(s){
    s = String(s).replace(/-/g,'+').replace(/_/g,'/');
    var pad = s.length % 4; if (pad) s += '===='.slice(pad);
    var bin = atob(s), u = new Uint8Array(bin.length);
    for (var i=0;i<bin.length;i++) u[i] = bin.charCodeAt(i);
    return u.buffer;
  }
  function bufToB64u(buf){
    var b = new Uint8Array(buf), s = '';
    for (var i=0;i<b.length;i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  }
  function post(action, body){
    return fetch(API + '?action=' + encodeURIComponent(action), {
      method:'POST', credentials:'same-origin', cache:'no-store',
      headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},
      body: JSON.stringify(body || {})
    }).then(function(r){ return r.json().catch(function(){ return {ok:false,message:'서버 응답을 읽을 수 없습니다.'}; }); });
  }
  function setMsg(text, isErr){ msgEl.textContent = text || ''; msgEl.className = 'mhml-msg' + (isErr ? ' err' : ''); }
  function fmtDate(ts){
    if (!ts) return '';
    var d = new Date(ts * 1000), p = function(n){ return (n < 10 ? '0' : '') + n; };
    return d.getFullYear() + '.' + p(d.getMonth() + 1) + '.' + p(d.getDate());
  }
  function render(list){
    CREDS = list || [];
    /* 이 브라우저에 저장해 둔 '지문 등록 기기' 표시가 서버 등록 목록에 없으면(다른 곳에서 삭제·전체 삭제) 지운다 */
    try {
      var savedBio = localStorage.getItem(BIO_KEY);
      if (savedBio){
        var stillThere = false;
        for (var bi = 0; bi < CREDS.length; bi++){ if (CREDS[bi] && CREDS[bi].id === savedBio){ stillThere = true; break; } }
        if (!stillThere) localStorage.removeItem(BIO_KEY);
      }
    } catch (x){}
    listEl.innerHTML = '';
    if (!CREDS.length){
      var em = document.createElement('li'); em.className = 'mhml-empty'; em.textContent = '등록된 기기가 없습니다';
      listEl.appendChild(em);
      clearBtn.hidden = true;
      return;
    }
    clearBtn.hidden = false;
    CREDS.forEach(function(c){
      var li = document.createElement('li');
      var lb = document.createElement('span'); lb.className = 'mhml-lb'; lb.textContent = c.label || '기기';
      var dt = document.createElement('span'); dt.className = 'mhml-dt'; dt.textContent = fmtDate(c.created);
      var del = document.createElement('button'); del.type = 'button'; del.className = 'mhml-del'; del.textContent = '삭제';
      del.addEventListener('click', function(){
        if (!confirm('"' + (c.label || '기기') + '" 지문을 삭제할까요?')) return;
        del.disabled = true;
        post('delete', { id: c.id }).then(function(r){
          if (!r.ok) throw new Error(r.message || '삭제하지 못했습니다.');
          render(r.credentials); setMsg(r.message || '삭제했습니다.');
        }).catch(function(e){ del.disabled = false; setMsg((e && e.message) || '삭제하지 못했습니다.', true); });
      });
      li.appendChild(lb); li.appendChild(dt); li.appendChild(del);
      listEl.appendChild(li);
    });
  }
  function openPanel(open){
    panel.hidden = !open;
    fpBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open){ placePanel(); setMsg(''); post('list', {}).then(function(r){ if (r.ok) render(r.credentials); }).catch(function(){}); }
  }
  fpBtn.addEventListener('click', function(){ openPanel(panel.hidden); });
  document.getElementById('mhml-close').addEventListener('click', function(){ openPanel(false); });

  regBtn.addEventListener('click', function(){
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.create){
      setMsg('이 브라우저는 지문·패스키를 지원하지 않습니다.', true); return;
    }
    setMsg('');
    regBtn.disabled = true; var prev = regBtn.textContent; regBtn.textContent = '등록 중…';
    var label = (labelEl.value || '').trim();
    post('reg_options', {}).then(function(opt){
      if (!opt.ok) throw new Error(opt.message || '지문 등록을 시작할 수 없습니다.');
      var pk = {
        challenge: b64uToBuf(opt.challenge),
        rp: opt.rp,
        user: { id: b64uToBuf(opt.user.id), name: opt.user.name, displayName: opt.user.displayName },
        pubKeyCredParams: opt.pubKeyCredParams,
        authenticatorSelection: opt.authenticatorSelection,
        excludeCredentials: (opt.excludeCredentials || []).map(function(c){
          return { id: b64uToBuf(c.id), type: c.type || 'public-key', transports: c.transports };
        }),
        attestation: opt.attestation || 'none',
        timeout: opt.timeout || 60000
      };
      return navigator.credentials.create({ publicKey: pk });
    }).then(function(cred){
      if (!cred) throw new Error('지문 등록이 취소되었습니다.');
      return post('reg_verify', {
        id: bufToB64u(cred.rawId),
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        attestationObject: bufToB64u(cred.response.attestationObject),
        transports: (cred.response.getTransports ? cred.response.getTransports() : []),
        label: label
      });
    }).then(function(r){
      if (!r.ok) throw new Error(r.message || '지문 등록에 실패했습니다.');
      regBtn.disabled = false; regBtn.textContent = prev;
      labelEl.value = '';
      /* 이 기기에 지문을 등록했음을 기억한다 → 다음 잠금 화면부터 비밀번호 칸 없이 지문 인증이 자동으로 뜬다 */
      if (r.credential && r.credential.id){
        try { localStorage.setItem(BIO_KEY, r.credential.id); } catch (x){}
      }
      render(r.credentials); setMsg(r.message || '지문을 등록했습니다.');
    }).catch(function(e){
      regBtn.disabled = false; regBtn.textContent = prev;
      var name = e && e.name ? e.name : '';
      if (name === 'NotAllowedError') setMsg('취소되었거나 이 기기에서 지문을 확인하지 못했습니다. 이미 등록된 기기일 수 있습니다.', true);
      else if (name === 'InvalidStateError') setMsg('이미 이 기기에 등록된 지문입니다. 기존 기기를 삭제한 뒤 다시 등록해 주세요.', true);
      else setMsg((e && e.message) || '지문 등록에 실패했습니다.', true);
    });
  });

  clearBtn.addEventListener('click', function(){
    if (!CREDS.length || !confirm('등록된 지문을 모두 삭제할까요? 비밀번호로만 열 수 있게 됩니다.')) return;
    post('clear', {}).then(function(r){
      if (!r.ok) throw new Error(r.message || '삭제하지 못했습니다.');
      render(r.credentials); setMsg(r.message || '모두 삭제했습니다.');
    }).catch(function(e){ setMsg((e && e.message) || '삭제하지 못했습니다.', true); });
  });

  render(CREDS);

  /* 글쓰기·수정 화면(dispBoardWrite)에서 30분 만료를 막는다 — 10분마다 조용히 ping 으로 세션 연장 */
  if (KEEPALIVE) {
    setInterval(function(){
      post('ping', {}).then(function(r){
        if (r && r.ok === false && r.message) setMsg(r.message, true);
      }).catch(function(){});
    }, 600000);
  }

  /* 브라우저 뒤로가기·앞으로가기(bfcache)로 잠금 풀린 화면이 그대로 다시 뜨지 않게 —
     캐시에서 복원(pageshow·persisted)되는 순간 서버에 다시 물어 잠금 화면을 받는다.
     (다른 페이지로 나간 요청이 서버에서 잠금 해제 세션을 이미 지우므로 다시 불러오면 잠금 화면이 된다) */
  window.addEventListener('pageshow', function(e){
    if (e && e.persisted) {
      window.location.reload();
    }
  });
})();
</script>
	<?php
	return ob_get_clean();
}

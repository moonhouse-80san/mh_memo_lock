<?php
/**
 * 메모 게시판 이중잠금 (mh_memo_lock) — 공용 라이브러리 v1.1.0 (2026-12-28 5회 실패 경고 메일)
 *
 * 위치: ./addons/mh_memo_lock/lib.php
 *
 * 하는 일
 *   - 잠금 대상 게시판(mid) 설정(lock_mids, 쉼표 구분, 기본 memo) 파싱·판정
 *   - 잠금 세션(30분 슬라이딩 · 게시판 mid 귀속)·5회 실패 제한(서버측 data/ratelimit.php, flock, 0600) 헬퍼
 *   - 5회 실패 잠금 발동 시 설정한 메일 주소(alert_email)로 경고 메일 발송(라이믹스 Mail, 실패해도 잠금 흐름 유지)
 *   - 게시판 이탈 시 즉시 재잠금: 같은 게시판 안에서의 이동(목록·본문·글쓰기·AJAX·첨부·이미지)은 유지하고,
 *     잠금 게시판 밖의 일반 HTML 문서(GET document)로 나가는 순간 잠금 해제 세션을 지운다(mhml_clear_unlocked_on_leave).
 *   - WebAuthn(패스키/지문) 등록·인증 검증 — 외부 라이브러리 없이 순수 PHP + openssl
 *     · 자체 CBOR 디코더(mhml_cbor_decode)
 *     · ES256(ECDSA P-256, alg -7) · RS256(RSA, alg -257) 공개키를 SPKI PEM 으로 조립
 *     · attestationObject(none / packed) · clientDataJSON · authenticatorData 검증
 *     · rpId / origin 은 현재 접속 도메인(HTTP_HOST)에서 자동 인식(하드코딩 없음)
 *   - 서버 전용 자격증명 저장(data/credentials.php, PHP 가드 + 0600) — 기존 credentials.json 자동 이관
 *   - 통합검색·문서 목록 필터(document.getDocumentList 트리거), 첨부 다운로드·위젯/통합게시판 HTML 차단 헬퍼
 *
 * 주의
 *   - 입장 비밀번호 평문은 어디에도 저장하지 않는다. lock_hash.php 에는 password_hash() 결과(bcrypt)만 있다.
 */

if (!defined('RX_VERSION') && !defined('__XE__'))
{
	exit;
}

if (!defined('MHML_MODULE_SRL')) define('MHML_MODULE_SRL', 628020);
if (!defined('MHML_MID')) define('MHML_MID', 'memo');
if (!defined('MHML_DEFAULT_MID')) define('MHML_DEFAULT_MID', 'memo');
if (!defined('MHML_LOCK_TTL')) define('MHML_LOCK_TTL', 1800);
if (!defined('MHML_MAX_FAILS')) define('MHML_MAX_FAILS', 5);
if (!defined('MHML_BLOCK_SECONDS')) define('MHML_BLOCK_SECONDS', 600);
if (!defined('MHML_RP_NAME')) define('MHML_RP_NAME', '관리자 게시판');
if (!defined('MHML_CHALLENGE_MAX_AGE')) define('MHML_CHALLENGE_MAX_AGE', 300);
if (!defined('MHML_RATELIMIT_MAX_AGE')) define('MHML_RATELIMIT_MAX_AGE', 86400);

/* -------------------------------------------------------------------------
 * 세션·CSRF·리다이렉트
 * ---------------------------------------------------------------------- */

function mhml_session_start()
{
	if (session_status() === PHP_SESSION_NONE)
	{
		@session_start();
	}
}

function mhml_is_unlocked()
{
	if (!isset($_SESSION) && session_status() === PHP_SESSION_NONE && !headers_sent() && PHP_SAPI !== 'cli')
	{
		@session_start();
	}
	return !empty($_SESSION['mh_memo_lock_until']) && (int)$_SESSION['mh_memo_lock_until'] > time();
}

/**
 * 잠금을 푼 게시판의 mid (세션의 mh_memo_lock_mid). 없으면 ''.
 *  · 잠금 게시판이 둘 이상(lock_mids=memo,secret)일 때 서로 다른 잠금 게시판으로 넘어가면 다시 인증하게 한다.
 */
function mhml_unlocked_mid()
{
	if (!isset($_SESSION) && session_status() === PHP_SESSION_NONE && !headers_sent() && PHP_SAPI !== 'cli')
	{
		@session_start();
	}
	return isset($_SESSION['mh_memo_lock_mid']) && is_string($_SESSION['mh_memo_lock_mid']) ? strtolower(trim($_SESSION['mh_memo_lock_mid'])) : '';
}

/**
 * 잠금 해제 상태이면서 이 게시판($mid)에 대해 푼 것인지.
 *  · 세션에 mid 가 없는 예전 버전 세션은 통과시킨다(그 게시판에 귀속시켜 쓴다).
 */
function mhml_is_unlocked_for($mid)
{
	if (!mhml_is_unlocked())
	{
		return false;
	}
	$cur = mhml_unlocked_mid();
	$mid = strtolower(trim((string)$mid));
	if ($cur === '' || $mid === '')
	{
		return true;
	}
	return $cur === $mid;
}

/**
 * 잠금 해제 세션을 세운다. $mid 를 주면 그 게시판에 귀속시킨다(주지 않으면 기존 귀속 유지).
 */
function mhml_set_unlocked($ttl = MHML_LOCK_TTL, $mid = null)
{
	$_SESSION['mh_memo_lock_until'] = time() + (int)$ttl;
	if ($mid !== null)
	{
		$mid = strtolower(trim((string)$mid));
		if ($mid !== '' && preg_match('/^[a-z0-9_-]+$/', $mid))
		{
			$_SESSION['mh_memo_lock_mid'] = $mid;
		}
	}
	unset($_SESSION['mh_memo_lock_fails'], $_SESSION['mh_memo_lock_block_until']);
	unset($_SESSION['mh_memo_wa_auth_challenge'], $_SESSION['mh_memo_wa_auth_challenge_t']);
	mhml_ratelimit_clear(mhml_ratelimit_key());
}

function mhml_clear_unlocked()
{
	unset($_SESSION['mh_memo_lock_until']);
	unset($_SESSION['mh_memo_lock_mid']);
	unset($_SESSION['mh_memo_lock_return_mid']);
	unset($_SESSION['mh_memo_wa_auth_challenge'], $_SESSION['mh_memo_wa_auth_challenge_t']);
	unset($_SESSION['mh_memo_wa_reg_challenge'], $_SESSION['mh_memo_wa_reg_challenge_t']);
}

function mhml_csrf_token()
{
	if (empty($_SESSION['mh_memo_lock_csrf']) || !is_string($_SESSION['mh_memo_lock_csrf']))
	{
		$_SESSION['mh_memo_lock_csrf'] = bin2hex(random_bytes(32));
	}
	return $_SESSION['mh_memo_lock_csrf'];
}

function mhml_csrf_valid($token)
{
	if (empty($_SESSION['mh_memo_lock_csrf']) || !is_string($_SESSION['mh_memo_lock_csrf']))
	{
		return false;
	}
	if (!is_string($token) || $token === '')
	{
		return false;
	}
	return hash_equals($_SESSION['mh_memo_lock_csrf'], $token);
}

/**
 * 오픈 리다이렉트 방지 — 반드시 '/' 로 시작하는 내부 경로만 허용한다.
 * $default 를 주지 않으면 현재 설정의 첫 번째 잠금 대상 게시판 경로('/<mid>', 기본 '/memo')를 쓴다.
 */
function mhml_safe_return($uri, $default = '')
{
	if (!is_string($default) || $default === '' || $default[0] !== '/')
	{
		$default = mhml_base_path();
	}
	$uri = (string)$uri;
	if ($uri === '' || $uri[0] !== '/')
	{
		return $default;
	}
	if (strlen($uri) > 2000)
	{
		return $default;
	}
	if (substr($uri, 0, 2) === '//')
	{
		return $default;
	}
	if (preg_match('/[\x00-\x1f\x7f\\\\]/', $uri))
	{
		return $default;
	}
	return $uri;
}

/* -------------------------------------------------------------------------
 * 게시판 이탈 시 즉시 재잠금 (잠금 게시판 밖의 일반 HTML 문서 이동 판정)
 *   · 같은 잠금 게시판 안에서의 이동(목록·본문·글쓰기·검색·페이지·정렬·AJAX·API·keepalive·첨부·이미지)은
 *     문서 이동이 아니거나 잠금 대상 게시판 요청이라 잠금 해제를 그대로 유지한다.
 *   · 잠금 게시판 밖의 일반 HTML 페이지(GET document)로 나가는 순간 잠금 해제 세션을 지운다.
 *     → 다시 들어오면 30분 타이머와 무관하게 즉시 잠금 화면(재인증)이 뜬다.
 * ---------------------------------------------------------------------- */

/**
 * 이 요청이 '다른 페이지로의 일반 HTML 문서 이동'(탑레벨 GET 과정)인지 판정한다.
 *  · AJAX(XHR/fetch) · 이미지 · 첨부 다운로드 · POST · 프리패치(prefetch/prerender) 는 문서 이동이 아니다.
 *  · 브라우저가 보내는 Sec-Fetch-Dest/Mode 로 가른다:
 *      - 일반 링크 클릭·주소창 이동: Sec-Fetch-Dest: document + Sec-Fetch-Mode: navigate
 *      - 도구·스크립트가 일으킨 탑레벨 이동: Sec-Fetch-Dest: empty + Sec-Fetch-Mode: navigate
 *      - fetch/XHR: Sec-Fetch-Mode 가 cors/same-origin/no-cors (navigate 아님) → 제외
 *  · 그 헤더가 없는 구형 브라우저에서는 Accept 에 text/html 이 있는지로 가른다.
 */
function mhml_is_document_navigation_request()
{
	$method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string)$_SERVER['REQUEST_METHOD']) : 'GET';
	if ($method !== 'GET')
	{
		return false;
	}
	/* AJAX(XMLHttpRequest)는 문서 이동이 아니다 */
	if (!empty($_SERVER['HTTP_X_REQUESTED_WITH']) && strtolower((string)$_SERVER['HTTP_X_REQUESTED_WITH']) === 'xmlhttprequest')
	{
		return false;
	}
	/* Fetch Metadata — 탑레벨 문서 이동(document + navigate, 또는 빈 dest 라도 mode 가 navigate)만 */
	$sf_dest = isset($_SERVER['HTTP_SEC_FETCH_DEST']) ? strtolower(trim((string)$_SERVER['HTTP_SEC_FETCH_DEST'])) : '';
	$sf_mode = isset($_SERVER['HTTP_SEC_FETCH_MODE']) ? strtolower(trim((string)$_SERVER['HTTP_SEC_FETCH_MODE'])) : '';
	if ($sf_dest !== '')
	{
		if ($sf_dest !== 'document' && !($sf_dest === 'empty' && $sf_mode === 'navigate'))
		{
			return false;
		}
	}
	if ($sf_mode !== '' && $sf_mode !== 'navigate')
	{
		return false;
	}
	/* 프리패치·프리렌더는 떠난 것이 아니다 */
	foreach (array('HTTP_SEC_PURPOSE', 'HTTP_PURPOSE', 'HTTP_X_PURPOSE', 'HTTP_X_MOZ') as $hk)
	{
		if (!empty($_SERVER[$hk]))
		{
			$p = strtolower((string)$_SERVER[$hk]);
			if (strpos($p, 'prefetch') !== false || strpos($p, 'prerender') !== false)
			{
				return false;
			}
		}
	}
	/* 일반 문서 이동은 Accept 에 text/html 을 포함한다 (이미지·JSON·첨부·API 요청 제외) */
	$accept = isset($_SERVER['HTTP_ACCEPT']) ? strtolower((string)$_SERVER['HTTP_ACCEPT']) : '';
	if ($accept === '' || strpos($accept, 'text/html') === false)
	{
		return false;
	}
	if (class_exists('Context', false))
	{
		$module = strtolower(trim((string)Context::get('module')));
		$act = (string)Context::get('act');
		/* 첨부 다운로드·파일 출력은 게시판을 떠난 것이 아니다 */
		if ($module === 'file' || stripos($act, 'FileDownload') !== false || stripos($act, 'FileOutput') !== false)
		{
			return false;
		}
		/* 화면 표시(disp*)가 아닌 동작(proc* 등)은 문서 이동이 아니다 */
		if ($act !== '' && stripos($act, 'disp') !== 0)
		{
			return false;
		}
	}
	return true;
}

/**
 * 잠금 해제 세션이 있는 최고관리자가 잠금 게시판이 아닌 일반 HTML 페이지로 나가면
 * 잠금 해제 세션을 즉시 지운다 (30분 타이머와 무관 — 다시 들어오면 바로 재인증).
 *  · 게스트·비관리자에게는 세션을 새로 시작하지 않는다.
 *
 * @return bool 이번 요청에서 잠금 해제 세션을 지웠으면 true
 */
function mhml_clear_unlocked_on_leave()
{
	if (!class_exists('Context', false))
	{
		return false;
	}
	/* 잠금 해제 세션은 최고관리자만 만든다 */
	if (!mhml_is_admin_logged_in(Context::get('logged_info')))
	{
		return false;
	}
	if (!mhml_is_document_navigation_request())
	{
		return false;
	}
	mhml_session_start();
	if (empty($_SESSION['mh_memo_lock_until']) && empty($_SESSION['mh_memo_lock_mid']))
	{
		return false;
	}
	mhml_clear_unlocked();
	return true;
}

/**
 * 잠금 화면의 '돌아갈 주소'에서 게시판 mid 추출 (WebAuthn 인증 후 해제 세션을 그 게시판에 귀속시킬 때 쓴다)
 *
 * @param string $uri
 * @return string
 */
function mhml_mid_from_return_uri($uri)
{
	$uri = (string)$uri;
	if ($uri === '')
	{
		return '';
	}
	$query = parse_url($uri, PHP_URL_QUERY);
	if (is_string($query) && $query !== '')
	{
		$q = array();
		parse_str($query, $q);
		if (isset($q['mid']))
		{
			$mid = strtolower(trim((string)$q['mid']));
			if ($mid !== '' && preg_match('/^[a-z0-9_-]+$/', $mid))
			{
				return $mid;
			}
		}
	}
	$path = parse_url($uri, PHP_URL_PATH);
	if (is_string($path) && $path !== '')
	{
		$segs = explode('/', trim($path, '/'));
		$first = isset($segs[0]) ? strtolower(trim($segs[0])) : '';
		if ($first !== '' && $first !== 'index.php' && preg_match('/^[a-z0-9_-]+$/', $first))
		{
			return $first;
		}
	}
	return '';
}

/* -------------------------------------------------------------------------
 * 서버측 실패 제한 — data/ratelimit.php (PHP 가드 + JSON, 0600, flock)
 *   · 세션("쿠키")을 지우거나 새로 접속해도 (member_srl | IP) 키로 5회 실패 횟수·잠금 해제 시각이 유지된다.
 *   · 성공하면 해당 키의 기록을 지운다.
 * ---------------------------------------------------------------------- */

function mhml_ratelimit_file()
{
	return __DIR__ . '/data/ratelimit.php';
}

function mhml_client_ip()
{
	if (defined('RX_CLIENT_IP') && RX_CLIENT_IP)
	{
		return (string)RX_CLIENT_IP;
	}
	if (!empty($_SERVER['REMOTE_ADDR']))
	{
		return (string)$_SERVER['REMOTE_ADDR'];
	}
	return '0.0.0.0';
}

function mhml_current_member_srl()
{
	if (class_exists('Context', false))
	{
		try
		{
			$logged = Context::get('logged_info');
			if (is_object($logged) && !empty($logged->member_srl))
			{
				return (int)$logged->member_srl;
			}
		}
		catch (Throwable $e)
		{
		}
	}
	return 0;
}

function mhml_ratelimit_key($member_srl = null, $ip = null)
{
	if ($member_srl === null)
	{
		$member_srl = mhml_current_member_srl();
	}
	if ($ip === null)
	{
		$ip = mhml_client_ip();
	}
	return (int)$member_srl . '|' . (string)$ip;
}

function mhml_ratelimit_prune(&$entries, $now = null)
{
	if ($now === null)
	{
		$now = time();
	}
	foreach ($entries as $k => $e)
	{
		if (!is_array($e))
		{
			unset($entries[$k]);
			continue;
		}
		$block = isset($e['block_until']) ? (int)$e['block_until'] : 0;
		$updated = isset($e['updated']) ? (int)$e['updated'] : 0;
		if ($block <= $now && ($updated <= 0 || ($now - $updated) > MHML_RATELIMIT_MAX_AGE))
		{
			unset($entries[$k]);
		}
	}
}

function mhml_ratelimit_status($key)
{
	$data = mhml_json_read_file(mhml_ratelimit_file());
	$entry = isset($data['entries'][$key]) && is_array($data['entries'][$key]) ? $data['entries'][$key] : array();
	$now = time();
	$block = isset($entry['block_until']) ? (int)$entry['block_until'] : 0;
	$fails = isset($entry['fails']) ? (int)$entry['fails'] : 0;
	if ($block > 0 && $block <= $now)
	{
		$block = 0;
		$fails = 0;
	}
	if ($block > $now)
	{
		return array('fails' => 0, 'block_until' => $block, 'remaining' => max(1, $block - $now));
	}
	return array('fails' => max(0, $fails), 'block_until' => 0, 'remaining' => 0);
}

function mhml_ratelimit_record_fail($key)
{
	$now = time();
	$result = array('blocked' => false, 'fails' => 0, 'remaining' => 0);
	$file = mhml_ratelimit_file();
	$res = mhml_json_update_file($file, function (&$data) use ($key, $now) {
		if (!isset($data['version']))
		{
			$data['version'] = 1;
		}
		if (!isset($data['entries']) || !is_array($data['entries']))
		{
			$data['entries'] = array();
		}
		$e = isset($data['entries'][$key]) && is_array($data['entries'][$key]) ? $data['entries'][$key] : array('fails' => 0, 'block_until' => 0, 'updated' => $now);
		if (!empty($e['block_until']) && (int)$e['block_until'] <= $now)
		{
			$e['fails'] = 0;
			$e['block_until'] = 0;
		}
		if (!empty($e['block_until']) && (int)$e['block_until'] > $now)
		{
			// 이미 잠겨 있는 상태 — 남은 시간 유지
			return array('blocked' => true, 'fails' => 0, 'remaining' => max(1, (int)$e['block_until'] - $now));
		}
		$e['fails'] = isset($e['fails']) ? (int)$e['fails'] + 1 : 1;
		$e['updated'] = $now;
		$blocked = false;
		if ($e['fails'] >= MHML_MAX_FAILS)
		{
			$e['fails'] = 0;
			$e['block_until'] = $now + MHML_BLOCK_SECONDS;
			$blocked = true;
		}
		$data['entries'][$key] = $e;
		mhml_ratelimit_prune($data['entries'], $now);
		return array('blocked' => $blocked, 'fails' => (int)$e['fails'], 'remaining' => max(0, ((int)$e['block_until']) - $now));
	});
	return is_array($res) ? $res : $result;
}

function mhml_ratelimit_clear($key)
{
	$file = mhml_ratelimit_file();
	if (!is_file($file))
	{
		return true;
	}
	$res = mhml_json_update_file($file, function (&$data) use ($key) {
		if (isset($data['entries']) && is_array($data['entries']))
		{
			unset($data['entries'][$key]);
		}
		if (!isset($data['version']))
		{
			$data['version'] = 1;
		}
		if (!isset($data['entries']) || !is_array($data['entries']))
		{
			$data['entries'] = array();
		}
		return true;
	});
	return $res !== null;
}

function mhml_is_locked_out()
{
	if (!empty($_SESSION['mh_memo_lock_block_until']) && (int)$_SESSION['mh_memo_lock_block_until'] > time())
	{
		return true;
	}
	$st = mhml_ratelimit_status(mhml_ratelimit_key());
	return !empty($st['block_until']) && (int)$st['block_until'] > time();
}

function mhml_lockout_remaining()
{
	$remain = 0;
	if (!empty($_SESSION['mh_memo_lock_block_until']))
	{
		$remain = max($remain, (int)$_SESSION['mh_memo_lock_block_until'] - time());
	}
	$st = mhml_ratelimit_status(mhml_ratelimit_key());
	if (!empty($st['remaining']))
	{
		$remain = max($remain, (int)$st['remaining']);
	}
	return $remain > 0 ? $remain : 0;
}

function mhml_wait_text($seconds)
{
	$seconds = max(1, (int)$seconds);
	if ($seconds >= 60)
	{
		return (string)(int)ceil($seconds / 60) . '분';
	}
	return $seconds . '초';
}

function mhml_record_fail()
{
	$fails = isset($_SESSION['mh_memo_lock_fails']) ? (int)$_SESSION['mh_memo_lock_fails'] : 0;
	$fails++;
	$blocked = false;
	if ($fails >= MHML_MAX_FAILS)
	{
		$_SESSION['mh_memo_lock_block_until'] = time() + MHML_BLOCK_SECONDS;
		$_SESSION['mh_memo_lock_fails'] = 0;
		$blocked = true;
	}
	else
	{
		$_SESSION['mh_memo_lock_fails'] = $fails;
	}
	$rl = mhml_ratelimit_record_fail(mhml_ratelimit_key());
	if (!empty($rl['blocked']))
	{
		$blocked = true;
		$until = time() + max(1, (int)$rl['remaining']);
		$_SESSION['mh_memo_lock_block_until'] = max(isset($_SESSION['mh_memo_lock_block_until']) ? (int)$_SESSION['mh_memo_lock_block_until'] : 0, $until);
		$_SESSION['mh_memo_lock_fails'] = 0;
	}
	return $blocked;
}

/* -------------------------------------------------------------------------
 * 5회 실패 경고 메일 — 애드온 설정 alert_email (비워 두면 발송 안 함)
 *   · 비밀번호 5회 연속 오류로 잠금이 발동되는 시점에 경고 메일 1통을 보낸다.
 *   · 메일에는 발생 시각(KST)·접속 IP·대상 게시판·User-Agent 요약만 담고, 입력한 비밀번호는 절대 담지 않는다.
 *   · 메일 발송이 실패해도 잠금/응답 흐름은 절대 깨지지 않게 try/catch 로 감싼다.
 * ---------------------------------------------------------------------- */

/**
 * 경고 알림 메일 주소(alert_email) — 형식이 올바른 주소가 아니면 ''.
 *
 * @param object|array|null $addon_info
 * @return string
 */
function mhml_get_alert_email($addon_info = null)
{
	$cfg = mhml_addon_config($addon_info);
	$raw = '';
	if (is_object($cfg) && isset($cfg->alert_email))
	{
		$raw = (string)$cfg->alert_email;
	}
	elseif (is_array($cfg) && isset($cfg['alert_email']))
	{
		$raw = (string)$cfg['alert_email'];
	}
	$raw = trim($raw);
	if ($raw === '' || strlen($raw) > 254)
	{
		return '';
	}
	if (!filter_var($raw, FILTER_VALIDATE_EMAIL))
	{
		return '';
	}
	return $raw;
}

/**
 * 경고 메일 제목에 쓸 사이트 이름 — Context 사이트 제목 → mail.default_name → HTTP_HOST → 'Rhymix'.
 *
 * @return string
 */
function mhml_alert_site_title()
{
	$title = '';
	try
	{
		if (class_exists('Context', false))
		{
			$t = Context::getSiteTitle();
			if (is_string($t) && trim($t) !== '')
			{
				$title = trim($t);
			}
		}
	}
	catch (Throwable $e)
	{
	}
	if ($title === '')
	{
		try
		{
			if (function_exists('config'))
			{
				$t = config('mail.default_name');
				if (is_string($t) && trim($t) !== '')
				{
					$title = trim($t);
				}
			}
		}
		catch (Throwable $e)
		{
		}
	}
	if ($title === '' && !empty($_SERVER['HTTP_HOST']))
	{
		$title = (string)$_SERVER['HTTP_HOST'];
	}
	return $title !== '' ? $title : 'Rhymix';
}

/**
 * 비밀번호 5회 실패로 잠금이 발동했을 때 경고 메일을 보낸다.
 *  · alert_email 이 비어 있거나 형식이 틀리면 보내지 않는다(false).
 *  · 어떤 이유로든 예외가 나도 false 만 돌려주고 호출 흐름을 깨지 않는다.
 *
 * @param string $mid 대상 게시판 mid
 * @param object|array|null $addon_info
 * @return bool 실제로 발송 요청이 성공했으면 true
 */
function mhml_send_lockout_alert_mail($mid = '', $addon_info = null)
{
	$email = mhml_get_alert_email($addon_info);
	if ($email === '')
	{
		return false;
	}
	try
	{
		if (!class_exists('\\Rhymix\\Framework\\Mail'))
		{
			return false;
		}
		$site_title = mhml_alert_site_title();
		$mid = strtolower(trim((string)$mid));
		if ($mid === '' && !empty($_SESSION['mh_memo_lock_return_mid']) && is_string($_SESSION['mh_memo_lock_return_mid']))
		{
			$mid = strtolower(trim($_SESSION['mh_memo_lock_return_mid']));
		}
		if ($mid === '' || !preg_match('/^[a-z0-9_-]+$/', $mid))
		{
			$mids = mhml_get_lock_mids($addon_info);
			$mid = isset($mids[0]) ? $mids[0] : MHML_DEFAULT_MID;
		}
		$board_title = '';
		try
		{
			$board_title = (string)mhml_module_title_by_mid($mid);
		}
		catch (Throwable $e)
		{
			$board_title = '';
		}
		$board_label = '/' . $mid . ($board_title !== '' ? ' (' . $board_title . ')' : '');
		$ip = mhml_client_ip();
		$ua = isset($_SERVER['HTTP_USER_AGENT']) ? (string)$_SERVER['HTTP_USER_AGENT'] : '';
		if (function_exists('mb_substr'))
		{
			$ua = mb_substr($ua, 0, 200, 'UTF-8');
		}
		else
		{
			$ua = substr($ua, 0, 200);
		}
		$when = date('Y-m-d H:i:s') . ' (' . date('T') . ')';
		$minutes = max(1, (int)ceil(MHML_BLOCK_SECONDS / 60));
		$esc = function ($s) { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); };
		$subject = '[' . $site_title . '] 게시판 잠금 비밀번호 ' . MHML_MAX_FAILS . '회 오류 경고';
		$body = '<div style="font-family:Arial,\'Malgun Gothic\',sans-serif;font-size:14px;line-height:1.6;color:#222">'
			. '<h2 style="margin:0 0 12px;font-size:18px">게시판 잠금 비밀번호 ' . MHML_MAX_FAILS . '회 오류 경고</h2>'
			. '<p>잠금 게시판의 입장 비밀번호를 ' . MHML_MAX_FAILS . '회 연속 틀려 ' . $minutes . '분 동안 잠금이 걸렸습니다.</p>'
			. '<table cellpadding="6" cellspacing="0" style="border-collapse:collapse;border:1px solid #ccc;min-width:360px">'
			. '<tr><th align="left" style="border:1px solid #ccc;background:#f5f5f5">발생 시각</th><td style="border:1px solid #ccc">' . $esc($when) . '</td></tr>'
			. '<tr><th align="left" style="border:1px solid #ccc;background:#f5f5f5">접속 IP</th><td style="border:1px solid #ccc">' . $esc($ip) . '</td></tr>'
			. '<tr><th align="left" style="border:1px solid #ccc;background:#f5f5f5">대상 게시판</th><td style="border:1px solid #ccc">' . $esc($board_label) . '</td></tr>'
			. '<tr><th align="left" style="border:1px solid #ccc;background:#f5f5f5">브라우저</th><td style="border:1px solid #ccc">' . $esc($ua !== '' ? $ua : '(없음)') . '</td></tr>'
			. '</table>'
			. '<p style="color:#666">' . $minutes . '분 뒤에 다시 시도할 수 있습니다. 입력한 비밀번호는 이 메일에 담지 않습니다.</p>'
			. '</div>';
		$mail = new \Rhymix\Framework\Mail();
		$from = function_exists('config') ? config('mail.default_from') : '';
		$from_name = function_exists('config') ? config('mail.default_name') : '';
		if (is_string($from) && $from !== '')
		{
			$mail->setFrom($from, is_string($from_name) && $from_name !== '' ? $from_name : null);
		}
		$mail->addTo($email);
		$mail->setSubject($subject);
		$mail->setBody($body, 'text/html');
		return (bool)$mail->send(true);
	}
	catch (Throwable $e)
	{
		return false;
	}
}

/* -------------------------------------------------------------------------
 * PHP 가드 JSON 파일 공용 헬퍼 — <?php exit; ?> 헤더 + JSON (nginx 에서도 직접 열람 차단)
 * ---------------------------------------------------------------------- */

function mhml_guard_header()
{
	return "<?php exit; ?>\n";
}

function mhml_guard_strip($raw)
{
	if (!is_string($raw))
	{
		return '';
	}
	if (substr($raw, 0, 3) === "\xEF\xBB\xBF")
	{
		$raw = substr($raw, 3);
	}
	$trimmed = ltrim($raw);
	if (substr($trimmed, 0, 5) === '<?php')
	{
		$pos = strpos($trimmed, "\n");
		return $pos === false ? '' : substr($trimmed, $pos + 1);
	}
	return $raw;
}

function mhml_guard_encode($json)
{
	return mhml_guard_header() . $json;
}

function mhml_json_read_file($file)
{
	if (!is_string($file) || !is_file($file))
	{
		return array();
	}
	$raw = @file_get_contents($file);
	$json = mhml_guard_strip(is_string($raw) ? $raw : '');
	if (trim($json) === '')
	{
		return array();
	}
	$data = @json_decode($json, true);
	return is_array($data) ? $data : array();
}

/**
 * PHP 가드 JSON 파일 쓰기(flock, 0600).
 */
function mhml_json_write_file($file, $data)
{
	$json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
	if (!is_string($json))
	{
		return false;
	}
	$payload = mhml_guard_encode($json);
	$updated = mhml_json_update_file($file, function (&$d) use ($json) {
		$d = json_decode($json, true);
		if (!is_array($d))
		{
			$d = array();
		}
		return true;
	});
	return $updated === true && is_file($file);
}

/**
 * PHP 가드 JSON 파일을 flock LOCK_EX 로 읽어 콜백으로 수정한다.
 * 콜백: function (&$data) { ... } — 반환값이 이 함수의 반환값이 된다.
 */
function mhml_json_update_file($file, $callback)
{
	$dir = dirname($file);
	if (!is_dir($dir))
	{
		@mkdir($dir, 0755, true);
	}
	$fh = @fopen($file, 'c+');
	if (!$fh)
	{
		return null;
	}
	@chmod($file, 0600);
	$result = null;
	$written = false;
	if (@flock($fh, LOCK_EX))
	{
		$raw = stream_get_contents($fh);
		$json = mhml_guard_strip(is_string($raw) ? $raw : '');
		$data = trim($json) === '' ? array() : @json_decode($json, true);
		if (!is_array($data))
		{
			$data = array();
		}
		if (is_callable($callback))
		{
			$result = $callback($data);
		}
		if (is_array($data))
		{
			$out = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
			if (is_string($out))
			{
				$payload = mhml_guard_encode($out);
				ftruncate($fh, 0);
				rewind($fh);
				$n = fwrite($fh, $payload);
				fflush($fh);
				$written = ($n === strlen($payload));
			}
		}
		@flock($fh, LOCK_UN);
	}
	fclose($fh);
	if ($written)
	{
		@chmod($file, 0600);
	}
	return $result;
}

/* -------------------------------------------------------------------------
 * 입장 비밀번호 해시 (lock_hash.php — bcrypt 해시 문자열만 있음)
 * ---------------------------------------------------------------------- */

function mhml_lock_hash_file()
{
	return __DIR__ . '/lock_hash.php';
}

/**
 * lock_hash.php 원문에서 `return '...';` 해시 문자열을 뽑아낸다(실행 없이).
 */
function mhml_parse_lock_hash_raw($raw)
{
	if (!is_string($raw))
	{
		return '';
	}
	if (preg_match('/return\s+([\'"])(\$2[^\'"]+|\$argon2[^\'"]+)\1\s*;/', $raw, $m))
	{
		return $m[2];
	}
	return '';
}

function mhml_get_lock_hash()
{
	$file = mhml_lock_hash_file();
	if (!is_file($file))
	{
		return '';
	}
	$raw = @file_get_contents($file);
	if (!is_string($raw) || $raw === '')
	{
		return '';
	}
	$hash = '';
	try
	{
		if (defined('__XE__'))
		{
			$hash = include $file;
		}
	}
	catch (Throwable $e)
	{
		$hash = '';
	}
	if (!is_string($hash) || $hash === '')
	{
		$hash = mhml_parse_lock_hash_raw($raw);
	}
	if (!is_string($hash) || $hash === '')
	{
		return '';
	}
	$hash = trim($hash);
	if (strlen($hash) < 20 || $hash[0] !== '$')
	{
		return '';
	}
	return $hash;
}

function mhml_lock_hash_exists()
{
	return mhml_get_lock_hash() !== '';
}

function mhml_setup_flash($type, $text)
{
	mhml_session_start();
	$_SESSION['mhml_setup_flash'] = array('type' => (string)$type, 'text' => (string)$text);
}

function mhml_take_setup_flash()
{
	mhml_session_start();
	if (empty($_SESSION['mhml_setup_flash']) || !is_array($_SESSION['mhml_setup_flash']))
	{
		return null;
	}
	$f = $_SESSION['mhml_setup_flash'];
	unset($_SESSION['mhml_setup_flash']);
	return array('type' => isset($f['type']) ? (string)$f['type'] : 'info', 'text' => isset($f['text']) ? (string)$f['text'] : '');
}

/**
 * 새 잠금 비밀번호를 bcrypt 해시로 lock_hash.php 에 원자적으로 저장한다.
 *  · 임시 파일에 쓰고(0600) → rename → 저장된 원문에서 해시를 다시 읽어 password_verify 로 검증
 *  · 어느 단계든 실패하면 기존 파일(기존 해시)을 그대로 둔다.
 *  · 평문은 파일·로그·반환값 어디에도 남기지 않는다.
 */
function mhml_set_lock_password($pw)
{
	if (!is_string($pw))
	{
		return false;
	}
	if (strpos($pw, "\0") !== false)
	{
		return false;
	}
	$len = strlen($pw);
	if ($len < 1 || $len > 200)
	{
		return false;
	}
	if (trim($pw) === '')
	{
		return false;
	}
	$hash = @password_hash($pw, PASSWORD_DEFAULT);
	if (!is_string($hash) || strlen($hash) < 20)
	{
		return false;
	}
	$file = mhml_lock_hash_file();
	$old = is_file($file) ? @file_get_contents($file) : null;
	$content = "<?php\n"
		. "/**\n"
		. " * mh_memo_lock — 게시판 입장 비밀번호 해시 (bcrypt, password_hash(PASSWORD_DEFAULT) 결과만 저장)\n"
		. " * 평문 비밀번호는 어디에도 없다. 직접 웹 접근 시 종료하고, 애드온이 include 해서만 쓴다.\n"
		. " */\n"
		. "if (!defined('__XE__')) { exit; }\n"
		. 'return ' . var_export($hash, true) . ";\n";
	$tmp = $file . '.tmp.' . bin2hex(random_bytes(6));
	$fh = @fopen($tmp, 'xb');
	if (!$fh)
	{
		return false;
	}
	@chmod($tmp, 0600);
	$written = @fwrite($fh, $content);
	@fflush($fh);
	@fclose($fh);
	if ($written !== strlen($content))
	{
		@unlink($tmp);
		return false;
	}
	@chmod($tmp, 0600);
	if (!@rename($tmp, $file))
	{
		@unlink($tmp);
		return false;
	}
	@chmod($file, 0600);
	clearstatcache(true, $file);
	if (function_exists('opcache_invalidate'))
	{
		@opcache_invalidate($file, true);
	}
	$saved = mhml_parse_lock_hash_raw(@file_get_contents($file));
	if ($saved === '' || !@password_verify($pw, $saved))
	{
		// 검증 실패 → 롤백(기존 파일 보존)
		if (is_string($old))
		{
			$tmp2 = $file . '.tmp.' . bin2hex(random_bytes(6));
			if (@file_put_contents($tmp2, $old) !== false)
			{
				@chmod($tmp2, 0600);
				@rename($tmp2, $file);
				@chmod($file, 0600);
				clearstatcache(true, $file);
				if (function_exists('opcache_invalidate'))
				{
					@opcache_invalidate($file, true);
				}
			}
		}
		else
		{
			@unlink($file);
		}
		return false;
	}
	return true;
}

/**
 * 관리자 애드온 설정 화면(procAddonAdminSetupAddon, addon_name=mh_memo_lock) 저장 시
 * new_lock_password 가 들어오면 bcrypt 해시를 lock_hash.php 에 기록하고
 * 요청 변수에서 평문을 즉시 지워 코어(및 addons/addons_site extra_vars)로 넘어가지 않게 한다.
 *
 * @return bool 이 요청을 처리했으면 true
 */
function mhml_process_password_setup()
{
	if (!class_exists('Context', false))
	{
		return false;
	}
	if ((string)Context::get('module') !== 'admin' || (string)Context::get('act') !== 'procAddonAdminSetupAddon')
	{
		return false;
	}
	if ((string)Context::get('addon_name') !== 'mh_memo_lock')
	{
		return false;
	}
	$logged = Context::get('logged_info');
	if (!mhml_is_admin_logged_in($logged))
	{
		return false;
	}
	mhml_session_start();
	$pw = '';
	if (isset($_POST['new_lock_password']) && is_string($_POST['new_lock_password']))
	{
		$pw = $_POST['new_lock_password'];
	}
	elseif (isset($_REQUEST['new_lock_password']) && is_string($_REQUEST['new_lock_password']))
	{
		$pw = $_REQUEST['new_lock_password'];
	}
	$csrf = isset($_POST['mhml_pw_csrf']) && is_string($_POST['mhml_pw_csrf']) ? $_POST['mhml_pw_csrf'] : '';
	/* 평문은 어떤 경로로도 코어/DB 로 넘어가지 않게 요청 변수와 Context 요청 인자에서 즉시 지운다 */
	unset($_POST['new_lock_password'], $_GET['new_lock_password'], $_REQUEST['new_lock_password']);
	unset($_POST['mhml_pw_csrf'], $_REQUEST['mhml_pw_csrf']);
	Context::set('new_lock_password', '');
	Context::set('mhml_pw_csrf', '');
	if (!is_string($pw) || $pw === '')
	{
		return false; // 비워 두면 기존 비밀번호 유지
	}
	if (!mhml_csrf_valid($csrf))
	{
		mhml_setup_flash('error', '요청을 확인할 수 없습니다. 설정 화면을 새로고침한 뒤 다시 시도해 주세요.');
		return true;
	}
	$len = strlen($pw);
	if ($len < 1 || $len > 200 || trim($pw) === '' || strpos($pw, "\0") !== false)
	{
		mhml_setup_flash('error', '비밀번호는 공백만으로는 안 되며 200바이트 이하여야 합니다.');
		return true;
	}
	if (!mhml_set_lock_password($pw))
	{
		mhml_setup_flash('error', '잠금 비밀번호를 저장하지 못했습니다. data 폴더 권한과 lock_hash.php 를 확인해 주세요.');
		return true;
	}
	$parts = explode('|', mhml_ratelimit_key(), 2);
	if (isset($parts[0]) && (int)$parts[0] > 0)
	{
		mhml_ratelimit_clear(mhml_ratelimit_key());
	}
	mhml_setup_flash('success', '잠금 비밀번호를 저장했습니다. 입력한 비밀번호 평문은 저장되지 않았습니다.');
	return true;
}

/**
 * 방어용: addons_site / addons 의 extra_vars 에 new_lock_password 평문이 남아 있으면 비운다.
 */
function mhml_scrub_password_from_db()
{
	try
	{
		if (!class_exists('DB'))
		{
			return false;
		}
		$oDB = DB::getInstance();
		$site_srl = 0;
		if (class_exists('Context', false))
		{
			$smi = Context::get('site_module_info');
			if (is_object($smi) && isset($smi->site_srl))
			{
				$site_srl = (int)$smi->site_srl;
			}
		}
		$res = $oDB->query('SELECT extra_vars FROM addons_site WHERE addon = ? AND site_srl = ?', array('mh_memo_lock', $site_srl));
		if ($res)
		{
			while ($row = $res->fetch())
			{
				$ev = @unserialize(isset($row->extra_vars) ? $row->extra_vars : '');
				if (is_object($ev) && property_exists($ev, 'new_lock_password'))
				{
					$ev->new_lock_password = '';
					$oDB->query('UPDATE addons_site SET extra_vars = ? WHERE addon = ? AND site_srl = ?', array(serialize($ev), 'mh_memo_lock', $site_srl));
				}
			}
		}
		$res = $oDB->query('SELECT extra_vars FROM addons WHERE addon = ?', array('mh_memo_lock'));
		if ($res)
		{
			while ($row = $res->fetch())
			{
				$ev = @unserialize(isset($row->extra_vars) ? $row->extra_vars : '');
				if (is_object($ev) && property_exists($ev, 'new_lock_password'))
				{
					$ev->new_lock_password = '';
					$oDB->query('UPDATE addons SET extra_vars = ? WHERE addon = ?', array(serialize($ev), 'mh_memo_lock'));
				}
			}
		}
		return true;
	}
	catch (Throwable $e)
	{
		return false;
	}
}

/* -------------------------------------------------------------------------
 * base64url · CBOR · DER 헬퍼
 * ---------------------------------------------------------------------- */

function mhml_b64url_encode($bin)
{
	return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function mhml_b64url_decode($s)
{
	if (!is_string($s))
	{
		return false;
	}
	$s = trim($s);
	if ($s === '')
	{
		return '';
	}
	if (!preg_match('/^[A-Za-z0-9\-_+\/]+={0,2}$/', $s))
	{
		return false;
	}
	$s = strtr($s, '-_', '+/');
	$pad = strlen($s) % 4;
	if ($pad === 1)
	{
		return false;
	}
	if ($pad)
	{
		$s .= str_repeat('=', 4 - $pad);
	}
	$out = base64_decode($s, true);
	return $out === false ? false : $out;
}

class MhmlCborException extends Exception
{
}

function mhml_cbor_read_uint($data, &$pos, $ai)
{
	$len = strlen($data);
	if ($ai < 24)
	{
		return $ai;
	}
	if ($ai === 24)
	{
		if ($pos + 1 > $len) throw new MhmlCborException('cbor: eof');
		return ord($data[$pos++]);
	}
	if ($ai === 25)
	{
		if ($pos + 2 > $len) throw new MhmlCborException('cbor: eof');
		$v = unpack('n', substr($data, $pos, 2));
		$pos += 2;
		return $v[1];
	}
	if ($ai === 26)
	{
		if ($pos + 4 > $len) throw new MhmlCborException('cbor: eof');
		$v = unpack('N', substr($data, $pos, 4));
		$pos += 4;
		return $v[1];
	}
	if ($ai === 27)
	{
		if ($pos + 8 > $len) throw new MhmlCborException('cbor: eof');
		$hi = unpack('N', substr($data, $pos, 4));
		$lo = unpack('N', substr($data, $pos + 4, 4));
		$pos += 8;
		return $hi[1] * 4294967296.0 + $lo[1];
	}
	throw new MhmlCborException('cbor: invalid additional info');
}

/**
 * CBOR 한 항목을 읽는다(자체 디코더, ~120줄).
 * 지원: uint/negint, byte/text string(정·부정 길이), array/map(정·부정 길이), tag, simple/float.
 */
function mhml_cbor_decode($data, &$pos = 0, $depth = 0)
{
	if ($depth > 16)
	{
		throw new MhmlCborException('cbor: too deep');
	}
	$len = strlen($data);
	if ($pos >= $len)
	{
		throw new MhmlCborException('cbor: unexpected end');
	}
	$b = ord($data[$pos++]);
	$major = $b >> 5;
	$ai = $b & 0x1f;

	if ($ai === 31)
	{
		if ($major === 2 || $major === 3)
		{
			$out = '';
			while (true)
			{
				if ($pos >= $len) throw new MhmlCborException('cbor: eof');
				if (ord($data[$pos]) === 0xff) { $pos++; break; }
				$chunk = mhml_cbor_decode($data, $pos, $depth + 1);
				if (!is_string($chunk)) throw new MhmlCborException('cbor: bad chunk');
				$out .= $chunk;
			}
			return $out;
		}
		if ($major === 4)
		{
			$arr = array();
			while (true)
			{
				if ($pos >= $len) throw new MhmlCborException('cbor: eof');
				if (ord($data[$pos]) === 0xff) { $pos++; break; }
				$arr[] = mhml_cbor_decode($data, $pos, $depth + 1);
			}
			return $arr;
		}
		if ($major === 5)
		{
			$map = array();
			while (true)
			{
				if ($pos >= $len) throw new MhmlCborException('cbor: eof');
				if (ord($data[$pos]) === 0xff) { $pos++; break; }
				$k = mhml_cbor_decode($data, $pos, $depth + 1);
				if (!is_int($k) && !is_string($k)) throw new MhmlCborException('cbor: bad map key');
				$v = mhml_cbor_decode($data, $pos, $depth + 1);
				$map[$k] = $v;
			}
			return $map;
		}
		throw new MhmlCborException('cbor: invalid indefinite item');
	}

	$val = mhml_cbor_read_uint($data, $pos, $ai);
	switch ($major)
	{
		case 0:
			return $val;
		case 1:
			return -1 - $val;
		case 2:
		case 3:
			$n = (int)$val;
			if ($n < 0 || $pos + $n > $len) throw new MhmlCborException('cbor: string length');
			$s = substr($data, $pos, $n);
			$pos += $n;
			return $s;
		case 4:
			$n = (int)$val;
			if ($n < 0 || $n > 4096) throw new MhmlCborException('cbor: array length');
			$arr = array();
			for ($i = 0; $i < $n; $i++)
			{
				$arr[] = mhml_cbor_decode($data, $pos, $depth + 1);
			}
			return $arr;
		case 5:
			$n = (int)$val;
			if ($n < 0 || $n > 1024) throw new MhmlCborException('cbor: map length');
			$map = array();
			for ($i = 0; $i < $n; $i++)
			{
				$k = mhml_cbor_decode($data, $pos, $depth + 1);
				if (is_int($k) || (is_string($k) && strlen($k) <= 64))
				{
					$v = mhml_cbor_decode($data, $pos, $depth + 1);
					$map[$k] = $v;
				}
				else
				{
					// 복합 키는 건너뛴다
					mhml_cbor_decode($data, $pos, $depth + 1);
				}
			}
			return $map;
		case 6:
			return mhml_cbor_decode($data, $pos, $depth + 1);
		case 7:
			if ($ai === 20) return false;
			if ($ai === 21) return true;
			if ($ai === 22 || $ai === 23) return null;
			if ($ai === 25)
			{
				if ($pos + 2 > $len) throw new MhmlCborException('cbor: eof');
				$v = unpack('n', substr($data, $pos, 2));
				$pos += 2;
				return mhml_half_to_float($v[1]);
			}
			if ($ai === 26)
			{
				if ($pos + 4 > $len) throw new MhmlCborException('cbor: eof');
				$v = unpack('G', substr($data, $pos, 4));
				$pos += 4;
				return $v[1];
			}
			if ($ai === 27)
			{
				if ($pos + 8 > $len) throw new MhmlCborException('cbor: eof');
				$v = unpack('E', substr($data, $pos, 8));
				$pos += 8;
				return $v[1];
			}
			return null;
	}
	throw new MhmlCborException('cbor: invalid major type');
}

function mhml_half_to_float($h)
{
	$sign = ($h & 0x8000) ? -1 : 1;
	$exp = ($h >> 10) & 0x1f;
	$frac = $h & 0x3ff;
	if ($exp === 0)
	{
		return $sign * pow(2, -14) * ($frac / 1024);
	}
	if ($exp === 31)
	{
		return $frac ? NAN : $sign * INF;
	}
	return $sign * pow(2, $exp - 15) * (1 + $frac / 1024);
}

function mhml_der_len($len)
{
	if ($len < 0x80)
	{
		return chr($len);
	}
	$b = '';
	while ($len > 0)
	{
		$b = chr($len & 0xff) . $b;
		$len >>= 8;
	}
	return chr(0x80 | strlen($b)) . $b;
}

function mhml_der_tlv($tag, $content)
{
	return chr($tag) . mhml_der_len(strlen($content)) . $content;
}

function mhml_ecdsa_raw_to_der($raw)
{
	if (strlen($raw) !== 64)
	{
		return '';
	}
	$r = ltrim(substr($raw, 0, 32), "\x00");
	$s = ltrim(substr($raw, 32, 32), "\x00");
	if ($r === '') $r = "\x00";
	if ($s === '') $s = "\x00";
	if (ord($r[0]) & 0x80) $r = "\x00" . $r;
	if (ord($s[0]) & 0x80) $s = "\x00" . $s;
	$seq = mhml_der_tlv(0x02, $r) . mhml_der_tlv(0x02, $s);
	return mhml_der_tlv(0x30, $seq);
}

/* -------------------------------------------------------------------------
 * WebAuthn — COSE 공개키 → SPKI PEM, 서명 검증
 * ---------------------------------------------------------------------- */

/**
 * 저장된 자격증명(alg/kty/x/y/n/e)으로 SPKI PEM 공개키를 만든다.
 */
function mhml_wa_pubkey_pem($cred)
{
	$kty = isset($cred['kty']) ? (int)$cred['kty'] : 0;
	if ($kty === 2)
	{
		// EC2 P-256
		if (empty($cred['x']) || empty($cred['y']))
		{
			return '';
		}
		$x = mhml_b64url_decode((string)$cred['x']);
		$y = mhml_b64url_decode((string)$cred['y']);
		if ($x === false || $y === false || strlen($x) !== 32 || strlen($y) !== 32)
		{
			return '';
		}
		// AlgorithmIdentifier: id-ecPublicKey(1.2.840.10045.2.1) + prime256v1(1.2.840.10045.3.1.7)
		$alg = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
		$bit = mhml_der_tlv(0x03, "\x00\x04" . $x . $y);
		$spki = mhml_der_tlv(0x30, $alg . $bit);
	}
	elseif ($kty === 3)
	{
		// RSA
		$n = mhml_b64url_decode(isset($cred['n']) ? (string)$cred['n'] : '');
		$e = mhml_b64url_decode(isset($cred['e']) ? (string)$cred['e'] : '');
		if ($n === false || $e === false)
		{
			return '';
		}
		$n = ltrim($n, "\x00");
		$e = ltrim($e, "\x00");
		if ($n === '' || $e === '' || strlen($n) > 1024)
		{
			return '';
		}
		if (ord($n[0]) & 0x80) $n = "\x00" . $n;
		if (ord($e[0]) & 0x80) $e = "\x00" . $e;
		$rsa = mhml_der_tlv(0x30, mhml_der_tlv(0x02, $n) . mhml_der_tlv(0x02, $e));
		// AlgorithmIdentifier: rsaEncryption(1.2.840.113549.1.1.1) + NULL
		$alg = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
		$bit = mhml_der_tlv(0x03, "\x00" . $rsa);
		$spki = mhml_der_tlv(0x30, $alg . $bit);
	}
	else
	{
		return '';
	}
	return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
}

/**
 * 공개키로 서명 검증. ES256(-7, ECDSA P-256 + SHA-256, DER/raw 64B 모두 허용), RS256(-257).
 */
function mhml_wa_verify_signature($cred, $data, $sig)
{
	if (!is_string($sig) || $sig === '')
	{
		return false;
	}
	$pem = mhml_wa_pubkey_pem($cred);
	if ($pem === '')
	{
		return false;
	}
	$alg = isset($cred['alg']) ? (int)$cred['alg'] : 0;
	if ($alg === -7)
	{
		// WebAuthn 규격상 DER 이지만, raw(r||s 64바이트) 서명도 받아 준다.
		$ok = @openssl_verify($data, $sig, $pem, OPENSSL_ALGO_SHA256);
		if ($ok === 1)
		{
			return true;
		}
		if (strlen($sig) === 64)
		{
			$der = mhml_ecdsa_raw_to_der($sig);
			if ($der !== '')
			{
				$ok = @openssl_verify($data, $der, $pem, OPENSSL_ALGO_SHA256);
				if ($ok === 1)
				{
					return true;
				}
			}
		}
		return false;
	}
	if ($alg === -257)
	{
		$ok = @openssl_verify($data, $sig, $pem, OPENSSL_ALGO_SHA256);
		return $ok === 1;
	}
	return false;
}

/**
 * attestationObject 안의 authData 파싱 (등록).
 */
function mhml_wa_parse_authdata($authData)
{
	if (!is_string($authData) || strlen($authData) < 37)
	{
		return null;
	}
	$out = array(
		'rpIdHash' => substr($authData, 0, 32),
		'flags' => ord($authData[32]),
		'signCount' => unpack('N', substr($authData, 33, 4))[1],
		'aaguid' => '',
		'credId' => '',
		'coseKeyBytes' => '',
	);
	return $out;
}

/**
 * COSE_Key(CBOR) → 공개키 필드(alg/kty/x/y/n/e).
 */
function mhml_wa_parse_cose_key($map)
{
	if (!is_array($map) || !isset($map[1]) || !isset($map[3]))
	{
		return null;
	}
	$kty = (int)$map[1];
	$alg = (int)$map[3];
	if (!in_array($alg, array(-7, -257), true))
	{
		return null;
	}
	if ($kty === 2)
	{
		// EC2
		if ($alg !== -7 || !isset($map[-1]) || (int)$map[-1] !== 1 || !isset($map[-2]) || !isset($map[-3]))
		{
			return null;
		}
		$x = $map[-2];
		$y = $map[-3];
		if (!is_string($x) || !is_string($y) || strlen($x) !== 32 || strlen($y) !== 32)
		{
			return null;
		}
		return array('alg' => -7, 'kty' => 2, 'crv' => 1, 'x' => mhml_b64url_encode($x), 'y' => mhml_b64url_encode($y));
	}
	if ($kty === 3)
	{
		// RSA
		if ($alg !== -257 || !isset($map[-1]) || !isset($map[-2]))
		{
			return null;
		}
		$n = $map[-1];
		$e = $map[-2];
		if (!is_string($n) || !is_string($e) || $n === '' || $e === '' || strlen($n) > 1024 || strlen($e) > 16)
		{
			return null;
		}
		return array('alg' => -257, 'kty' => 3, 'n' => mhml_b64url_encode($n), 'e' => mhml_b64url_encode($e));
	}
	return null;
}

/* -------------------------------------------------------------------------
 * 도메인(WebAuthn rpId / origin) 자동 인식 — 하드코딩 없음
 *   · HTTP_HOST 를 소문자로 정리하고 포트를 떼어낸 뒤 www. 를 제거해 rpId 로 쓴다.
 *   · moonhouse.co.kr / www.moonhouse.co.kr → 둘 다 rpId=moonhouse.co.kr (기존 등록 기기 호환)
 *   · clubmen.co.kr → rpId=clubmen.co.kr
 * ---------------------------------------------------------------------- */

function mhml_strip_www($host)
{
	$host = strtolower(trim((string)$host));
	if (strpos($host, 'www.') === 0)
	{
		$host = substr($host, 4);
	}
	return $host;
}

/**
 * @param string|null $http_host  테스트·명시용. null 이면 현재 요청의 HTTP_HOST/SERVER_NAME
 * @return array {host:string (www 포함), rp:string (www 제거), port:string}
 */
function mhml_host_parts($http_host = null)
{
	if ($http_host === null)
	{
		if (!empty($_SERVER['HTTP_HOST']))
		{
			$raw = (string)$_SERVER['HTTP_HOST'];
		}
		elseif (!empty($_SERVER['SERVER_NAME']))
		{
			$raw = (string)$_SERVER['SERVER_NAME'];
		}
		else
		{
			$raw = '';
		}
	}
	else
	{
		$raw = (string)$http_host;
	}
	$raw = strtolower(trim($raw));
	$raw = preg_replace('#^[a-z][a-z0-9+.-]*://#', '', $raw);
	$raw = preg_replace('#/.*$#', '', $raw);
	if ($raw === '' || $raw[0] === '[')
	{
		return array('host' => '', 'rp' => '', 'port' => '');
	}
	$port = '';
	if (preg_match('/^([^:]+):(\d+)$/', $raw, $m))
	{
		$raw = $m[1];
		$port = $m[2];
	}
	$raw = rtrim($raw, '.');
	if ($raw === '' || strlen($raw) > 253 || strpos($raw, '..') !== false || !preg_match('/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/', $raw))
	{
		return array('host' => '', 'rp' => '', 'port' => '');
	}
	return array('host' => $raw, 'rp' => mhml_strip_www($raw), 'port' => $port);
}

function mhml_rp_id($http_host = null)
{
	$p = mhml_host_parts($http_host);
	return $p['rp'];
}

function mhml_rp_name()
{
	if (class_exists('Context', false))
	{
		try
		{
			$info = Context::get('site_module_info');
			if (is_object($info) && !empty($info->browser_title))
			{
				return (string)$info->browser_title;
			}
		}
		catch (Throwable $e)
		{
		}
		try
		{
			$info = Context::get('site_info');
			if (is_object($info) && !empty($info->browser_title))
			{
				return (string)$info->browser_title;
			}
		}
		catch (Throwable $e)
		{
		}
	}
	return MHML_RP_NAME;
}

function mhml_request_scheme()
{
	if (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']))
	{
		$p = strtolower(trim(explode(',', (string)$_SERVER['HTTP_X_FORWARDED_PROTO'])[0]));
		if ($p === 'https' || $p === 'http')
		{
			return $p;
		}
	}
	if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off')
	{
		return 'https';
	}
	if (!empty($_SERVER['REQUEST_SCHEME']))
	{
		return strtolower((string)$_SERVER['REQUEST_SCHEME']);
	}
	if (!empty($_SERVER['SERVER_PORT']))
	{
		$port = (int)$_SERVER['SERVER_PORT'];
		return $port === 80 ? 'http' : 'https';
	}
	return 'https';
}

function mhml_wa_origin_allowed($origin, $http_host = null)
{
	if (!is_string($origin) || $origin === '')
	{
		return false;
	}
	$u = @parse_url($origin);
	if (!is_array($u) || empty($u['scheme']) || empty($u['host']))
	{
		return false;
	}
	$scheme = strtolower($u['scheme']);
	if ($scheme !== 'https' && $scheme !== 'http')
	{
		return false;
	}
	$p = mhml_host_parts($http_host);
	if ($p['rp'] === '')
	{
		return false;
	}
	if ($scheme !== mhml_request_scheme())
	{
		return false;
	}
	if (mhml_strip_www(strtolower($u['host'])) !== $p['rp'])
	{
		return false;
	}
	$reqPort = $p['port'] !== '' ? (int)$p['port'] : (mhml_request_scheme() === 'https' ? 443 : 80);
	$oPort = isset($u['port']) ? (int)$u['port'] : ($scheme === 'https' ? 443 : 80);
	return $oPort === $reqPort;
}

/**
 * clientDataJSON 검증 (등록·인증 공통).
 */
function mhml_wa_verify_client_data($clientDataRaw, $expectedType, $expectedChallenge)
{
	$cdj = json_decode($clientDataRaw, true);
	if (!is_array($cdj))
	{
		return 'clientDataJSON을 읽을 수 없습니다.';
	}
	if (!isset($cdj['type']) || $cdj['type'] !== $expectedType)
	{
		return '요청 종류가 올바르지 않습니다.';
	}
	if (!isset($cdj['challenge']) || !is_string($cdj['challenge']) || !hash_equals((string)$expectedChallenge, $cdj['challenge']))
	{
		return 'challenge가 일치하지 않습니다. 잠금 화면을 새로고침한 뒤 다시 시도해 주세요.';
	}
	if (!isset($cdj['origin']) || !mhml_wa_origin_allowed($cdj['origin']))
	{
		return '접속 주소(origin)가 올바르지 않습니다.';
	}
	if (!empty($cdj['crossOrigin']))
	{
		return '다른 출처에서 온 요청은 받지 않습니다.';
	}
	return '';
}

/**
 * 등록(attestationObject) 검증.
 *
 * @param array  $in  {clientDataJSON: b64url, attestationObject: b64url}
 * @param string $expectedChallenge  세션에 저장한 base64url challenge
 * @return array {ok:bool, error:string, credential:?array}
 */
function mhml_wa_verify_registration($in, $expectedChallenge, $rpId = null)
{
	$fail = function ($msg)
	{
		return array('ok' => false, 'error' => $msg, 'credential' => null);
	};
	if (!is_array($in))
	{
		return $fail('요청 형식이 올바르지 않습니다.');
	}
	$clientDataRaw = mhml_b64url_decode(isset($in['clientDataJSON']) ? $in['clientDataJSON'] : '');
	if (!is_string($clientDataRaw) || $clientDataRaw === '')
	{
		return $fail('clientDataJSON이 없습니다.');
	}
	$cdError = mhml_wa_verify_client_data($clientDataRaw, 'webauthn.create', $expectedChallenge);
	if ($cdError !== '')
	{
		return $fail($cdError);
	}
	$attRaw = mhml_b64url_decode(isset($in['attestationObject']) ? $in['attestationObject'] : '');
	if (!is_string($attRaw) || $attRaw === '')
	{
		return $fail('attestationObject가 없습니다.');
	}
	try
	{
		$attPos = 0;
		$att = mhml_cbor_decode($attRaw, $attPos);
	}
	catch (Exception $e)
	{
		return $fail('attestationObject를 해석할 수 없습니다.');
	}
	if (!is_array($att) || !isset($att['authData']) || !is_string($att['authData']))
	{
		return $fail('attestationObject 구조가 올바르지 않습니다.');
	}
	$fmt = isset($att['fmt']) && is_string($att['fmt']) ? $att['fmt'] : '';
	$attStmt = isset($att['attStmt']) && is_array($att['attStmt']) ? $att['attStmt'] : array();
	$authData = $att['authData'];

	$parsed = mhml_wa_parse_authdata($authData);
	if ($parsed === null)
	{
		return $fail('authData가 너무 짧습니다.');
	}
	if ($rpId === null || $rpId === '')
	{
		$rpId = mhml_rp_id();
	}
	if ($rpId === '')
	{
		return $fail('접속 도메인을 확인할 수 없습니다.');
	}
	if (!hash_equals(hash('sha256', $rpId, true), $parsed['rpIdHash']))
	{
		return $fail('rpIdHash가 현재 접속 도메인(' . $rpId . ')과 일치하지 않습니다.');
	}
	$flags = $parsed['flags'];
	if (!($flags & 0x01))
	{
		return $fail('사용자 확인(UP) 표시가 없습니다.');
	}
	if (!($flags & 0x04))
	{
		return $fail('생체확인(UV)이 필요합니다. 지문·화면잠금 확인 후 다시 시도해 주세요.');
	}
	if (!($flags & 0x40))
	{
		return $fail('공개키 정보(AT)가 없습니다. 이미 등록된 기기일 수 있습니다.');
	}
	$pos = 37;
	$aaguid = substr($authData, $pos, 16);
	$pos += 16;
	if (strlen($authData) < $pos + 2)
	{
		return $fail('authData 길이가 짧습니다.');
	}
	$credLenArr = unpack('n', substr($authData, $pos, 2));
	$credLen = $credLenArr[1];
	$pos += 2;
	if ($credLen < 16 || $credLen > 1023 || strlen($authData) < $pos + $credLen)
	{
		return $fail('credentialId 길이가 올바르지 않습니다.');
	}
	$credId = substr($authData, $pos, $credLen);
	$pos += $credLen;
	$coseRaw = substr($authData, $pos);
	if ($coseRaw === '')
	{
		return $fail('공개키(COSE)가 없습니다.');
	}
	try
	{
		$cosePos = 0;
		$coseMap = mhml_cbor_decode($coseRaw, $cosePos);
	}
	catch (Exception $e)
	{
		return $fail('공개키(COSE)를 해석할 수 없습니다.');
	}
	$key = mhml_wa_parse_cose_key($coseMap);
	if ($key === null)
	{
		return $fail('지원하지 않는 공개키입니다(ES256 P-256 · RS256 만 지원).');
	}

	$cred = array_merge($key, array(
		'id' => mhml_b64url_encode($credId),
		'aaguid' => bin2hex($aaguid),
		'signCount' => (int)$parsed['signCount'],
		'publicKeyCbor' => mhml_b64url_encode($coseRaw),
	));

	// attestation 형식 검증: none / packed(자체서명 또는 x5c)
	$attOk = false;
	if ($fmt === 'none')
	{
		$attOk = empty($attStmt);
	}
	elseif ($fmt === 'packed')
	{
		$sig = isset($attStmt['sig']) && is_string($attStmt['sig']) ? $attStmt['sig'] : '';
		$alg = isset($attStmt['alg']) ? (int)$attStmt['alg'] : 0;
		if ($sig !== '' && in_array($alg, array(-7, -257), true))
		{
			$signed = $authData . hash('sha256', $clientDataRaw, true);
			if (!empty($attStmt['x5c']) && is_array($attStmt['x5c']) && isset($attStmt['x5c'][0]) && is_string($attStmt['x5c'][0]))
			{
				// x5c(인증서) — 체인 검증은 하지 않고 인증서 공개키로 서명만 확인한다(등록은 관리자 인증 뒤에만 가능).
				$certPem = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($attStmt['x5c'][0]), 64, "\n") . "-----END CERTIFICATE-----\n";
				$x509 = @openssl_x509_read($certPem);
				$pub = $x509 ? @openssl_pkey_get_public($x509) : false;
				if ($pub)
				{
					$verifySig = $sig;
					if ($alg === -7 && strlen($sig) === 64)
					{
						$verifySig = mhml_ecdsa_raw_to_der($sig);
					}
					$ok = @openssl_verify($signed, $verifySig, $pub, OPENSSL_ALGO_SHA256);
					$attOk = ($ok === 1);
				}
			}
			else
			{
				// 자체서명(self attestation): alg 가 자격증명 키 alg 와 같아야 한다.
				$attOk = ($alg === (int)$cred['alg']) && mhml_wa_verify_signature($cred, $signed, $sig);
			}
		}
	}
	if (!$attOk)
	{
		return $fail('기기 인증(attestation)을 확인할 수 없습니다.');
	}

	$cred['transports'] = array();
	if (isset($in['transports']) && is_array($in['transports']))
	{
		foreach ($in['transports'] as $t)
		{
			if (is_string($t) && preg_match('/^[a-z]{2,20}$/', $t) && !in_array($t, $cred['transports'], true))
			{
				$cred['transports'][] = $t;
			}
		}
	}
	$cred['label'] = '';
	if (isset($in['label']) && is_string($in['label']))
	{
		$label = trim(preg_replace('/[\x00-\x1f\x7f]+/u', ' ', $in['label']));
		if (function_exists('mb_substr'))
		{
			$label = mb_substr($label, 0, 40, 'UTF-8');
		}
		else
		{
			$label = substr($label, 0, 120);
		}
		$cred['label'] = $label;
	}

	return array('ok' => true, 'error' => '', 'credential' => $cred);
}

/**
 * 인증(assertion) 검증.
 *
 * @param array  $in  {id: b64url credentialId, clientDataJSON, authenticatorData, signature: 모두 b64url}
 * @param array  $cred 저장된 자격증명
 * @return array {ok:bool, error:string, signCount:int}
 */
function mhml_wa_verify_assertion($in, $cred, $expectedChallenge, $rpId = null)
{
	$fail = function ($msg)
	{
		return array('ok' => false, 'error' => $msg, 'signCount' => 0);
	};
	if (!is_array($in) || !is_array($cred) || empty($cred['id']))
	{
		return $fail('등록된 지문 정보를 찾을 수 없습니다.');
	}
	$clientDataRaw = mhml_b64url_decode(isset($in['clientDataJSON']) ? $in['clientDataJSON'] : '');
	if (!is_string($clientDataRaw) || $clientDataRaw === '')
	{
		return $fail('clientDataJSON이 없습니다.');
	}
	$cdError = mhml_wa_verify_client_data($clientDataRaw, 'webauthn.get', $expectedChallenge);
	if ($cdError !== '')
	{
		return $fail($cdError);
	}
	$authData = mhml_b64url_decode(isset($in['authenticatorData']) ? $in['authenticatorData'] : '');
	$sig = mhml_b64url_decode(isset($in['signature']) ? $in['signature'] : '');
	if (!is_string($authData) || strlen($authData) < 37 || !is_string($sig) || $sig === '')
	{
		return $fail('인증 데이터가 올바르지 않습니다.');
	}
	if ($rpId === null || $rpId === '')
	{
		$rpId = mhml_rp_id();
	}
	if ($rpId === '')
	{
		return $fail('접속 도메인을 확인할 수 없습니다.');
	}
	if (!hash_equals(hash('sha256', $rpId, true), substr($authData, 0, 32)))
	{
		return $fail('rpIdHash가 현재 접속 도메인(' . $rpId . ')과 일치하지 않습니다.');
	}
	$flags = ord($authData[32]);
	if (!($flags & 0x01))
	{
		return $fail('사용자 확인(UP) 표시가 없습니다.');
	}
	if (!($flags & 0x04))
	{
		return $fail('생체확인(UV)이 필요합니다. 지문·화면잠금 확인 후 다시 시도해 주세요.');
	}
	$signCount = unpack('N', substr($authData, 33, 4))[1];
	$signed = $authData . hash('sha256', $clientDataRaw, true);
	if (!mhml_wa_verify_signature($cred, $signed, $sig))
	{
		return $fail('서명 검증에 실패했습니다.');
	}
	return array('ok' => true, 'error' => '', 'signCount' => (int)$signCount);
}

/* -------------------------------------------------------------------------
 * 자격증명 저장소 — data/credentials.php (PHP 가드 + 0600, nginx/apache 모두 직접 열람 차단)
 *   · v1.0.1 까지의 data/credentials.json 은 읽을 때(또는 mhml_cred_migrate()) 자동으로 무손실 이관한다.
 * ---------------------------------------------------------------------- */

function mhml_cred_file()
{
	return __DIR__ . '/data/credentials.php';
}

function mhml_cred_legacy_file()
{
	return __DIR__ . '/data/credentials.json';
}

function mhml_cred_decode_raw($raw, &$valid = null)
{
	$valid = false;
	$json = mhml_guard_strip(is_string($raw) ? $raw : '');
	if (trim($json) === '')
	{
		return array();
	}
	$data = @json_decode($json, true);
	if (!is_array($data) || !isset($data['credentials']) || !is_array($data['credentials']))
	{
		return array();
	}
	$valid = true;
	$out = array();
	foreach ($data['credentials'] as $c)
	{
		if (is_array($c) && !empty($c['id']) && is_string($c['id']))
		{
			$out[] = $c;
		}
	}
	return $out;
}

function mhml_cred_fingerprint($c)
{
	ksort($c);
	return hash('sha256', json_encode($c, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
}

/**
 * data/credentials.json → data/credentials.php 무손실 이관.
 *  · 쓰기 → 다시 읽어 기기 수와 각 자격증명 내용(지문 해시)이 모두 같은지 검증한 뒤에만 레거시 파일을 지운다.
 *  · 검증에 실패하면 레거시 파일을 그대로 둔다.
 *
 * @return bool
 */
function mhml_cred_migrate()
{
	$php = mhml_cred_file();
	$legacy = mhml_cred_legacy_file();
	if (!is_file($legacy))
	{
		return true;
	}
	$legacyRaw = @file_get_contents($legacy);
	$validLegacy = false;
	$legacyList = mhml_cred_decode_raw($legacyRaw, $validLegacy);
	if (!$validLegacy)
	{
		return false;
	}
	$legacyMap = array();
	foreach ($legacyList as $c)
	{
		$legacyMap[$c['id']] = mhml_cred_fingerprint($c);
	}
	if (is_file($php))
	{
		$curRaw = @file_get_contents($php);
		$validCur = false;
		$curList = mhml_cred_decode_raw($curRaw, $validCur);
		$curMap = array();
		foreach ($curList as $c)
		{
			$curMap[$c['id']] = mhml_cred_fingerprint($c);
		}
		$allPresent = $validCur;
		foreach ($legacyMap as $id => $fp)
		{
			if (!isset($curMap[$id]) || $curMap[$id] !== $fp)
			{
				$allPresent = false;
				break;
			}
		}
		if ($allPresent)
		{
			@unlink($legacy);
			clearstatcache(true, $legacy);
			return true;
		}
		if (!($validCur && !count($curList) && count($legacyList)))
		{
			return false;
		}
	}
	$payload = array('version' => 1, 'updated' => date('c'), 'credentials' => array_values($legacyList));
	if (!mhml_json_write_file($php, $payload))
	{
		return false;
	}
	@chmod($php, 0600);
	clearstatcache(true, $php);
	$validNew = false;
	$newList = mhml_cred_decode_raw(@file_get_contents($php), $validNew);
	if (!$validNew || count($newList) !== count($legacyList))
	{
		return false;
	}
	$newMap = array();
	foreach ($newList as $c)
	{
		$newMap[$c['id']] = mhml_cred_fingerprint($c);
	}
	foreach ($legacyMap as $id => $fp)
	{
		if (!isset($newMap[$id]) || $newMap[$id] !== $fp)
		{
			return false;
		}
	}
	@unlink($legacy);
	clearstatcache(true, $legacy);
	return true;
}

function mhml_cred_load()
{
	$php = mhml_cred_file();
	if (!is_file($php) && is_file(mhml_cred_legacy_file()))
	{
		mhml_cred_migrate();
		clearstatcache(true, $php);
	}
	if (is_file($php))
	{
		return mhml_cred_decode_raw(@file_get_contents($php));
	}
	$legacy = mhml_cred_legacy_file();
	if (is_file($legacy))
	{
		return mhml_cred_decode_raw(@file_get_contents($legacy));
	}
	return array();
}

function mhml_cred_save($list)
{
	$payload = array('version' => 1, 'updated' => date('c'), 'credentials' => array_values($list));
	$ok = mhml_json_write_file(mhml_cred_file(), $payload);
	if ($ok)
	{
		@chmod(mhml_cred_file(), 0600);
	}
	return $ok;
}

function mhml_cred_find($id, $list = null)
{
	if ($list === null)
	{
		$list = mhml_cred_load();
	}
	foreach ($list as $c)
	{
		if (isset($c['id']) && is_string($c['id']) && hash_equals($c['id'], (string)$id))
		{
			return $c;
		}
	}
	return null;
}

function mhml_cred_summary($c)
{
	return array(
		'id' => (string)$c['id'],
		'label' => isset($c['label']) && $c['label'] !== '' ? (string)$c['label'] : '이름 없는 기기',
		'alg' => isset($c['alg']) ? (int)$c['alg'] : 0,
		'created' => isset($c['created']) ? (int)$c['created'] : 0,
		'lastUsed' => isset($c['lastUsed']) ? (int)$c['lastUsed'] : 0,
		'transports' => isset($c['transports']) && is_array($c['transports']) ? array_values($c['transports']) : array(),
	);
}

function mhml_cred_summaries()
{
	$out = array();
	foreach (mhml_cred_load() as $c)
	{
		$out[] = mhml_cred_summary($c);
	}
	return $out;
}

function mhml_cred_add($cred)
{
	$list = mhml_cred_load();
	// 같은 credentialId 가 다시 오면 새것으로 교체한다.
	$out = array();
	foreach ($list as $c)
	{
		if (isset($c['id']) && hash_equals($c['id'], $cred['id']))
		{
			continue;
		}
		$out[] = $c;
	}
	if ($cred['label'] === '')
	{
		$cred['label'] = '등록 기기 ' . (count($out) + 1);
	}
	$cred['created'] = isset($cred['created']) ? (int)$cred['created'] : time();
	$cred['lastUsed'] = isset($cred['lastUsed']) ? (int)$cred['lastUsed'] : 0;
	$out[] = $cred;
	if (!mhml_cred_save($out))
	{
		return false;
	}
	return true;
}

function mhml_cred_delete($id)
{
	$list = mhml_cred_load();
	$out = array();
	$removed = 0;
	foreach ($list as $c)
	{
		if (isset($c['id']) && hash_equals($c['id'], (string)$id))
		{
			$removed++;
			continue;
		}
		$out[] = $c;
	}
	if (!$removed)
	{
		return false;
	}
	return mhml_cred_save($out);
}

function mhml_cred_clear()
{
	return mhml_cred_save(array());
}

function mhml_cred_touch($id, $signCount)
{
	$list = mhml_cred_load();
	$found = false;
	foreach ($list as &$c)
	{
		if (isset($c['id']) && hash_equals($c['id'], (string)$id))
		{
			$c['lastUsed'] = time();
			if ((int)$signCount > 0)
			{
				$c['signCount'] = (int)$signCount;
			}
			$found = true;
			break;
		}
	}
	unset($c);
	if ($found)
	{
		mhml_cred_save($list);
	}
	return $found;
}

/* -------------------------------------------------------------------------
 * 공용: 대상 게시판 판정 · API 주소
 * ---------------------------------------------------------------------- */

function mhml_api_url()
{
	if (class_exists('Context', false))
	{
		try
		{
			return Context::getRequestUri() . 'addons/mh_memo_lock/api.php';
		}
		catch (Exception $e)
		{
		}
	}
	return '/addons/mh_memo_lock/api.php';
}

function mhml_is_admin_logged_in($logged = null)
{
	if ($logged === null && class_exists('Context', false))
	{
		$logged = Context::get('logged_info');
	}
	return is_object($logged) && !empty($logged->member_srl) && isset($logged->is_admin) && $logged->is_admin === 'Y';
}

/* -------------------------------------------------------------------------
 * 잠금 대상 게시판(mid) 설정 — 애드온 설정 lock_mids (쉼표 구분, 기본 memo)
 * ---------------------------------------------------------------------- */

/**
 * lock_mids 설정값을 정리된 mid 목록으로 파싱한다.
 *  - 쉼표(,)로 나누고 앞뒤 공백을 지운다.
 *  - 소문자로 통일하고 [a-z0-9_-]+ 만 허용한다(그 밖의 문자는 버린다).
 *  - 빈 값·중복은 버리고, 남는 값이 없으면 기본값 ['memo'] 를 돌려준다.
 *
 * @param string|array $raw
 * @return array
 */
function mhml_parse_lock_mids($raw)
{
	$parts = is_array($raw) ? $raw : explode(',', (string)$raw);
	$out = array();
	foreach ($parts as $part)
	{
		$mid = strtolower(trim((string)$part));
		if ($mid === '' || !preg_match('/^[a-z0-9_-]+$/', $mid))
		{
			continue;
		}
		if (!in_array($mid, $out, true))
		{
			$out[] = $mid;
		}
	}
	if (!count($out))
	{
		$out = array(MHML_DEFAULT_MID);
	}
	return $out;
}

/**
 * 애드온 설정 전체(extra_vars) — addon.php 에서는 그 scope 의 $addon_info 를 넘긴다.
 * api.php 처럼 애드온 밖에서 부를 때는 AddonModel::getAddonConfig() 로 DB 설정을 읽는다.
 *
 * @param object|array|null $addon_info
 * @return object|null
 */
function mhml_addon_config($addon_info = null)
{
	if ($addon_info !== null)
	{
		return is_object($addon_info) ? $addon_info : (object)$addon_info;
	}
	if (isset($GLOBALS['addon_info']) && (is_object($GLOBALS['addon_info']) || is_array($GLOBALS['addon_info'])))
	{
		$g = $GLOBALS['addon_info'];
		return is_object($g) ? $g : (object)$g;
	}
	try
	{
		if (function_exists('getModel'))
		{
			$oAddon = getModel('addon');
			if (is_object($oAddon) && method_exists($oAddon, 'getAddonConfig'))
			{
				$cfg = $oAddon->getAddonConfig('mh_memo_lock', 'any');
				if (is_object($cfg))
				{
					return $cfg;
				}
			}
		}
	}
	catch (Throwable $e)
	{
	}
	return null;
}

/**
 * 잠금 대상 게시판 mid 목록 (lock_mids 설정, 비어 있으면 ['memo'])
 *
 * @param object|array|null $addon_info
 * @return array
 */
function mhml_get_lock_mids($addon_info = null)
{
	$cfg = mhml_addon_config($addon_info);
	$raw = '';
	if (is_object($cfg) && isset($cfg->lock_mids))
	{
		$raw = $cfg->lock_mids;
	}
	elseif (is_array($cfg) && isset($cfg['lock_mids']))
	{
		$raw = $cfg['lock_mids'];
	}
	return mhml_parse_lock_mids($raw);
}

/**
 * 대상 게시판 경로 — '/<mid>' (mid 가 없으면 설정의 첫 번째 mid, 기본 memo)
 *
 * @param string $mid
 * @return string
 */
function mhml_base_path($mid = '')
{
	$mid = strtolower(trim((string)$mid));
	if ($mid === '' || !preg_match('/^[a-z0-9_-]+$/', $mid))
	{
		$mids = mhml_get_lock_mids();
		$mid = isset($mids[0]) ? $mids[0] : MHML_DEFAULT_MID;
	}
	return '/' . $mid;
}

/**
 * module_srl → 해당 모듈의 mid (없으면 '')
 *
 * @param int $module_srl
 * @return string
 */
function mhml_module_mid_by_srl($module_srl)
{
	static $cache = array();
	$module_srl = (int)$module_srl;
	if ($module_srl <= 0)
	{
		return '';
	}
	if (isset($cache[$module_srl]))
	{
		return $cache[$module_srl];
	}
	$mid = '';
	try
	{
		if (class_exists('ModuleModel'))
		{
			$info = ModuleModel::getModuleInfoByModuleSrl($module_srl);
			if (is_object($info) && !empty($info->mid))
			{
				$mid = strtolower(trim((string)$info->mid));
			}
		}
	}
	catch (Throwable $e)
	{
		$mid = '';
	}
	if ($mid === '' && $module_srl === MHML_MODULE_SRL)
	{
		$mid = MHML_DEFAULT_MID;
	}
	$cache[$module_srl] = $mid;
	return $mid;
}

/**
 * document_srl → 그 문서가 속한 module_srl (없으면 0)
 *
 * @param int $document_srl
 * @return int
 */
function mhml_document_module_srl($document_srl)
{
	$document_srl = (int)$document_srl;
	if ($document_srl <= 0)
	{
		return 0;
	}
	try
	{
		if (class_exists('DocumentModel'))
		{
			$doc = DocumentModel::getDocument($document_srl, false, false, false);
			if (is_object($doc) && method_exists($doc, 'isExists') && $doc->isExists())
			{
				return (int)$doc->get('module_srl');
			}
		}
	}
	catch (Throwable $e)
	{
	}
	return 0;
}

/**
 * 요청의 mid · module_srl · document_srl 이 잠금 대상 게시판에 해당하면 그 게시판의 mid 를,
 * 아니면 '' 를 돌려준다.
 *
 * @param string     $mid
 * @param int        $module_srl
 * @param int        $document_srl
 * @param object|array|null $addon_info
 * @param array|null $mids
 * @return string
 */
function mhml_request_target_mid($mid, $module_srl = 0, $document_srl = 0, $addon_info = null, $mids = null)
{
	if ($mids === null)
	{
		$mids = mhml_get_lock_mids($addon_info);
	}
	$mid = strtolower(trim((string)$mid));
	if ($mid !== '' && in_array($mid, $mids, true))
	{
		return $mid;
	}
	$module_srl = (int)$module_srl;
	if ($module_srl > 0)
	{
		$m = mhml_module_mid_by_srl($module_srl);
		if ($m !== '' && in_array($m, $mids, true))
		{
			return $m;
		}
	}
	$document_srl = (int)$document_srl;
	if ($document_srl > 0)
	{
		$doc_module_srl = mhml_document_module_srl($document_srl);
		if ($doc_module_srl > 0)
		{
			$m = mhml_module_mid_by_srl($doc_module_srl);
			if ($m !== '' && in_array($m, $mids, true))
			{
				return $m;
			}
		}
	}
	return '';
}

/**
 * 지금 요청(Context)이 잠금 대상 게시판이면 그 mid, 아니면 ''.
 *
 * @param object|array|null $addon_info
 * @return string
 */
function mhml_context_target_mid($addon_info = null)
{
	if (!class_exists('Context', false))
	{
		return '';
	}
	$mid = (string)Context::get('mid');
	$module_srl = 0;
	$cmi = Context::get('current_module_info');
	if (is_object($cmi))
	{
		if (!empty($cmi->module_srl))
		{
			$module_srl = (int)$cmi->module_srl;
		}
		if ($mid === '' && !empty($cmi->mid))
		{
			$mid = (string)$cmi->mid;
		}
	}
	$document_srl = (int)Context::get('document_srl');
	return mhml_request_target_mid($mid, $module_srl, $document_srl, $addon_info);
}

/**
 * 게시판 제목(browser_title) — 잠금 화면 제목에 쓴다. 없으면 ''.
 *
 * @param string $mid
 * @return string
 */
function mhml_module_title_by_mid($mid)
{
	$mid = strtolower(trim((string)$mid));
	if ($mid === '' || !class_exists('ModuleModel'))
	{
		return '';
	}
	try
	{
		$info = ModuleModel::getModuleInfoByMid($mid);
		if (is_object($info) && !empty($info->browser_title))
		{
			return (string)$info->browser_title;
		}
	}
	catch (Throwable $e)
	{
	}
	return '';
}

/* -------------------------------------------------------------------------
 * 잠금 게시판의 module_srl / 문서 판정 — 통합검색·첨부 다운로드·위젯 차단 공용
 * ---------------------------------------------------------------------- */

/**
 * 잠금 대상 mid 들의 module_srl 목록 (없으면 기본 memo 의 module_srl)
 *
 * @param object|array|null $addon_info
 * @param array|null $mids
 * @return int[]
 */
function mhml_get_lock_module_srls($addon_info = null, $mids = null)
{
	static $cache = array();
	if ($mids === null)
	{
		$mids = mhml_get_lock_mids($addon_info);
	}
	$ck = implode(',', $mids);
	if (isset($cache[$ck]))
	{
		return $cache[$ck];
	}
	$out = array();
	try
	{
		if (class_exists('DB'))
		{
			$oDB = DB::getInstance();
			if (count($mids))
			{
				$res = $oDB->query('SELECT module_srl FROM modules WHERE mid IN (' . implode(',', array_fill(0, count($mids), '?')) . ')', array_values($mids));
				if ($res)
				{
					foreach ($res->fetchAll() as $row)
					{
						if (!empty($row->module_srl))
						{
							$out[] = (int)$row->module_srl;
						}
					}
				}
			}
		}
	}
	catch (Throwable $e)
	{
	}
	if (!count($out) && in_array(MHML_DEFAULT_MID, $mids, true))
	{
		$out[] = MHML_MODULE_SRL;
	}
	$out = array_values(array_unique($out));
	$cache[$ck] = $out;
	return $out;
}

function mhml_module_srl_is_locked($module_srl, $addon_info = null, $mids = null)
{
	$module_srl = (int)$module_srl;
	if ($module_srl <= 0)
	{
		return false;
	}
	if ($mids === null)
	{
		$mids = mhml_get_lock_mids($addon_info);
	}
	$srls = mhml_get_lock_module_srls($addon_info, $mids);
	if (in_array($module_srl, $srls, true))
	{
		return true;
	}
	$m = mhml_module_mid_by_srl($module_srl);
	return $m !== '' && in_array($m, $mids, true);
}

function mhml_document_srl_is_locked($document_srl, $addon_info = null)
{
	$document_srl = (int)$document_srl;
	if ($document_srl <= 0)
	{
		return false;
	}
	$ms = mhml_document_module_srl($document_srl);
	return $ms > 0 && mhml_module_srl_is_locked($ms, $addon_info);
}

/**
 * 후보 document_srl 들 중 잠금 게시판(module_srl)에 속하는 것만 [srl => srl] 로 돌려준다.
 */
function mhml_locked_document_srls_from($candidates, $addon_info = null)
{
	$out = array();
	$cand = array();
	foreach ((array)$candidates as $s)
	{
		$s = (int)$s;
		if ($s > 0)
		{
			$cand[$s] = $s;
		}
	}
	if (!count($cand))
	{
		return $out;
	}
	$cand = array_values($cand);
	try
	{
		if (!class_exists('DB'))
		{
			return $out;
		}
		$oDB = DB::getInstance();
		foreach (array_chunk($cand, 200) as $chunk)
		{
			$res = $oDB->query('SELECT document_srl, module_srl FROM documents WHERE document_srl IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')', $chunk);
			if ($res)
			{
				foreach ($res->fetchAll() as $row)
				{
					if (mhml_module_srl_is_locked((int)$row->module_srl, $addon_info))
					{
						$out[(int)$row->document_srl] = (int)$row->document_srl;
					}
				}
			}
		}
	}
	catch (Throwable $e)
	{
	}
	return $out;
}

/* -------------------------------------------------------------------------
 * document.getDocumentList 트리거 함수 — 통합검색·문서 목록에서 잠금 게시판 문서 제외
 * ---------------------------------------------------------------------- */

function mhml_filter_document_list_args($obj, $addon_info = null)
{
	if (!is_object($obj) || mhml_is_unlocked())
	{
		return;
	}
	$mids = mhml_get_lock_mids($addon_info);
	$lock_srls = mhml_get_lock_module_srls($addon_info, $mids);
	if (!count($lock_srls))
	{
		return;
	}
	$excl = array();
	if (isset($obj->exclude_module_srl))
	{
		if (is_array($obj->exclude_module_srl))
		{
			$excl = $obj->exclude_module_srl;
		}
		elseif ((string)$obj->exclude_module_srl !== '')
		{
			$excl = explode(',', (string)$obj->exclude_module_srl);
		}
	}
	$clean = array();
	foreach ($excl as $v)
	{
		$v = (int)$v;
		if ($v > 0 || (string)$v === '0')
		{
			$clean[] = $v;
		}
	}
	foreach ($lock_srls as $ls)
	{
		if (!in_array($ls, $clean, true))
		{
			$clean[] = $ls;
		}
	}
	$obj->exclude_module_srl = $clean;
}

function mhml_filter_document_list_output($output, $addon_info = null)
{
	if (!is_object($output) || !isset($output->data) || !is_array($output->data) || mhml_is_unlocked())
	{
		return;
	}
	$mids = mhml_get_lock_mids($addon_info);
	$lock_srls = mhml_get_lock_module_srls($addon_info, $mids);
	if (!count($lock_srls))
	{
		return;
	}
	$kept = array();
	$removed = 0;
	foreach ($output->data as $item)
	{
		$ms = 0;
		if (is_object($item))
		{
			if (method_exists($item, 'get'))
			{
				$ms = (int)$item->get('module_srl');
			}
			elseif (isset($item->module_srl))
			{
				$ms = (int)$item->module_srl;
			}
		}
		elseif (is_array($item) && isset($item['module_srl']))
		{
			$ms = (int)$item['module_srl'];
		}
		if ($ms > 0 && in_array($ms, $lock_srls, true))
		{
			$removed++;
			continue;
		}
		$kept[] = $item;
	}
	if ($removed > 0)
	{
		$output->data = $kept;
		if (isset($output->total_count))
		{
			$output->total_count = max(0, (int)$output->total_count - $removed);
		}
	}
}

function mhml_trigger_register($addon_info = null)
{
	if (!empty($GLOBALS['mhml_triggers_registered']))
	{
		return;
	}
	$GLOBALS['mhml_triggers_registered'] = true;
	if (!isset($GLOBALS['__trigger_functions__']) || !is_array($GLOBALS['__trigger_functions__']))
	{
		$GLOBALS['__trigger_functions__'] = array();
	}
	$GLOBALS['__trigger_functions__']['document.getDocumentList']['before'][] = function ($obj) use ($addon_info) {
		mhml_filter_document_list_args($obj, $addon_info);
	};
	$GLOBALS['__trigger_functions__']['document.getDocumentList']['after'][] = function ($output) use ($addon_info) {
		mhml_filter_document_list_output($output, $addon_info);
	};
}

/* -------------------------------------------------------------------------
 * 첨부파일 다운로드 차단 — file_srl → files.upload_target_srl / module_srl → 문서의 module_srl
 * ---------------------------------------------------------------------- */

/**
 * 첨부파일 행이 속한 잠금 게시판 mid — 잠금 대상이 아니면 ''.
 *
 * @param object|array $file_row
 * @param object|array|null $addon_info
 * @return string
 */
function mhml_file_row_mid($file_row, $addon_info = null)
{
	if (is_object($file_row))
	{
		$row = $file_row;
	}
	elseif (is_array($file_row))
	{
		$row = (object)$file_row;
	}
	else
	{
		return '';
	}
	$mids = mhml_get_lock_mids($addon_info);
	$ms = isset($row->module_srl) ? (int)$row->module_srl : 0;
	if ($ms > 0)
	{
		$m = mhml_module_mid_by_srl($ms);
		if ($m !== '' && in_array($m, $mids, true))
		{
			return $m;
		}
	}
	$target = isset($row->upload_target_srl) ? (int)$row->upload_target_srl : 0;
	if ($target > 0)
	{
		$dms = mhml_document_module_srl($target);
		if ($dms > 0)
		{
			$m = mhml_module_mid_by_srl($dms);
			if ($m !== '' && in_array($m, $mids, true))
			{
				return $m;
			}
		}
		try
		{
			if (class_exists('DB'))
			{
				$oDB = DB::getInstance();
				$res = $oDB->query('SELECT module_srl FROM comments WHERE comment_srl = ?', array($target));
				if ($res)
				{
					$c = $res->fetch();
					if ($c && !empty($c->module_srl))
					{
						$m = mhml_module_mid_by_srl((int)$c->module_srl);
						if ($m !== '' && in_array($m, $mids, true))
						{
							return $m;
						}
					}
				}
			}
		}
		catch (Throwable $e)
		{
		}
	}
	return '';
}

function mhml_file_row_is_locked($file_row, $addon_info = null)
{
	return mhml_file_row_mid($file_row, $addon_info) !== '';
}

/**
 * file_srl → 첨부파일이 속한 잠금 게시판 mid (잠금 대상이 아니면 '')
 *
 * @param int $file_srl
 * @param object|array|null $addon_info
 * @return string
 */
function mhml_file_srl_mid($file_srl, $addon_info = null)
{
	$file_srl = (int)$file_srl;
	if ($file_srl <= 0)
	{
		return '';
	}
	try
	{
		if (!class_exists('DB'))
		{
			return '';
		}
		$oDB = DB::getInstance();
		$res = $oDB->query('SELECT file_srl, module_srl, upload_target_srl FROM files WHERE file_srl = ?', array($file_srl));
		if ($res)
		{
			$row = $res->fetch();
			if ($row)
			{
				return mhml_file_row_mid($row, $addon_info);
			}
		}
	}
	catch (Throwable $e)
	{
	}
	return '';
}

function mhml_file_srl_is_locked($file_srl, $addon_info = null)
{
	$file_srl = (int)$file_srl;
	if ($file_srl <= 0)
	{
		return false;
	}
	try
	{
		if (!class_exists('DB'))
		{
			return false;
		}
		$oDB = DB::getInstance();
		$res = $oDB->query('SELECT file_srl, module_srl, upload_target_srl FROM files WHERE file_srl = ?', array($file_srl));
		if ($res)
		{
			$row = $res->fetch();
			if ($row)
			{
				return mhml_file_row_is_locked($row, $addon_info);
			}
		}
	}
	catch (Throwable $e)
	{
	}
	return false;
}

/**
 * 잠긴 게시판의 첨부 요청이면 403 응답 후 exit. 아니면 false 를 돌려준다.
 */
function mhml_guard_file_download($addon_info = null)
{
	if (!class_exists('Context', false))
	{
		return false;
	}
	$act = (string)Context::get('act');
	$module = (string)Context::get('module');
	$is_act = in_array($act, array('procFileDownload', 'procFileOutput', 'dispFileDownload'), true);
	if (!$is_act && !($module === 'file' && (int)Context::get('file_srl') > 0))
	{
		return false;
	}
	$file_srl = (int)Context::get('file_srl');
	if ($file_srl <= 0 && !empty($_REQUEST['file_srl']))
	{
		$file_srl = (int)$_REQUEST['file_srl'];
	}
	if ($file_srl <= 0 || !mhml_file_srl_is_locked($file_srl, $addon_info))
	{
		return false;
	}
	mhml_session_start();
	$logged = Context::get('logged_info');
	if (mhml_is_admin_logged_in($logged) && mhml_is_unlocked())
	{
		/* 푼 게시판이 이 첨부파일이 속한 게시판과 같을 때만 허용한다 (다른 잠금 게시판이면 다시 잠김) */
		$cur_mid = mhml_unlocked_mid();
		$file_mid = mhml_file_srl_mid($file_srl, $addon_info);
		if ($cur_mid === '' || $file_mid === '' || $cur_mid === $file_mid)
		{
			return false;
		}
	}
	http_response_code(403);
	header('Content-Type: text/plain; charset=UTF-8');
	header('Cache-Control: no-store, no-cache, must-revalidate');
	header('Pragma: no-cache');
	header('X-Robots-Tag: noindex, nofollow');
	header('X-Content-Type-Options: nosniff');
	echo '잠긴 게시판의 첨부파일은 받을 수 없습니다. 잠금을 해제한 뒤 다시 시도해 주세요.';
	exit;
}

/* -------------------------------------------------------------------------
 * 위젯·통합게시판·통합검색 HTML 출력 필터 (before_display_content → $output)
 *   · 잠금 해제 전에는 잠금 대상 게시판 문서로 가는 링크(/<mid>/<srl>, mid=<mid>&document_srl=,
 *     document_srl=<잠금 문서>)와 data-document-srl 이 들어 있는 항목을 HTML 에서 지운다.
 *   · 잠금 해제한 관리자에게는 아무것도 바꾸지 않는다.
 * ---------------------------------------------------------------------- */

function mhml_html_url_is_locked($url, $mids, $locked_srls = array())
{
	$url = trim(html_entity_decode((string)$url, ENT_QUOTES, 'UTF-8'));
	if ($url === '' || $url[0] === '#' || stripos($url, 'javascript:') === 0 || stripos($url, 'mailto:') === 0)
	{
		return false;
	}
	$parts = @parse_url($url);
	if ($parts === false)
	{
		$parts = array();
	}
	$path = isset($parts['path']) ? (string)$parts['path'] : '';
	$query = isset($parts['query']) ? (string)$parts['query'] : '';
	if ($path !== '' && count($mids))
	{
		$mid_re = implode('|', array_map(function ($m) { return preg_quote($m, '#'); }, $mids));
		if (preg_match('#^/(?:' . $mid_re . ')/\d+(?:/|$)#i', rawurldecode($path)))
		{
			return true;
		}
	}
	if ($query !== '')
	{
		$q = array();
		parse_str($query, $q);
		$qmid = isset($q['mid']) ? strtolower(trim((string)$q['mid'])) : '';
		$qsrl = isset($q['document_srl']) ? (int)$q['document_srl'] : 0;
		if ($qmid !== '' && in_array($qmid, $mids, true) && $qsrl > 0)
		{
			return true;
		}
		if ($qsrl > 0 && isset($locked_srls[$qsrl]))
		{
			return true;
		}
	}
	return false;
}

function mhml_html_locked_document_srls($html, $addon_info = null)
{
	$cand = array();
	if (preg_match_all('/\b(?:document_srl|data-document-srl)\s*[=:]\s*["\']?(\d{1,12})/i', $html, $m))
	{
		$cand = $m[1];
	}
	return count($cand) ? mhml_locked_document_srls_from($cand, $addon_info) : array();
}

function mhml_filter_html_output(&$output, $addon_info = null)
{
	if (!is_string($output) || $output === '' || strlen($output) < 50)
	{
		return;
	}
	if (mhml_is_unlocked())
	{
		return;
	}
	$mids = mhml_get_lock_mids($addon_info);
	if (!count($mids))
	{
		return;
	}
	$mid_re = implode('|', array_map(function ($m) { return preg_quote($m, '#'); }, $mids));
	$quick = (preg_match('#/(?:' . $mid_re . ')/\d#i', $output) === 1);
	$has_doc_param = (strpos($output, 'document_srl=') !== false || strpos($output, 'data-document-srl') !== false);
	if (!$quick && !$has_doc_param)
	{
		foreach ($mids as $mid)
		{
			if (preg_match('#\bmid=' . preg_quote($mid, '#') . '(?:&|&amp;|"|&quot;|\')#i', $output))
			{
				$has_doc_param = true;
				break;
			}
		}
	}
	if (!$quick && !$has_doc_param)
	{
		return;
	}
	$locked = $has_doc_param ? mhml_html_locked_document_srls($output, $addon_info) : array();
	if (!$quick && !count($locked))
	{
		return;
	}
	$url_check = function ($text) use ($mids, $locked) {
		if (!preg_match_all('#\b(?:href|src|action|data-url)\s*=\s*(["\'])(.*?)\1#is', $text, $mm))
		{
			return false;
		}
		foreach ($mm[2] as $u)
		{
			if (mhml_html_url_is_locked($u, $mids, $locked))
			{
				return true;
			}
		}
		return false;
	};
	$attr_locked = function ($text) use ($locked) {
		if (!count($locked))
		{
			return false;
		}
		if (!preg_match_all('/\bdata-document-srl\s*=\s*(["\']?)(\d+)\1/i', $text, $mm))
		{
			return false;
		}
		foreach ($mm[2] as $s)
		{
			if (isset($locked[(int)$s]))
			{
				return true;
			}
		}
		return false;
	};
	// 1) li / tr 항목 통째로 제거
	$new = preg_replace_callback('#<(li|tr)\b[^>]*>.*?</\1>#is', function ($m) use ($url_check, $attr_locked) {
		$blk = $m[0];
		if ($attr_locked($blk) || $url_check($blk))
		{
			return '';
		}
		return $blk;
	}, $output);
	if (is_string($new))
	{
		$output = $new;
	}
	// 2) 남은 링크(a) 제거
	$new = preg_replace_callback('#<a\b[^>]*>.*?</a>#is', function ($m) use ($url_check, $attr_locked) {
		$blk = $m[0];
		if ($attr_locked($blk) || $url_check($blk))
		{
			return '';
		}
		return $blk;
	}, $output);
	if (is_string($new))
	{
		$output = $new;
	}
	// 3) 잠긴 문서의 data-document-srl 속성 제거
	if (count($locked) && strpos($output, 'data-document-srl') !== false)
	{
		$new = preg_replace_callback('/\s+data-document-srl\s*=\s*(["\']?)(\d+)\1/i', function ($m) use ($locked) {
			return isset($locked[(int)$m[2]]) ? '' : $m[0];
		}, $output);
		if (is_string($new))
		{
			$output = $new;
		}
	}
}

<?php
/**
 * 메모 게시판 이중잠금 (mh_memo_lock) — WebAuthn(지문/패스키) API v1.0.0
 *
 * 위치: ./addons/mh_memo_lock/api.php  (웹 주소: <사이트>/addons/mh_memo_lock/api.php)
 *
 * 모두 POST + JSON, 헤더 X-CSRF-Token(세션 토큰) 필수. 최고관리자 로그인만 허용.
 *   action=reg_options   (잠금 해제 상태)  : 지문/패스키 등록 옵션(challenge) 발급
 *   action=reg_verify    (잠금 해제 상태)  : attestationObject + clientDataJSON 검증 → 자격증명 저장
 *   action=auth_options  (잠금 상태 가능)  : 지문으로 열기 옵션(challenge, allowCredentials) 발급
 *   action=auth_verify   (잠금 상태 가능)  : assertion 검증 → 세션 잠금 해제(30분, 그 게시판 mid 귀속) + 이동할 주소
 *   action=list          (잠금 해제 상태)  : 등록 기기 목록
 *   action=delete        (잠금 해제 상태)  : 기기 하나 삭제 {id}
 *   action=clear         (잠금 해제 상태)  : 등록 기기 전체 삭제
 *   action=ping          (잠금 해제 상태)  : 글쓰기 화면에서 10분마다 세션 만료(30분)를 연장
 *
 * 자격증명은 data/credentials.php(PHP 가드 + 0600)에만 저장한다(기존 credentials.json 자동 이관).
 * rpId / origin 은 lib.php 가 현재 접속 도메인에서 자동으로 계산한다.
 */

require dirname(__DIR__, 2) . '/common/autoload.php';
Context::init();
require __DIR__ . '/lib.php';

mhml_session_start();

header('Content-Type: application/json; charset=UTF-8');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');
header('X-Robots-Tag: noindex, nofollow');

function mhml_json($data, $code = 200)
{
	http_response_code($code);
	echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
	exit;
}

function mhml_fail($message, $code = 400)
{
	mhml_json(array('ok' => false, 'message' => $message), $code);
}

function mhml_new_challenge($sessionKey)
{
	$challenge = mhml_b64url_encode(random_bytes(32));
	$_SESSION[$sessionKey] = $challenge;
	$_SESSION[$sessionKey . '_t'] = time();
	return $challenge;
}

function mhml_check_challenge($sessionKey)
{
	$c = isset($_SESSION[$sessionKey]) && is_string($_SESSION[$sessionKey]) ? $_SESSION[$sessionKey] : '';
	$t = isset($_SESSION[$sessionKey . '_t']) ? (int)$_SESSION[$sessionKey . '_t'] : 0;
	unset($_SESSION[$sessionKey], $_SESSION[$sessionKey . '_t']);
	if ($c === '' || $t === 0 || (time() - $t) > MHML_CHALLENGE_MAX_AGE)
	{
		return '';
	}
	return $c;
}

if (!isset($_SERVER['REQUEST_METHOD']) || strtoupper((string)$_SERVER['REQUEST_METHOD']) !== 'POST')
{
	mhml_fail('POST 요청만 받습니다.', 405);
}

$input = array();
$rawBody = file_get_contents('php://input');
if (is_string($rawBody) && $rawBody !== '')
{
	$decoded = json_decode($rawBody, true);
	if (is_array($decoded))
	{
		$input = $decoded;
	}
}
if (empty($input) && !empty($_POST))
{
	$input = $_POST;
}

$action = isset($_GET['action']) && is_string($_GET['action']) ? $_GET['action'] : '';
if ($action === '' && isset($input['action']) && is_string($input['action']))
{
	$action = $input['action'];
}

/* CSRF 토큰 — 잠금 화면이 세션에 만들어 둔 값과 같아야 한다 */
$csrfHeader = isset($_SERVER['HTTP_X_CSRF_TOKEN']) ? (string)$_SERVER['HTTP_X_CSRF_TOKEN'] : '';
if ($csrfHeader === '' && isset($input['csrf']) && is_string($input['csrf']))
{
	$csrfHeader = $input['csrf'];
}
if (!mhml_csrf_valid($csrfHeader))
{
	mhml_fail('요청을 확인할 수 없습니다. 잠금 화면을 새로고침한 뒤 다시 시도해 주세요.', 403);
}

/* 최고관리자 로그인만 */
$logged = Context::get('logged_info');
if (!mhml_is_admin_logged_in($logged))
{
	mhml_fail('관리자 로그인이 필요합니다.', 401);
}

$unlocked = mhml_is_unlocked();

switch ($action)
{
	/* ---------------------------------------------------------------
	 * 지문/패스키 등록 — 잠금 해제한 관리자만
	 * ------------------------------------------------------------- */
	case 'reg_options':
		if (!$unlocked)
		{
			mhml_fail('먼저 비밀번호로 잠금을 풀어 주세요.', 403);
		}
		if (mhml_is_locked_out())
		{
			mhml_fail('너무 많이 실패했습니다. ' . mhml_lockout_remaining() . '초 후에 다시 시도해 주세요.', 429);
		}
		$challenge = mhml_new_challenge('mh_memo_wa_reg_challenge');
		$exclude = array();
		foreach (mhml_cred_load() as $c)
		{
			$item = array('type' => 'public-key', 'id' => $c['id']);
			if (!empty($c['transports']) && is_array($c['transports']))
			{
				$item['transports'] = array_values($c['transports']);
			}
			$exclude[] = $item;
		}
		$userHandle = mhml_b64url_encode('mhmemo-admin-' . (string)$logged->member_srl);
		mhml_json(array(
			'ok' => true,
			'challenge' => $challenge,
			'rp' => array('name' => mhml_rp_name(), 'id' => mhml_rp_id()),
			'user' => array('id' => $userHandle, 'name' => 'admin', 'displayName' => mhml_rp_name() . ' 관리자'),
			'pubKeyCredParams' => array(
				array('type' => 'public-key', 'alg' => -7),
				array('type' => 'public-key', 'alg' => -257),
			),
			'authenticatorSelection' => array(
				'authenticatorAttachment' => 'platform',
				'residentKey' => 'preferred',
				'userVerification' => 'required',
			),
			'excludeCredentials' => $exclude,
			'timeout' => 60000,
			'attestation' => 'none',
		));

	case 'reg_verify':
		if (!$unlocked)
		{
			mhml_fail('먼저 비밀번호로 잠금을 풀어 주세요.', 403);
		}
		if (mhml_is_locked_out())
		{
			mhml_fail('너무 많이 실패했습니다. ' . mhml_lockout_remaining() . '초 후에 다시 시도해 주세요.', 429);
		}
		$expectedChallenge = mhml_check_challenge('mh_memo_wa_reg_challenge');
		if ($expectedChallenge === '')
		{
			mhml_fail('등록 요청이 만료되었습니다. 다시 시도해 주세요.', 400);
		}
		$res = mhml_wa_verify_registration($input, $expectedChallenge, mhml_rp_id());
		if (empty($res['ok']) || empty($res['credential']))
		{
			$blocked = mhml_record_fail();
			$msg = $res['error'] !== '' ? $res['error'] : '지문 등록에 실패했습니다.';
			if ($blocked)
			{
				$msg .= ' (' . MHML_MAX_FAILS . '회 실패로 ' . mhml_wait_text(MHML_BLOCK_SECONDS) . ' 동안 기다려 주세요.)';
			}
			mhml_fail($msg, 400);
		}
		$cred = $res['credential'];
		if (mhml_cred_find($cred['id']) !== null)
		{
			mhml_fail('이미 등록된 기기입니다.', 409);
		}
		if (!mhml_cred_add($cred))
		{
			mhml_fail('자격증명을 저장하지 못했습니다. 서버의 data 폴더 권한을 확인해 주세요.', 500);
		}
		mhml_set_unlocked();
		$added = mhml_cred_find($cred['id']);
		mhml_json(array('ok' => true, 'message' => '지문을 등록했습니다.', 'credential' => $added ? mhml_cred_summary($added) : null, 'credentials' => mhml_cred_summaries()));

	/* ---------------------------------------------------------------
	 * 지문으로 열기 (잠금 화면)
	 * ------------------------------------------------------------- */
	case 'auth_options':
		if (mhml_is_locked_out())
		{
			mhml_fail('너무 많이 실패했습니다. ' . mhml_lockout_remaining() . '초 후에 다시 시도해 주세요.', 429);
		}
		$creds = mhml_cred_load();
		if (empty($creds))
		{
			mhml_fail('등록된 지문이 없습니다.', 400);
		}
		$challenge = mhml_new_challenge('mh_memo_wa_auth_challenge');
		$allow = array();
		foreach ($creds as $c)
		{
			$item = array('type' => 'public-key', 'id' => $c['id']);
			if (!empty($c['transports']) && is_array($c['transports']))
			{
				$item['transports'] = array_values($c['transports']);
			}
			$allow[] = $item;
		}
		mhml_json(array(
			'ok' => true,
			'challenge' => $challenge,
			'rpId' => mhml_rp_id(),
			'allowCredentials' => $allow,
			'userVerification' => 'required',
			'timeout' => 60000,
		));

	case 'auth_verify':
		if (mhml_is_locked_out())
		{
			mhml_fail('너무 많이 실패했습니다. ' . mhml_lockout_remaining() . '초 후에 다시 시도해 주세요.', 429);
		}
		$expectedChallenge = mhml_check_challenge('mh_memo_wa_auth_challenge');
		if ($expectedChallenge === '')
		{
			mhml_fail('인증 요청이 만료되었습니다. 다시 시도해 주세요.', 400);
		}
		$credId = isset($input['id']) && is_string($input['id']) ? $input['id'] : '';
		$cred = $credId !== '' ? mhml_cred_find($credId) : null;
		if ($cred === null)
		{
			mhml_record_fail();
			mhml_fail('이 기기는 등록되어 있지 않습니다. 비밀번호로 열어 주세요.', 400);
		}
		$res = mhml_wa_verify_assertion($input, $cred, $expectedChallenge, mhml_rp_id());
		if (empty($res['ok']))
		{
			$blocked = mhml_record_fail();
			$msg = $res['error'] !== '' ? $res['error'] : '지문 인증에 실패했습니다.';
			if ($blocked)
			{
				$msg .= ' (' . MHML_MAX_FAILS . '회 실패로 ' . mhml_wait_text(MHML_BLOCK_SECONDS) . ' 동안 기다려 주세요.)';
			}
			mhml_fail($msg, 400);
		}
		/* 어느 게시판을 푼 것인지 함께 기억한다 — 잠금 게시판이 여럿일 때 다른 게시판으로 넘어가면 다시 인증하게 한다 */
		$mhml_unlock_mid = '';
		if (isset($_SESSION['mh_memo_lock_return_mid']) && is_string($_SESSION['mh_memo_lock_return_mid']))
		{
			$mhml_unlock_mid = strtolower(trim($_SESSION['mh_memo_lock_return_mid']));
		}
		$mhml_lock_mids = mhml_get_lock_mids();
		if ($mhml_unlock_mid === '' || !in_array($mhml_unlock_mid, $mhml_lock_mids, true))
		{
			$mhml_unlock_mid = mhml_mid_from_return_uri(isset($_SESSION['mh_memo_lock_return']) ? $_SESSION['mh_memo_lock_return'] : '');
		}
		if ($mhml_unlock_mid === '' || !in_array($mhml_unlock_mid, $mhml_lock_mids, true))
		{
			$mhml_unlock_mid = null;
		}
		mhml_set_unlocked(MHML_LOCK_TTL, $mhml_unlock_mid);
		mhml_cred_touch($cred['id'], $res['signCount']);
		$redirect = mhml_safe_return(isset($_SESSION['mh_memo_lock_return']) ? $_SESSION['mh_memo_lock_return'] : '');
		mhml_json(array('ok' => true, 'message' => '잠금을 풀었습니다.', 'redirect' => $redirect));

	/* ---------------------------------------------------------------
	 * 등록 기기 목록·삭제 — 잠금 해제한 관리자만
	 * ------------------------------------------------------------- */
	case 'list':
		if (!$unlocked)
		{
			mhml_fail('먼저 잠금을 풀어 주세요.', 403);
		}
		mhml_json(array('ok' => true, 'credentials' => mhml_cred_summaries()));

	case 'delete':
		if (!$unlocked)
		{
			mhml_fail('먼저 잠금을 풀어 주세요.', 403);
		}
		$id = isset($input['id']) && is_string($input['id']) ? $input['id'] : '';
		if ($id === '')
		{
			mhml_fail('삭제할 기기를 지정해 주세요.', 400);
		}
		if (!mhml_cred_delete($id))
		{
			mhml_fail('해당 기기를 찾지 못했습니다.', 404);
		}
		mhml_json(array('ok' => true, 'message' => '기기를 삭제했습니다.', 'credentials' => mhml_cred_summaries()));

	case 'clear':
		if (!$unlocked)
		{
			mhml_fail('먼저 잠금을 풀어 주세요.', 403);
		}
		if (!mhml_cred_clear())
		{
			mhml_fail('자격증명을 저장하지 못했습니다.', 500);
		}
		mhml_json(array('ok' => true, 'message' => '등록된 지문을 모두 삭제했습니다.', 'credentials' => array()));

	/* ---------------------------------------------------------------
	 * 글쓰기 화면 keepalive — 잠금 해제 상태에서만 30분 만료를 10분마다 연장
	 * ------------------------------------------------------------- */
	case 'ping':
		if (!$unlocked)
		{
			mhml_fail('잠금이 풀려 있지 않습니다. 다시 열어 주세요.', 403);
		}
		$_SESSION['mh_memo_lock_until'] = time() + MHML_LOCK_TTL;
		mhml_json(array('ok' => true, 'message' => '세션을 연장했습니다.', 'expires_in' => MHML_LOCK_TTL));

	default:
		mhml_fail('알 수 없는 요청입니다.', 400);
}

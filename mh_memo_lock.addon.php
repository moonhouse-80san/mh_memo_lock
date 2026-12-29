<?php
/**
 * 메모 게시판 이중잠금 (mh_memo_lock) 애드온 v1.1.1 (2026-12-30: 지문 등록 기기 자동 지문 인증·비밀번호 입력칸 숨김)
 *
 * 위치: ./addons/mh_memo_lock/mh_memo_lock.addon.php
 *
 * 애드온 설정의 '잠금 대상 게시판 mid'(lock_mids, 쉼표 구분, 비어 있으면 기본 memo)에 적은 게시판들에
 * 서버형 입장 비밀번호 이중잠금(30분 미사용 시 자동 잠금 · 게시판을 벗어나면 즉시 재잠금)을 단다.
 *
 * 동작 (v1.0.0 · 2026-12-26)
 *   1) before_module_proc — 잠금 대상 게시판(현재 mid · module_srl 의 mid · document_srl 문서의 module_srl 쪽 mid) 요청을 가로챈다.
 *      · 요청이 잠금 대상 게시판이 아니면: 이 요청이 다른 페이지로의 일반 HTML 문서 이동(GET document)이면
 *        잠금 해제 세션을 즉시 지운다. → 잠금 게시판에서 나갔다 다시 들어오면 30분 타이머와 무관하게 바로 재인증.
 *        (같은 게시판 안의 목록·본문·글쓰기·검색·페이지·정렬·AJAX/API/keepalive/첨부/이미지/'프리패치'는 유지)
 *      · 최고관리자(is_admin === 'Y')가 아니면 아무것도 하지 않고 통과 — 라이믹스 기본 -3(관리자만) 권한이 403 처리.
 *      · 잠금 해제 세션: $_SESSION['mh_memo_lock_until'] > time() · 30분(1800초) 슬라이딩 만료(요청마다 갱신).
 *        세션에 $mhml_target_mid 도 함께 기억한다 — 잠금 게시판이 여럿일 때 다른 잠금 게시판으로 넘어가면 다시 인증한다.
 *      · 미해제 상태면 CSRF 검증·5회 실패 시 10분(600초) 대기·password_verify(lock_hash.php 의 bcrypt 해시)를 거쳐
 *        잠금 화면(독립 HTML, 메모 제목·본문 절대 미출력)을 보여 주고 exit. 지문(WebAuthn)으로 열기 버튼도 이 화면에 있다.
 *      · 5회 실패 기록은 세션과 별개로 서버측 data/ratelimit.php((member_srl|IP) 키, flock, 0600)에 저장되어 쿠키를 지워도 유지된다.
 *      · 5회 실패로 잠금이 발동되는 시점에 애드온 설정 alert_email(경고 알림 메일 주소)이 있으면 라이믹스 Mail 로 경고 메일 1통을 보낸다
 *        (발생 시각·접속 IP·대상 게시판·User-Agent 요약만 담고 비밀번호는 담지 않음, 발송 실패해도 잠금 흐름 유지).
 *      · 잠금 대상 게시판 문서의 첨부파일 요청(procFileDownload/procFileOutput 등)은 잠금 해제 전이면 403으로 차단한다.
 *      · POST mh_memo_lock_action=lock 또는 GET mh_memo_lock_out=1 → 세션 해제값 삭제 후 대상 게시판('/<mid>')으로 302.
 *   2) before_display_content — 잠금 해제 전에는 HTML 출력에서 잠금 대상 게시판 문서 링크(/<mid>/<srl>, mid=<mid>&document_srl=,
 *      data-document-srl)가 들어간 위젯·통합게시판 항목을 지운다. 잠금 해제한 관리자에게만 상단 바(다크모드 토글 왼쪽)에
 *      [🔒 잠그기]·[👆 지문 등록] 버튼과 지문·패스키 관리 패널을 주입하고, 글쓰기 화면(dispBoardWrite)에서는 10분마다
 *      조용히 api.php?action=ping 으로 세션을 연장한다. 단, 본문 보기 화면(document_srl > 0 이면서 글쓰기·삭제·댓글 편집 화면이
 *      아닐 때)에는 버튼·패널을 주입하지 않는다(목록 화면에만 주입). 브라우저 뒤로가기(bfcache)로 잠금 풀린 화면이 다시 뜨지 않도록
 *      pageshow(event.persisted)에서 페이지를 다시 불러 서버에 묻는다.
 *      이 애드온의 관리자 설정 화면(selected_addon=mh_memo_lock)에서만 admin_setup.php 로 코어의 '대상' 모듈 선택 영역을 숨긴다.
 *   3) document.getDocumentList 트리거 함수 등록 — 통합검색·문서 목록에서 잠금 해제 전이면 잠금 게시판 module_srl 문서를 제외한다.
 *
 * 자원: lib.php(세션·서버측 실패제한·CBOR·WebAuthn 검증·동적 rpId·대상 판정·이탈 판정·필터), api.php(지문/패스키 API·ping),
 *       ui.php(잠금 화면·패널 HTML), admin_setup.php(설정 화면), lock_hash.php(bcrypt 해시), data/credentials.php(PHP 가드+0600), data/ratelimit.php(PHP 가드+0600)
 * 주의: mh_viewer 스킨 파일은 전혀 건드리지 않는다.
 */

if (!defined('RX_VERSION') && !defined('__XE__'))
{
	exit;
}

if (!isset($called_position))
{
	return;
}

require_once __DIR__ . '/lib.php';

$mhml_info = isset($addon_info) ? $addon_info : null;

/* document.getDocumentList 트리거 함수 등록 (한 요청에 한 번, 모든 화면에서 잠긴 게시판 문서를 목록·검색에서 제외) */
mhml_trigger_register($mhml_info);

/* -------------------------------------------------------------------------
 * before_module_proc — 잠금 화면 가로채기 / 잠금 해제 세션 갱신 / 즉시 잠금
 * ---------------------------------------------------------------------- */
if ($called_position === 'before_module_proc')
{
	if (!class_exists('Context', false))
	{
		return;
	}

	/* 관리자 애드온 설정 저장(procAddonAdminSetupAddon)에서 새 잠금 비밀번호를 받으면 bcrypt 해시로 lock_hash.php 에 저장하고 평문을 즉시 지운다 */
	mhml_process_password_setup();

	/* 첨부파일 다운로드 우회 차단 — 잠금 대상 게시판 문서의 파일이면 잠금 해제 전 403 후 exit */
	mhml_guard_file_download($mhml_info);

	$mhml_target_mid = mhml_context_target_mid($mhml_info);
	if ($mhml_target_mid === '')
	{
		/* 잠금 게시판 밖의 일반 HTML 페이지로 나갔다 — 잠금 해제 세션을 즉시 지운다 (다시 들어오면 바로 재인증) */
		mhml_clear_unlocked_on_leave();
		return;
	}
	$mhml_base = mhml_base_path($mhml_target_mid);

	/* 최고관리자만 — 비로그인·비관리자는 가로채지 않고 라이믹스 기본 403 권한 체크로 보낸다 */
	$mhml_logged = Context::get('logged_info');
	if (!mhml_is_admin_logged_in($mhml_logged))
	{
		return;
	}

	mhml_session_start();

	/* 즉시 잠금: 잠그기 버튼(POST) 또는 mh_memo_lock_out=1 (GET) */
	if ((isset($_POST['mh_memo_lock_action']) && $_POST['mh_memo_lock_action'] === 'lock')
		|| (isset($_GET['mh_memo_lock_out']) && (string)$_GET['mh_memo_lock_out'] === '1'))
	{
		mhml_clear_unlocked();
		header('Cache-Control: no-store, no-cache, must-revalidate');
		header('Pragma: no-cache');
		header('Location: ' . $mhml_base, true, 302);
		exit;
	}

	/* 잠금 해제 상태면 30분 슬라이딩 만료를 갱신하고 그대로 통과 — 단, 이 게시판($mhml_target_mid)에 대해 푼 것일 때만 */
	if (mhml_is_unlocked())
	{
		$mhml_unlocked_mid = mhml_unlocked_mid();
		if ($mhml_unlocked_mid === '')
		{
			/* 예전 버전에서 푼 세션 — 지금 게시판에 귀속시킨다 */
			$_SESSION['mh_memo_lock_mid'] = $mhml_target_mid;
			$mhml_unlocked_mid = $mhml_target_mid;
		}
		if ($mhml_unlocked_mid === $mhml_target_mid)
		{
			$_SESSION['mh_memo_lock_until'] = time() + MHML_LOCK_TTL;
			return;
		}
		/* 다른 잠금 게시판으로 옮겨 왔다 — 잠금 해제를 지우고 이 게시판의 잠금 화면(재인증)을 보여 준다 */
		mhml_clear_unlocked();
	}

	/* 여기서부터는 잠금 상태 — 대상 게시판의 모든 요청(목록·본문·글쓰기·proc 포함)을 잠금 화면에서 멈춘다 */
	$mhml_method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string)$_SERVER['REQUEST_METHOD']) : 'GET';
	$mhml_uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : $mhml_base;
	$mhml_return = mhml_safe_return($mhml_uri, $mhml_base);
	$mhml_msg = '';
	$mhml_status = 200;

	if ($mhml_method === 'POST' && isset($_POST['mh_memo_lock_pw']))
	{
		$mhml_csrf = isset($_POST['mh_memo_lock_csrf']) ? (string)$_POST['mh_memo_lock_csrf'] : '';
		$mhml_return = mhml_safe_return(isset($_POST['mh_memo_lock_return']) ? $_POST['mh_memo_lock_return'] : $mhml_uri, $mhml_base);
		if (!mhml_csrf_valid($mhml_csrf))
		{
			$mhml_msg = '요청을 확인할 수 없습니다. 잠금 화면을 새로고침한 뒤 다시 시도해 주세요.';
			$mhml_status = 403;
		}
		elseif (mhml_is_locked_out())
		{
			$mhml_msg = '비밀번호를 ' . MHML_MAX_FAILS . '회 틀려 잠시 잠겼습니다. ' . mhml_wait_text(mhml_lockout_remaining()) . ' 후에 다시 시도해 주세요.';
			$mhml_status = 429;
		}
		else
		{
			$mhml_hash = mhml_get_lock_hash();
			$mhml_pw = isset($_POST['mh_memo_lock_pw']) && is_string($_POST['mh_memo_lock_pw']) ? $_POST['mh_memo_lock_pw'] : '';
			if ($mhml_hash === '')
			{
				/* 아직 lock_hash.php 가 없는 새 설치 — 잠금 화면의 noPass 안내를 그대로 보여 준다 */
				$mhml_msg = '';
				$mhml_status = 200;
			}
			elseif ($mhml_pw !== '' && strlen($mhml_pw) <= 200 && password_verify($mhml_pw, $mhml_hash))
			{
				mhml_set_unlocked(MHML_LOCK_TTL, $mhml_target_mid);
				unset($_SESSION['mh_memo_wa_reg_challenge'], $_SESSION['mh_memo_wa_reg_challenge_t']);
				$_SESSION['mh_memo_lock_return'] = $mhml_return;
				header('Cache-Control: no-store, no-cache, must-revalidate');
				header('Pragma: no-cache');
				header('Location: ' . $mhml_return, true, 302);
				exit;
			}
			else
			{
				$mhml_blocked = mhml_record_fail();
				if ($mhml_blocked)
				{
					mhml_send_lockout_alert_mail($mhml_target_mid, $mhml_info);
				}
				$mhml_msg = '비밀번호가 일치하지 않습니다.';
				if ($mhml_blocked)
				{
					$mhml_msg .= ' ' . MHML_MAX_FAILS . '회 틀려 ' . mhml_wait_text(MHML_BLOCK_SECONDS) . ' 동안 시도할 수 없습니다.';
				}
				$mhml_status = 401;
			}
		}
	}

	$_SESSION['mh_memo_lock_return'] = $mhml_return;
	$_SESSION['mh_memo_lock_return_mid'] = $mhml_target_mid;
	$mhml_csrf = mhml_csrf_token();

	try
	{
		$mhml_creds = mhml_cred_load();
	}
	catch (Throwable $e)
	{
		$mhml_creds = array();
	}

	require_once __DIR__ . '/ui.php';
	http_response_code($mhml_status);
	header('Content-Type: text/html; charset=UTF-8');
	header('Cache-Control: no-store, no-cache, must-revalidate');
	header('Pragma: no-cache');
	header('Expires: 0');
	header('X-Robots-Tag: noindex, nofollow');
	header('X-Content-Type-Options: nosniff');
	header('Referrer-Policy: same-origin');
	header('X-Frame-Options: SAMEORIGIN');

	echo mhml_lock_screen(array(
		'csrf' => $mhml_csrf,
		'return' => $mhml_return,
		'action' => $mhml_return,
		'api' => mhml_api_url(),
		'message' => $mhml_msg,
		'credCount' => count($mhml_creds),
		'credIds' => array_map(function ($c) { return isset($c['id']) ? (string)$c['id'] : ''; }, $mhml_creds),
		'mid' => $mhml_target_mid,
		'boardTitle' => mhml_module_title_by_mid($mhml_target_mid),
		'noPass' => (mhml_get_lock_hash() === ''),
	));
	exit;
}

/* -------------------------------------------------------------------------
 * after_module_proc — 설정 저장 뒤 방어용 평문 흔적 정리
 * ---------------------------------------------------------------------- */
if ($called_position === 'after_module_proc')
{
	if (class_exists('Context', false)
		&& (string)Context::get('module') === 'admin'
		&& (string)Context::get('act') === 'procAddonAdminSetupAddon'
		&& (string)Context::get('addon_name') === 'mh_memo_lock')
	{
		mhml_scrub_password_from_db();
	}
	return;
}

/* -------------------------------------------------------------------------
 * before_display_content — 잠금 해제한 관리자에게만 상단 바(다크모드 토글 왼쪽)에 [잠그기]·[지문 등록] 주입 (목록 화면만 — 본문 보기는 주입 안 함)
 * ---------------------------------------------------------------------- */
if ($called_position === 'before_display_content')
{
	if (!class_exists('Context', false))
	{
		return;
	}
	if (isset($_SERVER['REQUEST_METHOD']) && strtoupper((string)$_SERVER['REQUEST_METHOD']) !== 'GET')
	{
		return;
	}
	if (Context::getResponseMethod() !== 'HTML')
	{
		return;
	}

	$mhml_act = (string)Context::get('act');
	$mhml_module = (string)Context::get('module');

	/* 이 애드온의 관리자 설정 화면 하나만: 코어가 그리는 '대상' 모듈 선택 영역을 숨긴다 (admin_setup.php) */
	if ($mhml_module === 'admin' && $mhml_act === 'dispAddonAdminSetup' && (string)Context::get('selected_addon') === 'mh_memo_lock')
	{
		$mhml_admin_logged = Context::get('logged_info');
		if (!mhml_is_admin_logged_in($mhml_admin_logged))
		{
			return;
		}
		require_once __DIR__ . '/admin_setup.php';
		mhml_admin_setup_filter();
		return;
	}

	/* 위젯·통합게시판·통합검색 HTML 누출 필터 — 잠금 해제 전 모든 화면의 출력 HTML 에서 잠긴 문서 링크 항목을 지운다 */
	if (isset($output) && is_string($output) && $output !== '' && !mhml_is_unlocked())
	{
		mhml_filter_html_output($output, $mhml_info);
	}

	$mhml_target_mid = mhml_context_target_mid($mhml_info);
	if ($mhml_target_mid === '')
	{
		return;
	}

	$mhml_logged = Context::get('logged_info');
	if (!mhml_is_admin_logged_in($mhml_logged))
	{
		return;
	}

	mhml_session_start();
	if (!mhml_is_unlocked_for($mhml_target_mid))
	{
		return;
	}

	if (stripos($mhml_act, 'Admin') !== false)
	{
		return;
	}

	/* 본문 보기 화면에서는 상단 바 [🔒 잠그기]·[👆 지문 등록] 버튼과 패널을 주입하지 않는다.
	   · document_srl 이 양수이고 글쓰기·삭제·댓글 편집 화면이 아니면 본문 보기로 본다.
	   · 글쓰기·수정(dispBoardWrite)·삭제·댓글 편집 화면은 keepalive 등 기존 동작을 그대로 두기 위해 제외한다.
	   · 목록 화면(/memo, /memo/category/…, /memo/page/…)은 document_srl 이 없으므로 버튼·패널이 그대로 주입된다.
	   · 잠금 차단(위젯·통합게시판 누출 필터 등)은 이 위에서 이미 처리됐고 여기서는 버튼·패널 주입만 건너뛴다. */
	$mhml_document_srl = (int)Context::get('document_srl');
	if ($mhml_document_srl > 0
		&& !in_array($mhml_act, array('dispBoardWrite', 'dispBoardDelete', 'dispBoardModifyComment', 'dispBoardDeleteComment'), true))
	{
		return;
	}

	$mhml_csrf = mhml_csrf_token();
	$mhml_base = mhml_base_path($mhml_target_mid);
	$mhml_uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : $mhml_base;
	$mhml_action = mhml_safe_return($mhml_uri, $mhml_base);

	try
	{
		$mhml_creds = mhml_cred_summaries();
	}
	catch (Throwable $e)
	{
		$mhml_creds = array();
	}

	require_once __DIR__ . '/ui.php';
	Context::addHtmlFooter(mhml_overlay(array(
		'csrf' => $mhml_csrf,
		'api' => mhml_api_url(),
		'credentials' => $mhml_creds,
		'action' => $mhml_action,
		'mid' => $mhml_target_mid,
		'keepalive' => ($mhml_act === 'dispBoardWrite'),
	)));
	return;
}

<?php
/**
 * 메모 게시판 이중잠금 (mh_memo_lock) — 애드온 설정 화면 정리 + 잠금 비밀번호 설정 (v1.1.0)
 *
 * 위치: ./addons/mh_memo_lock/admin_setup.php
 *
 * mh_memo_lock.addon.php 가 관리자 애드온 설정 화면
 * (module=admin, act=dispAddonAdminSetup, selected_addon=mh_memo_lock)에서만 이 파일을 불러
 * mhml_admin_setup_filter() 를 실행한다.
 *  · 코어(modules/addon/tpl/setup_addon.html)는 건드리지 않고, 이 화면에서만 코어가 그리는
 *    '대상' 영역(모듈 선택 mid_list·xe_run_method)을 지운다.
 *  · 잠금 비밀번호 입력란(new_lock_password, type=password, autocomplete=new-password)을 이 화면의
 *    폼에 넣는다. 이 값은 conf/info.xml extra_vars 에 없으므로 코어가 DB(addons_site.extra_vars)로
 *    저장하지 않으며, addon.php 의 before_module_proc(mhml_process_password_setup)가
 *    POST 를 가로채 bcrypt 해시만 lock_hash.php 에 원자적으로 저장하고 평문은 즉시 지운다.
 *  · lock_hash.php 가 아직 없는 새 설치에서도 Fatal 없이 안내 문구를 보여 준다.
 */

if (!defined('RX_VERSION') && !defined('__XE__'))
{
	exit();
}

/**
 * 이 애드온의 관리자 설정 화면에만 CSS/JS 를 덧붙인다.
 *
 * @return void
 */
function mhml_admin_setup_filter()
{
	$logged = Context::get('logged_info');
	if (!mhml_is_admin_logged_in($logged))
	{
		return;
	}

	mhml_session_start();
	$csrf = mhml_csrf_token();
	$has_hash = mhml_lock_hash_exists();
	$flash = mhml_take_setup_flash();
	$flash_json = json_encode($flash, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
	if (!is_string($flash_json))
	{
		$flash_json = 'null';
	}

	$css = '.mhml_admin_note{margin:10px 0 4px;padding:8px 12px;border:1px solid #d5e0ec;border-radius:6px;background:#f2f7fc;color:#2f4f6f;font-size:12.5px;line-height:1.55;max-width:760px}'
		. '.mhml_admin_note b{color:#1b3a5c}'
		. '.mhml_admin_note.warn{border-color:#f3c4c4;background:#fdf0f0;color:#a02b2b}'
		. '.mhml_pw_section .x_help-inline{display:inline-block;margin-top:4px;line-height:1.5}';

	$js = <<<'JS'
(function(){
	function mhmlAdminSetupInit(){
		var form = document.querySelector('form.x_form-horizontal') || document.querySelector('form');
		if (!form) { return; }
		var runSel = form.querySelector('select[name="xe_run_method"]');
		var boxes = form.querySelectorAll('input[type="checkbox"][name="mid_list[]"]');
		var targetSection = null;
		if (runSel && runSel.closest) { targetSection = runSel.closest('section'); }
		if (!targetSection && boxes.length) {
			var node = boxes[0];
			while (node && node !== form) {
				if (node.tagName && node.tagName.toLowerCase() === 'section') { targetSection = node; break; }
				node = node.parentNode;
			}
		}
		if (targetSection && targetSection.parentNode) {
			targetSection.parentNode.removeChild(targetSection);
		} else {
			if (runSel) { runSel.disabled = true; }
			for (var i = 0; i < boxes.length; i++) { boxes[i].checked = false; boxes[i].disabled = true; }
		}

		var csrf = __MHML_CSRF__;
		var hasHash = __MHML_HAS_HASH__;
		var flash = __MHML_FLASH__;

		var sec = document.createElement('section');
		sec.className = 'section mhml_pw_section';
		sec.id = 'mhml_pw_section';
		var h = document.createElement('h1');
		h.textContent = '잠금 비밀번호 설정';
		sec.appendChild(h);

		var grp = document.createElement('div');
		grp.className = 'x_control-group';
		var lab = document.createElement('label');
		lab.className = 'x_control-label';
		lab.setAttribute('for', 'new_lock_password');
		lab.textContent = '새 잠금 비밀번호';
		grp.appendChild(lab);
		var ctl = document.createElement('div');
		ctl.className = 'x_controls';
		var inp = document.createElement('input');
		inp.type = 'password';
		inp.name = 'new_lock_password';
		inp.id = 'new_lock_password';
		inp.value = '';
		inp.autocomplete = 'new-password';
		inp.setAttribute('spellcheck', 'false');
		inp.setAttribute('maxlength', '200');
		inp.placeholder = '비워 두면 기존 비밀번호 유지';
		inp.style.maxWidth = '280px';
		ctl.appendChild(inp);
		var hid = document.createElement('input');
		hid.type = 'hidden';
		hid.name = 'mhml_pw_csrf';
		hid.value = csrf;
		ctl.appendChild(hid);
		ctl.appendChild(document.createElement('br'));
		var help = document.createElement('span');
		help.className = 'x_help-inline';
		help.textContent = '비워 두면 기존 비밀번호를 유지합니다. 입력 후 저장하면 bcrypt 해시로만 서버에 저장되고 이 칸의 평문은 저장 직후 비워집니다.';
		ctl.appendChild(help);
		grp.appendChild(ctl);
		sec.appendChild(grp);

		var note = document.createElement('div');
		note.id = 'mhml_pw_status';
		note.className = 'mhml_admin_note' + (hasHash ? '' : ' warn');
		note.textContent = hasHash
			? '현재 잠금 비밀번호가 설정되어 있습니다. 변경하려면 새 비밀번호를 입력하고 저장하세요.'
			: '잠금 비밀번호가 아직 설정되지 않았습니다. 새 비밀번호를 입력하고 저장해 주세요.';
		sec.appendChild(note);

		if (flash && typeof flash.text === 'string' && flash.text !== '') {
			var fmsg = document.createElement('div');
			fmsg.className = 'message ' + (flash.type === 'error' ? 'error' : 'info');
			fmsg.style.maxWidth = '760px';
			var fp = document.createElement('p');
			fp.textContent = flash.text;
			fmsg.appendChild(fp);
			sec.appendChild(fmsg);
		}

		var btnArea = form.querySelector('.btnArea');
		if (btnArea && btnArea.parentNode) { btnArea.parentNode.insertBefore(sec, btnArea); }
		else { form.appendChild(sec); }

		var modNote = document.createElement('div');
		modNote.id = 'mhml_admin_note';
		modNote.className = 'mhml_admin_note';
		modNote.innerHTML = '기본 모듈 선택(실행 대상) 영역은 이 애드온에서 쓰지 않습니다. 잠글 게시판은 위 <b>잠금 대상 게시판 mid</b> 입력란으로 정하세요. 비워 두면 <b>memo</b>만 잠깁니다.';
		if (sec.parentNode) { sec.parentNode.insertBefore(modNote, sec.nextSibling); }
		else if (btnArea && btnArea.parentNode) { btnArea.parentNode.insertBefore(modNote, btnArea); }
		else { form.appendChild(modNote); }

		var input = document.getElementById('lock_mids');
		if (input) {
			input.setAttribute('placeholder', 'memo');
			input.setAttribute('autocomplete', 'off');
			input.setAttribute('spellcheck', 'false');
		}
		var alertInput = document.getElementById('alert_email');
		if (alertInput) {
			alertInput.setAttribute('type', 'email');
			alertInput.setAttribute('placeholder', 'name@example.com');
			alertInput.setAttribute('autocomplete', 'off');
			alertInput.setAttribute('spellcheck', 'false');
		}
	}
	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', mhmlAdminSetupInit, false);
	} else {
		mhmlAdminSetupInit();
	}
})();
JS;
	$js = str_replace(
		array('__MHML_CSRF__', '__MHML_HAS_HASH__', '__MHML_FLASH__'),
		array(json_encode($csrf), $has_hash ? 'true' : 'false', $flash_json),
		$js
	);

	Context::addHtmlHeader('<style type="text/css">' . $css . '</style>' . "\n" . '<script type="text/javascript">' . $js . '</script>');
}

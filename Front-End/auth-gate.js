/*
 * Vedaa / PrepSpace — login prompt for visitors who are not signed in.
 *
 * Visitors can look around freely. The moment they try to use something (click a link or button,
 * type in a box, submit a form), a small box asks them to log in or sign up. The buttons in that
 * box open login.html, where login and sign-up happen.
 *
 * Add this to a page with:  <script src="auth-gate.js"></script>  (just before </body>)
 * To let a particular button work without login, give it the attribute:  data-public
 */
(function () {
  'use strict';

  var USER_KEY = 'prepspace-user';
  var LOGIN_PAGE = 'login.html';

  // These keep working for everyone: theme switch, mobile menu button and its dark backdrop.
  var ALLOWED = '#themeButton, #menuButton, #overlay, [data-public], .vg-gate';
  var CLICKABLE = 'a[href], button, input, select, textarea, summary, label, [role="button"], [role="tab"], [onclick]';

  function isSignedIn() {
    try {
      var u = JSON.parse(localStorage.getItem(USER_KEY) || 'null');
      return !!(u && typeof u.name === 'string' && u.name.trim());
    } catch (e) { return false; }
  }

  function thisPage() {
    var file = location.pathname.split('/').pop() || 'index.html';
    return file + location.search;
  }
  function loginUrl(mode) {
    return LOGIN_PAGE + '?mode=' + mode + '&next=' + encodeURIComponent(thisPage());
  }

  // ----- is this something a visitor could "use"? -----
  function needsGate(el) {
    if (!el || !el.closest) return false;
    if (el.closest(ALLOWED)) return false;
    var node = el;
    while (node && node.nodeType === 1 && node !== document.body && node !== document.documentElement) {
      if (node.matches(CLICKABLE)) return true;
      if (window.getComputedStyle(node).cursor === 'pointer') return true;
      node = node.parentElement;
    }
    return false;
  }

  // ----- the prompt -----
  var gate = null;
  var lastFocus = null;

  function injectStyles() {
    var css = '' +
      '.vg-gate{position:fixed;inset:0;z-index:2000;display:none;align-items:center;justify-content:center;padding:22px;background:rgba(14,12,22,.56);backdrop-filter:blur(4px);}' +
      '.vg-gate.show{display:flex;animation:vgFade .22s ease both;}' +
      '.vg-card{width:min(400px,100%);background:var(--card,#fff);color:var(--text,#252438);border:1px solid var(--border,#E7E6EF);border-radius:24px;padding:30px 28px 22px;text-align:center;box-shadow:0 26px 70px rgba(24,18,52,.28);animation:vgPop .3s cubic-bezier(.18,.89,.32,1.12) both;font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;}' +
      '.vg-icon{width:54px;height:54px;margin:0 auto 14px;border-radius:50%;display:grid;place-items:center;font-size:24px;background:var(--primary-soft,#EEE9FF);}' +
      '.vg-card h3{margin:0 0 8px;font-size:20px;letter-spacing:-.4px;}' +
      '.vg-card p{margin:0 0 20px;font-size:13.5px;line-height:1.6;color:var(--muted,#68677B);}' +
      '.vg-actions{display:grid;grid-template-columns:1fr 1fr;gap:10px;}' +
      '.vg-card button{font:inherit;cursor:pointer;border-radius:13px;padding:12px 14px;font-size:14px;font-weight:750;transition:transform .18s ease,box-shadow .18s ease,border-color .18s ease;}' +
      '.vg-primary{border:0;background:linear-gradient(120deg,var(--primary,#7567A8),#8D72F0);color:#fff;box-shadow:0 8px 20px rgba(117,103,168,.26);}' +
      '[data-theme="dark"] .vg-primary{color:#14121D;}' +
      '.vg-primary:hover{transform:translateY(-2px);}' +
      '.vg-secondary{border:1px solid var(--border,#E7E6EF);background:var(--surface,#F5F5FA);color:var(--text,#252438);}' +
      '.vg-secondary:hover{border-color:var(--primary,#7567A8);color:var(--primary,#7567A8);}' +
      '.vg-later{display:block;margin:14px auto 0;border:0!important;background:none!important;color:var(--muted,#68677B);font-size:12.5px!important;font-weight:650!important;padding:6px 10px!important;}' +
      '.vg-later:hover{color:var(--primary,#7567A8);}' +
      '@keyframes vgFade{from{opacity:0}to{opacity:1}}' +
      '@keyframes vgPop{from{opacity:0;transform:translateY(16px) scale(.95)}to{opacity:1;transform:none}}' +
      '@media (prefers-reduced-motion:reduce){.vg-gate,.vg-card{animation:none!important}}';
    var style = document.createElement('style');
    style.id = 'vg-style';
    style.textContent = css;
    document.head.appendChild(style);
  }

  function buildGate() {
    if (gate) return;
    injectStyles();
    gate = document.createElement('div');
    gate.className = 'vg-gate';
    gate.setAttribute('role', 'dialog');
    gate.setAttribute('aria-modal', 'true');
    gate.setAttribute('aria-labelledby', 'vgTitle');
    gate.innerHTML =
      '<div class="vg-card">' +
        '<div class="vg-icon" aria-hidden="true">🔒</div>' +
        '<h3 id="vgTitle">Log in to continue</h3>' +
        '<p>Create a free account or log in to use this. It only takes a minute.</p>' +
        '<div class="vg-actions">' +
          '<button type="button" class="vg-primary" data-gate="login">Log in</button>' +
          '<button type="button" class="vg-secondary" data-gate="signup">Sign up</button>' +
        '</div>' +
        '<button type="button" class="vg-later" data-gate="close">Maybe later</button>' +
      '</div>';
    document.body.appendChild(gate);

    gate.addEventListener('click', function (e) {
      if (e.target === gate) { hideGate(); return; }
      var b = e.target.closest('[data-gate]');
      if (!b) return;
      var what = b.getAttribute('data-gate');
      if (what === 'close') hideGate();
      else location.href = loginUrl(what === 'signup' ? 'signup' : 'login');
    });
  }

  function showGate() {
    buildGate();
    lastFocus = document.activeElement;
    if (lastFocus && lastFocus.blur && lastFocus !== document.body) lastFocus.blur();
    gate.classList.add('show');
    var first = gate.querySelector('[data-gate="login"]');
    if (first) first.focus();
  }
  function hideGate() {
    if (!gate) return;
    gate.classList.remove('show');
    if (lastFocus && lastFocus.focus) { try { lastFocus.focus(); } catch (e) {} }
  }

  // ----- catch the attempt before the page's own code sees it -----
  function intercept(e) {
    if (isSignedIn()) return;
    if (!needsGate(e.target)) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.stopImmediatePropagation) e.stopImmediatePropagation();
    showGate();
  }

  document.addEventListener('click', intercept, true);
  document.addEventListener('submit', intercept, true);
  document.addEventListener('keydown', function (e) {
    if (isSignedIn()) return;
    if (e.key === 'Escape') { hideGate(); return; }
    var t = e.target;
    var typing = t && /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) && (e.key.length === 1 || e.key === 'Backspace' || e.key === 'Delete');
    if (e.key === 'Enter' || e.key === ' ' || typing) intercept(e);
  }, true);

  window.PrepspaceGate = { show: showGate, hide: hideGate };
})();

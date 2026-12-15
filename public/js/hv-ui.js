/*
 * HV Travel shared UI behaviours (CSP-safe).
 * Replaces every former inline on*="..." handler: the Content-Security-Policy now sets
 * script-src-attr 'none', so markup declares intent with data-* attributes and this file wires them up.
 *
 *   data-confirm="message"      on <form>: confirm before submit · on <button>/<a>: confirm before click
 *   data-autosubmit             on <select>/<input>: submit the parent form on change
 *   data-toggle-target="id"     toggle the "hidden" class on #id
 *   data-action="print"         window.print()
 *   data-ai-prompt="text"       open the AI assistant pre-filled with text
 *   data-copy-code="CODE"       copy CODE to the clipboard with a short "Copied" confirmation
 */
(function () {
  'use strict';

  function syncCsrfToken(nextToken) {
    if (!nextToken || typeof nextToken !== 'string') return;
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) meta.setAttribute('content', nextToken);
    var inputs = document.querySelectorAll('input[name="_csrf"]');
    for (var i = 0; i < inputs.length; i += 1) {
      inputs[i].value = nextToken;
    }
  }

  function readLiveCsrfCookie() {
    var parts = String(document.cookie || '').split(';');
    var hostToken = '';
    var plainToken = '';
    for (var i = 0; i < parts.length; i += 1) {
      var trimmed = parts[i].trim();
      var eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      var name = trimmed.slice(0, eq);
      var rawVal = trimmed.slice(eq + 1);
      var val = rawVal;
      try { val = decodeURIComponent(rawVal); } catch (err) { val = rawVal; }
      if (name === '__Host-hv_csrf') hostToken = val;
      else if (name === 'hv_csrf') plainToken = val;
    }
    // In production (HTTPS), the server exclusively validates __Host-hv_csrf; never let a stale legacy hv_csrf shadow it
    return hostToken || plainToken || '';
  }

  function refreshFromCookie() {
    var live = readLiveCsrfCookie();
    if (live) syncCsrfToken(live);
  }

  window.syncHvCsrfToken = syncCsrfToken;

  // Keep DOM inputs/meta synced across bfcache Back/Forward navigation and multi-tab activity
  window.addEventListener('pageshow', refreshFromCookie);
  window.addEventListener('focus', refreshFromCookie);
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'visible') refreshFromCookie();
  });

  // Automatically sync per-submit rotated CSRF tokens returned by any same-origin fetch()
  if (typeof window.fetch === 'function') {
    var origFetch = window.fetch.bind(window);
    window.fetch = function (input, init) {
      return origFetch(input, init).then(function (res) {
        try {
          var rotated = res && res.headers && res.headers.get('x-csrf-token');
          if (rotated) syncCsrfToken(rotated);
        } catch (err) {
          // Ignore opaque cross-origin responses
        }
        return res;
      });
    };
  }

  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    var msg = form.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) {
      e.preventDefault();
      return;
    }
    var csrfInput = form.querySelector('input[name="_csrf"]');
    var liveCookie = readLiveCsrfCookie();
    if (csrfInput && liveCookie) {
      csrfInput.value = liveCookie;
    }
  }, true);

  document.addEventListener('click', function (e) {
    var el = e.target instanceof Element ? e.target : null;
    if (!el) return;

    var confirmEl = el.closest('button[data-confirm], a[data-confirm], input[type="submit"][data-confirm]');
    if (confirmEl && !window.confirm(confirmEl.getAttribute('data-confirm'))) {
      e.preventDefault();
      e.stopImmediatePropagation();
      return;
    }

    var toggle = el.closest('[data-toggle-target]');
    if (toggle) {
      var target = document.getElementById(toggle.getAttribute('data-toggle-target'));
      if (target) {
        target.classList.toggle('hidden');
        toggle.setAttribute('aria-expanded', String(!target.classList.contains('hidden')));
      }
      return;
    }

    var action = el.closest('[data-action]');
    if (action && action.getAttribute('data-action') === 'print') {
      window.print();
      return;
    }

    var ai = el.closest('[data-ai-prompt]');
    if (ai) {
      if (typeof window.openHvAiChat === 'function') window.openHvAiChat(ai.getAttribute('data-ai-prompt'));
      return;
    }

    var copy = el.closest('[data-copy-code]');
    if (copy) {
      var code = copy.getAttribute('data-copy-code');
      if (code && navigator.clipboard) {
        navigator.clipboard.writeText(code).then(function () {
          var orig = copy.textContent;
          // data-copied-label lets sensitive values (2FA keys, recovery codes) be copied without echoing them
          copy.textContent = copy.getAttribute('data-copied-label')
            || ((document.documentElement.lang === 'en' ? 'Copied: ' : 'Đã sao chép: ') + code);
          setTimeout(function () { copy.textContent = orig; }, 1800);
        });
      }
    }
  });

  document.addEventListener('change', function (e) {
    var el = e.target;
    if (el && el.hasAttribute && el.hasAttribute('data-autosubmit') && el.form) {
      if (typeof el.form.requestSubmit === 'function') el.form.requestSubmit();
      else el.form.submit();
    }
  });
})();

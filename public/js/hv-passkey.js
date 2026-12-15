// Client-side FIDO2 / WebAuthn Passkey helper (Strict Nonce CSP compliant — zero inline handlers).
(function () {
  function b64uToBytes(str) {
    const norm = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
    const pad = norm.length % 4 === 0 ? '' : '='.repeat(4 - (norm.length % 4));
    const bin = atob(norm + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64u(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) return meta.content;
    const inp = document.querySelector('input[name="_csrf"]');
    return inp ? inp.value : '';
  }

  function setStatus(el, text, tone) {
    if (!el) return;
    el.textContent = text;
    el.classList.remove('hidden', 'text-red-700', 'bg-red-50', 'border-red-200', 'text-emerald-800', 'bg-emerald-50', 'border-emerald-200', 'text-slate-700', 'bg-slate-50', 'border-slate-200');
    if (tone === 'err') el.classList.add('text-red-700', 'bg-red-50', 'border-red-200');
    else if (tone === 'ok') el.classList.add('text-emerald-800', 'bg-emerald-50', 'border-emerald-200');
    else el.classList.add('text-slate-700', 'bg-slate-50', 'border-slate-200');
  }

  function syncCsrfToken(nextToken) {
    if (!nextToken) return;
    if (typeof window.syncHvCsrfToken === 'function') {
      window.syncHvCsrfToken(nextToken);
      return;
    }
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) meta.setAttribute('content', nextToken);
    document.querySelectorAll('input[name="_csrf"]').forEach((el) => { el.value = nextToken; });
  }

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'X-CSRF-Token': getCsrfToken()
      },
      body: JSON.stringify(body || {})
    });
    const rotated = res.headers.get('x-csrf-token');
    if (rotated) syncCsrfToken(rotated);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  // 1. Register a new Passkey (Windows Hello / Touch ID / Face ID)
  document.querySelectorAll('[data-passkey-register]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const scope = btn.getAttribute('data-passkey-register'); // 'customer' | 'admin'
      const statusEl = document.getElementById(btn.getAttribute('data-status-target') || '');
      const nameInput = document.getElementById(btn.getAttribute('data-name-input') || '');

      if (!window.PublicKeyCredential || !navigator.credentials) {
        setStatus(statusEl, 'Trình duyệt hiện tại không hỗ trợ WebAuthn / Passkey (hãy dùng Chrome/Edge/Safari trên HTTPS hoặc localhost).', 'err');
        return;
      }

      const optsUrl = scope === 'admin' ? '/admin/account/passkeys/register/options' : '/portal/passkeys/register/options';
      const verifyUrl = scope === 'admin' ? '/admin/account/passkeys/register/verify' : '/portal/passkeys/register/verify';

      btn.disabled = true;
      setStatus(statusEl, 'Đang mở hộp thoại xác thực sinh trắc học / Windows Hello...', 'info');
      try {
        const { challengeId, publicKey } = await postJson(optsUrl, {});
        publicKey.challenge = b64uToBytes(publicKey.challenge);
        publicKey.user.id = b64uToBytes(publicKey.user.id);
        if (Array.isArray(publicKey.excludeCredentials)) {
          publicKey.excludeCredentials = publicKey.excludeCredentials.map((c) => ({ ...c, id: b64uToBytes(c.id) }));
        }

        const cred = await navigator.credentials.create({ publicKey });
        const resp = cred.response;
        const payload = {
          challengeId,
          deviceName: nameInput ? nameInput.value.trim() : '',
          transports: typeof resp.getTransports === 'function' ? resp.getTransports() : [],
          response: {
            clientDataJSON: bytesToB64u(resp.clientDataJSON),
            attestationObject: bytesToB64u(resp.attestationObject),
            publicKey: typeof resp.getPublicKey === 'function' && resp.getPublicKey() ? bytesToB64u(resp.getPublicKey()) : null,
            publicKeyAlgorithm: typeof resp.getPublicKeyAlgorithm === 'function' ? resp.getPublicKeyAlgorithm() : -7
          }
        };

        await postJson(verifyUrl, payload);
        setStatus(statusEl, 'Đăng ký Passkey thành công! Đang tải lại trang...', 'ok');
        window.location.reload();
      } catch (err) {
        const msg = err && err.name === 'NotAllowedError'
          ? 'Bạn đã hủy hộp thoại xác thực thiết bị hoặc hết thời gian chờ.'
          : (err && err.message) || 'Không thể đăng ký Passkey.';
        setStatus(statusEl, msg, 'err');
        btn.disabled = false;
      }
    });
  });

  // 2. Passwordless Sign-in with Passkey
  document.querySelectorAll('[data-passkey-login]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const scope = btn.getAttribute('data-passkey-login'); // 'customer' | 'admin'
      const statusEl = document.getElementById(btn.getAttribute('data-status-target') || '');
      const emailInput = document.getElementById('email');
      const returnUrlInput = document.querySelector('input[name="returnUrl"]');

      if (!window.PublicKeyCredential || !navigator.credentials) {
        setStatus(statusEl, 'Trình duyệt không hỗ trợ Passkey / WebAuthn.', 'err');
        return;
      }

      const optsUrl = scope === 'admin' ? '/admin/passkey/login/options' : '/auth/passkey/login/options';
      const verifyUrl = scope === 'admin' ? '/admin/passkey/login/verify' : '/auth/passkey/login/verify';

      btn.disabled = true;
      setStatus(statusEl, 'Vui lòng chạm vân tay, FaceID hoặc nhập PIN Windows Hello...', 'info');
      try {
        const email = emailInput ? emailInput.value.trim() : '';
        const { challengeId, publicKey } = await postJson(optsUrl, { email });
        publicKey.challenge = b64uToBytes(publicKey.challenge);
        if (Array.isArray(publicKey.allowCredentials)) {
          publicKey.allowCredentials = publicKey.allowCredentials.map((c) => ({ ...c, id: b64uToBytes(c.id) }));
        }

        const assertion = await navigator.credentials.get({ publicKey });
        const resp = assertion.response;
        const result = await postJson(verifyUrl, {
          challengeId,
          credentialId: bytesToB64u(assertion.rawId),
          returnUrl: returnUrlInput ? returnUrlInput.value : '',
          response: {
            clientDataJSON: bytesToB64u(resp.clientDataJSON),
            authenticatorData: bytesToB64u(resp.authenticatorData),
            signature: bytesToB64u(resp.signature),
            userHandle: resp.userHandle ? bytesToB64u(resp.userHandle) : null
          }
        });

        setStatus(statusEl, 'Xác thực Passkey thành công! Đang chuyển trang...', 'ok');
        window.location.href = result.redirect || (scope === 'admin' ? '/admin' : '/portal');
      } catch (err) {
        const msg = err && err.name === 'NotAllowedError'
          ? 'Đã hủy xác thực Passkey hoặc thiết bị chưa có Passkey cho tên miền này.'
          : (err && err.message) || 'Đăng nhập bằng Passkey thất bại.';
        setStatus(statusEl, msg, 'err');
        btn.disabled = false;
      }
    });
  });
})();

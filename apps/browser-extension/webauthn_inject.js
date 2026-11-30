/**
 * SafeCode WebAuthn MAIN-world 拦截器。
 * 仅在 HTTPS 页面拦截 navigator.credentials.create / get 的 publicKey 请求，
 * 通过 postMessage 交给隔离世界的 content.js -> background.js -> 桌面端加密桥接处理；
 * 若桌面端未配对、已锁定、无匹配通行密钥或用户选择改用系统设备，则透明回退到浏览器原生 WebAuthn。
 */
(() => {
  if (window.__safecodeWebAuthnHooked) return;
  if (!navigator.credentials || typeof navigator.credentials.create !== 'function') return;
  if (location.protocol !== 'https:') return;
  window.__safecodeWebAuthnHooked = true;

  const origCreate = navigator.credentials.create.bind(navigator.credentials);
  const origGet = navigator.credentials.get.bind(navigator.credentials);

  const REQ_TYPE = 'SAFECODE_WEBAUTHN_REQ_V1';
  const RES_TYPE = 'SAFECODE_WEBAUTHN_RES_V1';

  function bufferToBase64Url(input) {
    let bytes;
    if (input instanceof ArrayBuffer) {
      bytes = new Uint8Array(input);
    } else if (ArrayBuffer.isView(input)) {
      bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    } else {
      return '';
    }
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function base64UrlToBuffer(str) {
    const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function sendBridgeRequest(action, payload) {
    return new Promise((resolve) => {
      const deadline = Date.now() + 65000;
      const requestId = `sc_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        window.removeEventListener('message', onMessage);
        resolve({ fallback: true });
      }, 65000);

      function onMessage(event) {
        if (event.source !== window) return;
        const data = event.data;
        if (!data || data.type !== RES_TYPE || data.requestId !== requestId) return;
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        window.removeEventListener('message', onMessage);
        resolve(data);
      }

      window.addEventListener('message', onMessage);
      window.postMessage({ type: REQ_TYPE, requestId, action, payload, deadline }, location.origin);
    });
  }

  function makeAttestationCredential(data) {
    const rawId = base64UrlToBuffer(data.credentialId);
    const clientDataJSON = base64UrlToBuffer(data.clientDataJSON);
    const attestationObject = base64UrlToBuffer(data.attestationObject);
    const authData = base64UrlToBuffer(data.authenticatorData);
    const publicKeySpki = base64UrlToBuffer(data.publicKeySpki);

    const response = {
      clientDataJSON,
      attestationObject,
      getTransports: () => ['internal', 'hybrid'],
      getAuthenticatorData: () => authData,
      getPublicKey: () => publicKeySpki,
      getPublicKeyAlgorithm: () => data.publicKeyAlgorithm || -7,
    };

    const cred = {
      id: data.credentialId,
      rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response,
      getClientExtensionResults: () => ({ credProps: { rk: true } }),
      toJSON: () => ({
        id: data.credentialId,
        rawId: data.credentialId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: {
          clientDataJSON: data.clientDataJSON,
          attestationObject: data.attestationObject,
          transports: ['internal', 'hybrid'],
          authenticatorData: data.authenticatorData,
          publicKey: data.publicKeySpki,
          publicKeyAlgorithm: data.publicKeyAlgorithm || -7,
        },
        clientExtensionResults: { credProps: { rk: true } },
      }),
    };
    if (typeof PublicKeyCredential !== 'undefined') {
      try {
        Object.setPrototypeOf(cred, PublicKeyCredential.prototype);
      } catch {
        // ignore if host environment freezes prototype
      }
    }
    return cred;
  }

  function makeAssertionCredential(data) {
    const rawId = base64UrlToBuffer(data.credentialId);
    const clientDataJSON = base64UrlToBuffer(data.clientDataJSON);
    const authenticatorData = base64UrlToBuffer(data.authenticatorData);
    const signature = base64UrlToBuffer(data.signature);
    const userHandle = data.userHandle ? base64UrlToBuffer(data.userHandle) : null;

    const response = {
      clientDataJSON,
      authenticatorData,
      signature,
      userHandle,
    };

    const cred = {
      id: data.credentialId,
      rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: data.credentialId,
        rawId: data.credentialId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: {
          clientDataJSON: data.clientDataJSON,
          authenticatorData: data.authenticatorData,
          signature: data.signature,
          userHandle: data.userHandle || null,
        },
        clientExtensionResults: {},
      }),
    };
    if (typeof PublicKeyCredential !== 'undefined') {
      try {
        Object.setPrototypeOf(cred, PublicKeyCredential.prototype);
      } catch {
        // ignore
      }
    }
    return cred;
  }

  navigator.credentials.create = async function safecodeCreate(options) {
    const pk = options && options.publicKey;
    if (!pk || !pk.challenge || !pk.user || !pk.user.id) {
      return origCreate(options);
    }
    const params = Array.isArray(pk.pubKeyCredParams) ? pk.pubKeyCredParams : [];
    const supportsEs256 = params.length === 0 || params.some((p) => p && p.type === 'public-key' && p.alg === -7);
    const attachment = pk.authenticatorSelection && pk.authenticatorSelection.authenticatorAttachment;
    if (!supportsEs256 || attachment === 'cross-platform') {
      return origCreate(options);
    }

    const rpId = (pk.rp && pk.rp.id) || location.hostname;
    const rpName = (pk.rp && pk.rp.name) || rpId;
    const excludeCredentials = Array.isArray(pk.excludeCredentials)
      ? pk.excludeCredentials.map((c) => bufferToBase64Url(c && c.id)).filter(Boolean)
      : [];

    const reply = await sendBridgeRequest('create', {
      rpId,
      rpName,
      challenge: bufferToBase64Url(pk.challenge),
      userHandle: bufferToBase64Url(pk.user.id),
      username: pk.user.name || pk.user.displayName || '',
      displayName: pk.user.displayName || pk.user.name || '',
      excludeCredentials,
    });

    if (reply && reply.ok && reply.credential) {
      return makeAttestationCredential(reply.credential);
    }
    if (reply && reply.errorName === 'InvalidStateError') {
      throw new DOMException('Passkey already exists for this relying party', 'InvalidStateError');
    }
    return origCreate(options);
  };

  navigator.credentials.get = async function safecodeGet(options) {
    const pk = options && options.publicKey;
    if (!pk || !pk.challenge || options.mediation === 'conditional') {
      return origGet(options);
    }

    const rpId = pk.rpId || location.hostname;
    const allowCredentials = Array.isArray(pk.allowCredentials)
      ? pk.allowCredentials.map((c) => bufferToBase64Url(c && c.id)).filter(Boolean)
      : [];

    const reply = await sendBridgeRequest('get', {
      rpId,
      challenge: bufferToBase64Url(pk.challenge),
      allowCredentials,
    });

    if (reply && reply.ok && reply.credential) {
      return makeAssertionCredential(reply.credential);
    }
    return origGet(options);
  };
})();

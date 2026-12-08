import React, { useEffect, useMemo, useRef, useState } from 'react';

/**
 * Handshake nonce from the Web Crypto CSPRNG. Never fall back to Math.random(): it is not a
 * cryptographic generator, and this value is what binds the token handoff to this frame instance.
 */
function createHandshakeNonce() {
  const webCrypto = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
  if (webCrypto && typeof webCrypto.randomUUID === 'function') {
    return webCrypto.randomUUID(); // secure contexts (https, localhost) only
  }
  if (webCrypto && typeof webCrypto.getRandomValues === 'function') {
    const bytes = webCrypto.getRandomValues(new Uint8Array(16)); // also on plain http
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }
  return null; // the component fails closed instead of using a guessable value
}

/**
 * IsolatedSecureFrame (Parent SaaS Component)
 *
 * Mounts a sensitive form hosted on a separate origin (e.g. https://sandbox.example-secure.net)
 * inside a strictly sandboxed iframe, performs a nonce-bound postMessage handshake to hand off
 * a short-lived single-use frame token, and receives ONLY non-sensitive receipt events back.
 *
 * Callback props may be inline arrow functions: they are read through refs, so a parent
 * re-render does not mint a new frame token or reload the iframe. A token is fetched once per
 * (sandboxOrigin, framePath): a new framePath loads a new document and gets a new token. To mint
 * a token for another purpose on the SAME path, remount: <IsolatedSecureFrame key={purpose} ... />
 * (a remount also gets a fresh handshake nonce).
 */
export default function IsolatedSecureFrame({
  sandboxOrigin,
  framePath = '/form',
  fetchFrameToken,
  title = 'Secure Isolated Form',
  height = 420,
  onSubmitted,
  onError,
}) {
  const iframeRef = useRef(null);
  const tokenRef = useRef(null);
  const [status, setStatus] = useState('loading');
  // useState, not useMemo: React may drop memoized values, and the nonce must stay fixed
  // for the whole lifetime of the frame.
  const [handshakeNonce] = useState(createHandshakeNonce);

  // Latest-callback refs. With the callbacks in effect deps, every parent render that passed
  // new closures re-ran the token effect: a fresh token was minted and the form reloaded.
  const fetchFrameTokenRef = useRef(fetchFrameToken);
  const onSubmittedRef = useRef(onSubmitted);
  const onErrorRef = useRef(onError);
  useEffect(() => {
    fetchFrameTokenRef.current = fetchFrameToken;
    onSubmittedRef.current = onSubmitted;
    onErrorRef.current = onError;
  });

  const normalizedOrigin = useMemo(
    () => String(sandboxOrigin || '').replace(/\/+$/, ''),
    [sandboxOrigin]
  );

  const frameUrl = useMemo(() => {
    const path = framePath.startsWith('/') ? framePath : `/${framePath}`;
    const sep = path.includes('?') ? '&' : '?';
    return `${normalizedOrigin}${path}${sep}nonce=${encodeURIComponent(handshakeNonce)}`;
  }, [normalizedOrigin, framePath, handshakeNonce]);

  useEffect(() => {
    if (!handshakeNonce) {
      setStatus('error');
      if (onErrorRef.current) {
        onErrorRef.current(new Error('Web Crypto API unavailable: refusing a guessable handshake nonce.'));
      }
      return undefined;
    }
    let cancelled = false;
    (async () => {
      try {
        setStatus('loading');
        const issued = await fetchFrameTokenRef.current();
        if (cancelled) return;
        tokenRef.current = issued?.token || null;
        setStatus('ready');
      } catch (err) {
        if (cancelled) return;
        setStatus('error');
        if (onErrorRef.current) onErrorRef.current(err);
      }
    })();
    return () => {
      cancelled = true;
      tokenRef.current = null;
    };
    // framePath is a dependency: the new document behind a new path needs its own token
    // (the previous one was handed off and cleared), else the frame waits forever.
  }, [normalizedOrigin, framePath, handshakeNonce]);

  useEffect(() => {
    const handleMessage = (event) => {
      // STRICT: Verify BOTH exact origin and exact iframe Window reference!
      if (event.origin !== normalizedOrigin) return;
      if (!iframeRef.current || event.source !== iframeRef.current.contentWindow) return;

      const data = event.data;
      if (!data || typeof data !== 'object') return;

      if (data.type === 'SANDBOX_READY' && data.nonce === handshakeNonce && tokenRef.current) {
        iframeRef.current.contentWindow.postMessage(
          { type: 'INIT_FRAME_TOKEN', token: tokenRef.current, nonce: handshakeNonce },
          normalizedOrigin
        );
        // Clear token reference in parent memory immediately after handoff
        tokenRef.current = null;
        setStatus('connected');
        return;
      }

      if (data.type === 'SANDBOX_SUBMITTED' && data.nonce === handshakeNonce) {
        setStatus('submitted');
        if (onSubmittedRef.current) onSubmittedRef.current(data.receipt || {});
        return;
      }

      if (data.type === 'SANDBOX_ERROR' && data.nonce === handshakeNonce) {
        if (onErrorRef.current) onErrorRef.current(new Error(data.message || 'Sandbox submission failed'));
      }
    };

    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [normalizedOrigin, handshakeNonce]);

  if (status === 'error') {
    return (
      <div role="alert" style={{ padding: 16, borderRadius: 10, border: '1px solid #ef4444' }}>
        보안 격리 프레임을 초기화하지 못했습니다. 페이지를 새로고침해 주세요.
      </div>
    );
  }

  return (
    <iframe
      ref={iframeRef}
      src={status === 'loading' ? 'about:blank' : frameUrl}
      title={title}
      sandbox="allow-scripts allow-forms allow-same-origin"
      referrerPolicy="no-referrer"
      style={{
        width: '100%',
        height,
        border: '1px solid rgba(148, 163, 184, 0.25)',
        borderRadius: 12,
      }}
    />
  );
}

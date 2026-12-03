import React, { useEffect, useMemo, useRef, useState } from 'react';

/**
 * IsolatedSecureFrame (Parent SaaS Component)
 *
 * Mounts a sensitive form hosted on a separate origin (e.g. https://sandbox.example-secure.net)
 * inside a strictly sandboxed iframe, performs a nonce-bound postMessage handshake to hand off
 * a short-lived single-use frame token, and receives ONLY non-sensitive receipt events back.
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

  const normalizedOrigin = useMemo(
    () => String(sandboxOrigin || '').replace(/\/+$/, ''),
    [sandboxOrigin]
  );

  const handshakeNonce = useMemo(() => {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
      return crypto.randomUUID();
    }
    return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
  }, []);

  const frameUrl = useMemo(() => {
    const path = framePath.startsWith('/') ? framePath : `/${framePath}`;
    const sep = path.includes('?') ? '&' : '?';
    return `${normalizedOrigin}${path}${sep}nonce=${encodeURIComponent(handshakeNonce)}`;
  }, [normalizedOrigin, framePath, handshakeNonce]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        setStatus('loading');
        const issued = await fetchFrameToken();
        if (cancelled) return;
        tokenRef.current = issued?.token || null;
        setStatus('ready');
      } catch (err) {
        if (cancelled) return;
        setStatus('error');
        if (onError) onError(err);
      }
    })();
    return () => {
      cancelled = true;
      tokenRef.current = null;
    };
  }, [fetchFrameToken, onError]);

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
        if (onSubmitted) onSubmitted(data.receipt || {});
        return;
      }

      if (data.type === 'SANDBOX_ERROR' && data.nonce === handshakeNonce) {
        if (onError) onError(new Error(data.message || 'Sandbox submission failed'));
      }
    };

    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [normalizedOrigin, handshakeNonce, onSubmitted, onError]);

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

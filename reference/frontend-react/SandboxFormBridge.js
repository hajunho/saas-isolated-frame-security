/**
 * SandboxFormBridge (Child Sandbox Origin Helper)
 *
 * Runs INSIDE https://sandbox.example-secure.net.
 * - Accepts INIT_FRAME_TOKEN ONLY from the exact expected parentOrigin + matching nonce.
 * - Keeps the token strictly in closure/state memory (never localStorage or cookies).
 * - Sends ONLY non-sensitive completion receipts back to parentOrigin.
 */
export function createSandboxFormBridge({ expectedParentOrigin, onTokenReady }) {
  const normalizedParent = String(expectedParentOrigin || '').replace(/\/+$/, '');
  const nonce = new URLSearchParams(window.location.search).get('nonce') || '';
  let token = null;

  const listener = (event) => {
    if (event.origin !== normalizedParent || event.source !== window.parent) return;
    if (event.data?.type === 'INIT_FRAME_TOKEN' && event.data?.nonce === nonce && typeof event.data?.token === 'string') {
      token = event.data.token;
      if (onTokenReady) onTokenReady(token);
    }
  };

  window.addEventListener('message', listener);
  window.parent.postMessage({ type: 'SANDBOX_READY', nonce }, normalizedParent);

  return {
    getToken() {
      return token;
    },
    consumeToken() {
      const current = token;
      token = null;
      return current;
    },
    notifySubmitted(receipt) {
      // Never include raw passwords, API keys, or PII in receipt!
      window.parent.postMessage({ type: 'SANDBOX_SUBMITTED', nonce, receipt }, normalizedParent);
    },
    notifyError(message) {
      window.parent.postMessage({ type: 'SANDBOX_ERROR', nonce, message }, normalizedParent);
    },
    destroy() {
      token = null;
      window.removeEventListener('message', listener);
    },
  };
}

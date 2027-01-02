"use strict";

/**
 * Offline zero-dependency preview mirroring SecureStageAnimation.Core.Anamorphic3DPlanner.
 * Enforces hard duration cap (950ms / watchdog 1500ms), Esc instant abort, reduced-motion opt-out,
 * and pre-capture sensitive region redaction without innerHTML, eval, or network calls.
 */
(function initSecureStagePreview() {
  const TOTAL_DURATION_MS = 950;
  const WATCHDOG_MS = 1500;
  const FOCAL_DEPTH_PX = 1050;
  const OMEGA = 15.5;
  const ZETA = 0.78;
  const MAX_POP_Z = 160;

  const stageOverlay = document.getElementById("stage-overlay");
  const recessedBox = document.getElementById("recessed-box");
  const referenceRim = document.getElementById("reference-rim");
  const sensitiveBox = document.getElementById("sensitive-box");
  const slices = Array.from(document.querySelectorAll(".slice"));

  const btnAssemble = document.getElementById("btn-assemble");
  const btnExplode = document.getElementById("btn-explode");
  const btnAbort = document.getElementById("btn-abort");
  const chkDebug = document.getElementById("chk-debug");
  const chkRedact = document.getElementById("chk-redact");
  const chkReduced = document.getElementById("chk-reduced");

  const tPhase = document.getElementById("t-phase");
  const tElapsed = document.getElementById("t-elapsed");
  const tOwner = document.getElementById("t-owner");
  const tOverlay = document.getElementById("t-overlay");
  const tBuffer = document.getElementById("t-buffer");

  let rafId = 0;
  let activeRun = false;

  function clamp(v, lo, hi) {
    return Math.min(hi, Math.max(lo, v));
  }

  function dampedSpring(u) {
    if (u <= 0) return 0;
    if (u >= 1) return 1;
    const root = Math.sqrt(1 - ZETA * ZETA);
    const omegaD = OMEGA * root;
    const evalRaw = (x) =>
      1 - Math.exp(-ZETA * OMEGA * x) * (Math.cos(omegaD * x) + (ZETA / root) * Math.sin(omegaD * x));
    return clamp(evalRaw(u) / Math.max(0.95, evalRaw(1)), -0.15, 1.15);
  }

  function getTrajectory(role, order) {
    const sign = order % 2 === 0 ? 1 : -1;
    switch (role) {
      case "HeaderBar":
        return { sx: 0, sy: -88, sz: 40, popZ: 88, rx: -14, ry: 0 };
      case "NavigationItem":
        return { sx: -118, sy: -12 * (order % 3), sz: 30, popZ: 92, rx: 4, ry: 18 };
      case "ToolCard":
        return { sx: 36 * sign, sy: 42, sz: -140, popZ: 128, rx: -10, ry: 11 * sign };
      case "WorkspaceCanvas":
        return { sx: 0, sy: 24, sz: -65, popZ: 18, rx: 3, ry: 0 };
      case "MascotEmblem":
        return { sx: 56, sy: -92, sz: 60, popZ: 152, rx: -12, ry: -16 };
      default:
        return { sx: 0, sy: 0, sz: -80, popZ: 60, rx: 0, ry: 0 };
    }
  }

  function classifyPhase(p) {
    if (p < 0.08) return "HANDOFF_HOLD";
    if (p < 0.22) return "DEPTH_RECESS";
    if (p < 0.45) return "FRAME_BREAK_POP";
    if (p < 0.88) return "STAGGERED_ASSEMBLY";
    return "ATOMIC_LOCK";
  }

  function setStatus(el, text, cls) {
    el.textContent = text;
    el.className = cls || "";
  }

  function resetToAtomicRest(reasonLabel) {
    if (rafId !== 0) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    activeRun = false;
    recessedBox.style.opacity = "0";
    referenceRim.style.opacity = "0";
    sensitiveBox.classList.remove("redacted");

    for (const el of slices) {
      el.style.transform = "none";
      el.style.opacity = "1";
      el.style.boxShadow = "";
    }

    setStatus(tPhase, reasonLabel, reasonLabel.startsWith("ABORT") ? "danger" : "ok");
    setStatus(tOwner, "VISIBLE (Alpha 255)", "ok");
    setStatus(tOverlay, "DESTROYED", "");
    setStatus(tBuffer, "ZERO-WIPED", "ok");
  }

  function renderFrame(elapsedMs, mode) {
    const progress = clamp(elapsedMs / TOTAL_DURATION_MS, 0, 1);
    const phase = classifyPhase(progress);

    setStatus(tPhase, phase, "");
    tElapsed.textContent = `${Math.round(elapsedMs)} ms / ${TOTAL_DURATION_MS} ms`;
    setStatus(tOwner, "HIDDEN (LWA_ALPHA=0)", "warn");
    setStatus(tOverlay, "CLICK-THROUGH ACTIVE", "");
    setStatus(tBuffer, chkRedact.checked ? "REDACTED IN-RAM" : "IN-RAM", chkRedact.checked ? "ok" : "warn");

    const recessOpacity =
      progress <= 0.06 || progress >= 0.94
        ? 0
        : progress < 0.20
          ? (progress - 0.06) / 0.14
          : progress > 0.78
            ? (0.94 - progress) / 0.16
            : 1;
    recessedBox.style.opacity = String(recessOpacity);

    const rimOpacity =
      progress <= 0.02 || progress >= 0.96
        ? 0
        : progress < 0.12
          ? (progress - 0.02) / 0.10
          : progress > 0.84
            ? (0.96 - progress) / 0.12
            : 0.92;
    referenceRim.style.opacity = String(rimOpacity);

    if (chkRedact.checked) {
      sensitiveBox.classList.add("redacted");
    } else {
      sensitiveBox.classList.remove("redacted");
    }

    const maxOrder = 7;
    for (const el of slices) {
      const role = el.getAttribute("data-role") || "ToolCard";
      const order = Number(el.getAttribute("data-order") || "1");

      if (progress >= 0.96 || (mode === "explode" && progress <= 0.08)) {
        el.style.transform = "none";
        el.style.opacity = "1";
        el.style.boxShadow = "";
        continue;
      }

      const tr = getTrajectory(role, order);
      const popZ = clamp(tr.popZ, -MAX_POP_Z, MAX_POP_Z);
      let ox = 0;
      let oy = 0;
      let oz = 0;
      let rx = 0;
      let ry = 0;
      let scale = 1;
      let opacity = 1;
      let seamGlow = 0;

      if (mode === "explode" && progress < 0.28) {
        const t = clamp((progress - 0.08) / 0.20, 0, 1);
        const ease = 1 - Math.pow(1 - t, 3);
        ox = tr.sx * 0.72 * ease;
        oy = tr.sy * 0.72 * ease;
        oz = popZ * ease;
        rx = tr.rx * ease;
        ry = tr.ry * ease;
        scale = 1 + (oz / FOCAL_DEPTH_PX) * 0.18;
      } else {
        const start = mode === "explode" ? 0.28 : 0.08;
        const delay = start + (order / maxOrder) * 0.34;
        const windowSpan = Math.max(0.24, 0.95 - delay);
        const u = clamp((progress - delay) / windowSpan, 0, 1);
        const spring = dampedSpring(u);
        const rem = 1 - spring;
        const popArc = Math.sin(u * Math.PI) * Math.pow(1 - u, 0.55);

        ox = tr.sx * rem;
        oy = tr.sy * rem;
        oz = clamp(tr.sz * rem + popZ * popArc, -MAX_POP_Z, MAX_POP_Z);
        rx = tr.rx * rem;
        ry = tr.ry * rem;
        scale = clamp(1 + (oz / FOCAL_DEPTH_PX) * 0.20, 0.80, 1.25);
        opacity = mode === "explode" ? 1 : clamp(u * 2.8, 0, 1);
        if (u >= 0.82 && u < 0.99) {
          seamGlow = Math.sin(((u - 0.82) / 0.17) * Math.PI) * 0.75;
        }
      }

      const posZ = Math.max(0, oz);
      const sx = (posZ * 0.18).toFixed(1);
      const sy = (posZ * 0.28).toFixed(1);
      const blur = posZ > 0.5 ? (4 + posZ * 0.24).toFixed(1) : "0";
      const shOpacity = posZ > 0.5 ? clamp(0.10 + (posZ / MAX_POP_Z) * 0.32, 0, 0.48).toFixed(2) : "0";

      el.style.transform =
        `translate3d(${ox.toFixed(1)}px, ${oy.toFixed(1)}px, ${oz.toFixed(1)}px) ` +
        `rotateX(${rx.toFixed(1)}deg) rotateY(${ry.toFixed(1)}deg) scale(${scale.toFixed(3)})`;
      el.style.opacity = opacity.toFixed(3);
      el.style.boxShadow =
        seamGlow > 0.05
          ? `0 0 ${(18 * seamGlow).toFixed(1)}px rgba(34, 211, 238, ${(0.55 * seamGlow).toFixed(2)})`
          : posZ > 0.5
            ? `${sx}px ${sy}px ${blur}px rgba(2, 6, 23, ${shOpacity})`
            : "";
    }
  }

  function startAnimation(mode) {
    if (chkReduced.checked || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      tElapsed.textContent = "0 ms / 950 ms";
      resetToAtomicRest("SKIPPED (REDUCED MOTION)");
      return;
    }

    if (activeRun) {
      resetToAtomicRest("ABORTED (RE-ENTRANCY)");
    }

    activeRun = true;
    const startTs = performance.now();

    function tick(now) {
      if (!activeRun) return;
      const elapsed = now - startTs;

      if (elapsed > WATCHDOG_MS) {
        resetToAtomicRest("ABORTED (WATCHDOG)");
        return;
      }

      renderFrame(elapsed, mode);

      if (elapsed >= TOTAL_DURATION_MS) {
        tElapsed.textContent = `${TOTAL_DURATION_MS} ms / ${TOTAL_DURATION_MS} ms`;
        resetToAtomicRest("DISPOSED (ATOMIC RESTORE)");
        return;
      }

      rafId = requestAnimationFrame(tick);
    }

    rafId = requestAnimationFrame(tick);
  }

  btnAssemble.addEventListener("click", () => startAnimation("assemble"));
  btnExplode.addEventListener("click", () => startAnimation("explode"));
  btnAbort.addEventListener("click", () => resetToAtomicRest("ABORTED (ESC / USER)"));

  chkDebug.addEventListener("change", () => {
    stageOverlay.classList.toggle("debug-visible", chkDebug.checked);
  });

  window.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && activeRun) {
      resetToAtomicRest("ABORTED (ESC KEY)");
    }
  });

  window.addEventListener("blur", () => {
    if (activeRun) {
      resetToAtomicRest("ABORTED (FOCUS LOST)");
    }
  });

  resetToAtomicRest("READY");
})();

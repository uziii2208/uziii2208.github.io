/**
 * ─────────────────────────────────────────────────────────────
 * uziii2208 // Field Dispatch Modal Engine (notice-modal.js)
 * Author: @uziii2208
 *
 * Architecture:
 *  - Asymmetric Hardware Rail + Pure Editorial Stage (2027+ UI)
 *  - Channel 01: Domain Relocation (0pwn0.github.io -> uziii2208.github.io)
 *  - Channel 02: Operator Dispatch Queue (2033210856@huit.edu.vn)
 *  - Cursor-reactive specular rim lighting (--mx / --my)
 *  - Smooth sliding rail spine indicator & kinetic decode effect
 *  - Audio SFX integration, keyboard navigation (ESC, ←/→, 1/2) & touch swipe
 * ─────────────────────────────────────────────────────────────
 */

(function () {
  'use strict';

  const AUTHOR_EMAIL = '2033210856@huit.edu.vn';
  const PRIMARY_URL = 'https://uziii2208.github.io';
  const NOTICE_SEEN_KEY = 'uziii_notice_seen_v1';
  const DECODE_GLYPHS = '0123456789ABCDEF_/<>#*';

  const VECTORS = {
    '0day': {
      tag: '[0DAY_CVE]',
      name: '0-day & CVE Vulnerability Research',
      cta: 'TRANSMIT DISPATCH',
      isChill: false
    },
    'ctf': {
      tag: '[HTB_CTF]',
      name: 'HackTheBox & CTF Deep-Dive Writeups',
      cta: 'TRANSMIT DISPATCH',
      isChill: false
    },
    'tool': {
      tag: '[EXPLOIT_DEV]',
      name: 'Exploit Dev & Security Tooling',
      cta: 'TRANSMIT DISPATCH',
      isChill: false
    },
    'chill': {
      tag: '[RECHARGE]',
      name: 'Stand Down & Recharge Bandwidth',
      cta: 'SEND RECHARGE NOTE',
      isChill: true
    }
  };

  let currentNoticeLayer = 1;
  let noticeAutoShownThisPage = false;
  let viewedChannels = { 1: true, 2: false };
  let pixelGlyphIndex = 0;
  let activeDecodeRaf = null;
  let pointerRaf = null;
  let copyEmailTimer = null;
  let copyNodeTimer = null;
  let listenersBound = false;

  const PIXEL_GLYPHS = [
    // 0: Diamond Beacon
    [
      '',        '',      'pulse-a', '',      '',
      '',        'dim',   '',        'dim',   '',
      'pulse-b', '',      'on',      '',      'pulse-b',
      '',        'dim',   '',        'dim',   '',
      '',        '',      'pulse-a', '',      ''
    ],
    // 1: 8-bit Mini Cyber Drone (matches app.js RETRO_SPRITES[2])
    [
      'pulse-a', '',      '',        '',      'pulse-a',
      '',        'dim',   '',        'dim',   '',
      'on',      'dim',   'on',      'dim',   'on',
      'on',      'on',    'on',      'on',    'on',
      '',        'pulse-b','',       'pulse-b',''
    ],
    // 2: Precision Target Crosshair
    [
      'dim',     '',      'pulse-a', '',      'dim',
      '',        '',      'dim',     '',      '',
      'pulse-b', 'dim',   'on',      'dim',   'pulse-b',
      '',        '',      'dim',     '',      '',
      'dim',     '',      'pulse-a', '',      'dim'
    ]
  ];

  const prefersReducedMotion = () =>
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function safePlaySound(type) {
    if (typeof window.playCyberSound === 'function') {
      try {
        window.playCyberSound(type);
      } catch (_) {}
    }
  }

  function safeToast(msg) {
    if (typeof window.showToast === 'function') {
      try {
        window.showToast(msg);
      } catch (_) {}
    }
  }

  function buildMailtoHref(topicKey) {
    const vec = VECTORS[topicKey] || VECTORS['0day'];
    if (topicKey === 'chill') {
      const subject = encodeURIComponent('[OPERATOR TRANSMISSION] Stand Down Authorization & Energy Recharging');
      const body = encodeURIComponent(
        'Attention Operator @uziii2208,\n\n' +
        'Acknowledged your advisory regarding reduced publication bandwidth. Take time to stand down, recharge, and refactor operational capacity.\n\n' +
        'Looking forward to upcoming high-impact 0-day disclosures and offensive research releases.\n\n' +
        'Respectfully,\nSecurity Researcher / Reader'
      );
      return `mailto:${AUTHOR_EMAIL}?subject=${subject}&body=${body}`;
    }

    const subject = encodeURIComponent(`[RESEARCH DEMAND // uziii2208] Requesting priority write-up on: ${vec.name}`);
    const body = encodeURIComponent(
      `Attention Operator @uziii2208,\n\n` +
      `Following your advisory dispatch, I am submitting a priority telemetry request for research on: ${vec.name}.\n\n` +
      `Please queue this topic for upcoming technical disclosure and write-up deployment.\n\n` +
      `Operator Handle / Security Researcher`
    );
    return `mailto:${AUTHOR_EMAIL}?subject=${subject}&body=${body}`;
  }

  /**
   * Race-safe subtle hacker decode effect on the crimson accent line
   */
  function decodeAccentLine(el, duration = 360) {
    if (!el || prefersReducedMotion()) return;
    if (activeDecodeRaf) {
      cancelAnimationFrame(activeDecodeRaf);
      activeDecodeRaf = null;
    }

    const finalText = el.getAttribute('data-final') || el.textContent.trim();
    el.setAttribute('data-final', finalText);
    const start = performance.now();

    function tick(now) {
      const progress = Math.min(1, (now - start) / duration);
      const locked = Math.floor(progress * finalText.length);
      let out = '';
      for (let i = 0; i < finalText.length; i++) {
        const ch = finalText[i];
        if (ch === ' ' || i < locked) {
          out += ch;
        } else {
          out += DECODE_GLYPHS[(Math.floor(now / 32) + i * 7) % DECODE_GLYPHS.length];
        }
      }
      el.textContent = out;

      if (progress < 1) {
        activeDecodeRaf = requestAnimationFrame(tick);
      } else {
        el.textContent = finalText;
        activeDecodeRaf = null;
      }
    }

    activeDecodeRaf = requestAnimationFrame(tick);
  }

  /**
   * Build 5x5 crisp pixel radar glyph (honors uziii2208's 8-bit DNA; click cycles pattern)
   */
  function getPixelMatrixHTML(idx = 0) {
    const pattern = PIXEL_GLYPHS[idx % PIXEL_GLYPHS.length];
    return `<button type="button" id="notice-pixel-matrix" class="notice-pixel-matrix" onclick="cycleNoticePixelGlyph()" title="Cycle 8-bit signal glyph" aria-label="Cycle 8-bit signal glyph">${pattern
      .map(cls => `<span class="px${cls ? ' ' + cls : ''}"></span>`)
      .join('')}</button>`;
  }

  function cycleNoticePixelGlyph() {
    pixelGlyphIndex = (pixelGlyphIndex + 1) % PIXEL_GLYPHS.length;
    const el = document.getElementById('notice-pixel-matrix');
    if (!el) return;
    const pattern = PIXEL_GLYPHS[pixelGlyphIndex];
    el.innerHTML = pattern.map(cls => `<span class="px${cls ? ' ' + cls : ''}"></span>`).join('');
    safePlaySound('pop');
  }

  /**
   * Canonical Modal Markup
   */
  function getCyberNoticeModalHTML() {
    const initialMailto = buildMailtoHref('0day');
    return `
    <div class="cyber-notice-dialog" onclick="event.stopPropagation()">
      <div class="notice-top-rule" aria-hidden="true"></div>
      <div class="notice-specular-rim" aria-hidden="true"></div>
      <span class="notice-reg-mark reg-bl" aria-hidden="true">+</span>
      <span class="notice-reg-mark reg-br" aria-hidden="true">+</span>

      <!-- ─── LEFT RAIL: TACTILE HARDWARE INDEX SPINE ─── -->
      <aside class="notice-rail">
        <div class="notice-rail-head">
          <div class="notice-brand-cluster">
            ${getPixelMatrixHTML()}
            <div class="notice-brand-meta">
              <span class="notice-channel-id">CH <span class="id-accent">//</span> 0x0D</span>
              <span class="notice-channel-sub">FIELD DISPATCH</span>
            </div>
          </div>

          <button type="button" class="notice-close-btn notice-close-mobile" onclick="closeCyberNoticeModal()" aria-label="Close Notice (ESC)" title="Close (ESC)">
            <svg class="notice-close-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <line x1="18" y1="6" x2="6" y2="18"></line>
              <line x1="6" y1="6" x2="18" y2="18"></line>
            </svg>
          </button>
        </div>

        <div class="notice-channel-nav" role="tablist" aria-label="Dispatch Channels">
          <div id="notice-rail-glider" class="notice-rail-glider" aria-hidden="true"></div>

          <button type="button" id="notice-tab-1" class="notice-tab active" onclick="switchNoticeLayer(1)" role="tab" aria-selected="true" aria-controls="notice-layer-1">
            <div class="notice-tab-top">
              <span class="tab-index">01</span>
              <span class="notice-tab-pill">301</span>
            </div>
            <span class="notice-tab-title">Domain Relocation</span>
            <span class="notice-tab-meta">0pwn0 → uziii2208</span>
          </button>

          <button type="button" id="notice-tab-2" class="notice-tab" onclick="switchNoticeLayer(2)" role="tab" aria-selected="false" aria-controls="notice-layer-2">
            <div class="notice-tab-top">
              <span class="tab-index">02</span>
              <span id="notice-unread-pip" class="notice-unread-pip">NEW</span>
            </div>
            <span class="notice-tab-title">Operator Dispatch</span>
            <span class="notice-tab-meta">@uziii2208 // queue</span>
          </button>
        </div>

        <div class="notice-rail-meta">
          <div class="rail-progress-block">
            <div class="rail-progress-head">
              <span>CHANNEL</span>
              <span id="rail-progress-count" class="rail-progress-count">01 / 02</span>
            </div>
            <div class="rail-progress-track" aria-hidden="true">
              <span id="rail-progress-fill" class="rail-progress-fill"></span>
            </div>
          </div>
          <div class="rail-spec-row">
            <span class="rail-spec-key">NODE</span>
            <span class="rail-spec-val"><span class="rail-live-dot" aria-hidden="true"></span>uziii2208.github.io</span>
          </div>
          <div class="rail-keys-hint">
            <kbd>←</kbd><kbd>→</kbd><span>switch</span>
            <span aria-hidden="true">·</span>
            <kbd>ESC</kbd><span>enter</span>
          </div>
        </div>
      </aside>

      <!-- ─── RIGHT STAGE: PURE EDITORIAL VIEWPORT ─── -->
      <div class="notice-stage" id="notice-stage">
        <div class="notice-stage-top">
          <div class="notice-stage-crumb" id="notice-stage-crumb">
            <span class="crumb-slash">//</span>
            <span class="crumb-text">01 — NODE RELOCATION</span>
          </div>
          <button type="button" class="notice-close-btn" onclick="closeCyberNoticeModal()" aria-label="Close Notice (ESC)" title="Close (ESC)">
            <span>ESC</span>
            <svg class="notice-close-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <line x1="18" y1="6" x2="6" y2="18"></line>
              <line x1="6" y1="6" x2="18" y2="18"></line>
            </svg>
          </button>
        </div>

        <div class="notice-layers-viewport">
          <!-- ─── CHANNEL 01: DOMAIN RELOCATION ─── -->
          <section id="notice-layer-1" class="notice-layer active" role="tabpanel" aria-labelledby="notice-tab-1">
            <h3 id="notice-dialog-title" class="notice-hero-title n-stagger">
              Research node moved.
              <span class="accent-line" data-final="uziii2208 is live.">uziii2208 is live.</span>
            </h3>

            <p class="notice-lead n-stagger">
              Legacy host <strong>0pwn0.github.io</strong> is permanently frozen. All new 0-day disclosures, exploit chains, and HTB / CTF write-ups now ship exclusively from <strong>uziii2208.github.io</strong>.
            </p>

            <!-- Kinetic Node Handoff Diagram -->
            <div class="notice-route-diagram n-stagger">
              <a href="https://0pwn0.github.io" target="_blank" rel="noopener noreferrer" class="route-node route-node--legacy" title="Open frozen legacy archive mirror (0pwn0.github.io)">
                <div class="route-node-top">
                  <span class="route-state route-state--archived">ARCHIVED</span>
                  <span class="route-action-hint">
                    MIRROR
                    <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <line x1="7" y1="17" x2="17" y2="7"></line>
                      <polyline points="7 7 17 7 17 17"></polyline>
                    </svg>
                  </span>
                </div>
                <div class="route-host">0pwn0.github.io</div>
                <div class="route-sub">Read-only legacy archive</div>
              </a>

              <div class="route-conduit" aria-hidden="true">
                <span class="route-conduit-code">301</span>
                <div class="route-conduit-rail">
                  <span class="route-conduit-packet"></span>
                </div>
                <span class="route-conduit-arrow">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
                    <polyline points="9 18 15 12 9 6"></polyline>
                  </svg>
                </span>
              </div>

              <button type="button" id="btn-copy-primary-node" class="route-node route-node--primary" onclick="copyPrimaryNodeUrl()" title="Copy new primary URL (https://uziii2208.github.io)">
                <div class="route-node-top">
                  <span class="route-state route-state--live">PRIMARY</span>
                  <span class="route-action-hint" id="copy-node-hint">COPY URL</span>
                </div>
                <div class="route-host">uziii2208.github.io</div>
                <div class="route-sub">Active CVEs &amp; write-ups</div>
              </button>
            </div>

            <!-- Editorial Protocol Strip -->
            <div class="notice-facts-strip n-stagger">
              <div class="notice-fact">
                <span class="fact-label">// STATUS</span>
                <span class="fact-val is-live">OPERATIONAL</span>
              </div>
              <div class="notice-fact">
                <span class="fact-label">// INTEL FEED</span>
                <span class="fact-val">0-DAYS · HTB · CTFs</span>
              </div>
              <div class="notice-fact">
                <span class="fact-label">// LEGACY HOST</span>
                <span class="fact-val is-accent">ARCHIVE ONLY</span>
              </div>
            </div>

            <!-- Stage Footer Actions -->
            <div class="notice-stage-footer n-stagger">
              <div class="notice-footer-left">
                <button type="button" class="btn-notice-ghost" onclick="closeCyberNoticeModal()">Enter console</button>
              </div>
              <button type="button" class="btn-notice-primary" onclick="switchNoticeLayer(2)">
                <span>OPERATOR DISPATCH</span>
                <svg class="btn-arrow-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <line x1="5" y1="12" x2="19" y2="12"></line>
                  <polyline points="12 5 19 12 12 19"></polyline>
                </svg>
              </button>
            </div>
          </section>

          <!-- ─── CHANNEL 02: OPERATOR DISPATCH ─── -->
          <section id="notice-layer-2" class="notice-layer" role="tabpanel" aria-labelledby="notice-tab-2">
            <h3 class="notice-hero-title n-stagger">
              Bandwidth throttled.
              <span class="accent-line" data-final="Queue is open.">Queue is open.</span>
            </h3>

            <div class="notice-author-note n-stagger">
              <p>
                Publication cadence is temporarily slowed down. Want a specific CVE breakdown, exploit chain, or walkthrough prioritized next? Pick a vector below and ping <span class="note-handle">@uziii2208</span> directly.
              </p>
            </div>

            <div class="dispatch-matrix-head n-stagger">
              <span class="dispatch-matrix-label"><span>//</span> SELECT PRIORITY VECTOR</span>
              <span id="dispatch-vector-tag" class="dispatch-vector-tag">[0DAY_CVE]</span>
            </div>

            <div class="urge-topics-grid n-stagger">
              <button type="button" class="urge-topic-btn active" onclick="selectUrgeTopic('0day', this)" data-topic="0-day &amp; CVE Vulnerability Research">
                <span class="topic-icon">
                  <svg class="topic-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon>
                  </svg>
                </span>
                <span class="topic-copy">
                  <span class="topic-name">0-Day &amp; CVE Research</span>
                  <span class="topic-sub">Disclosures &amp; PoCs</span>
                </span>
                <span class="topic-led" aria-hidden="true"></span>
              </button>

              <button type="button" class="urge-topic-btn" onclick="selectUrgeTopic('ctf', this)" data-topic="HackTheBox &amp; CTF Deep-Dive Writeups">
                <span class="topic-icon">
                  <svg class="topic-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"></path>
                    <line x1="4" y1="22" x2="4" y2="15"></line>
                  </svg>
                </span>
                <span class="topic-copy">
                  <span class="topic-name">HTB &amp; CTF Write-ups</span>
                  <span class="topic-sub">Deep-dive walkthroughs</span>
                </span>
                <span class="topic-led" aria-hidden="true"></span>
              </button>

              <button type="button" class="urge-topic-btn" onclick="selectUrgeTopic('tool', this)" data-topic="Exploit Dev &amp; Security Tooling">
                <span class="topic-icon">
                  <svg class="topic-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                  </svg>
                </span>
                <span class="topic-copy">
                  <span class="topic-name">Exploit Dev &amp; Tooling</span>
                  <span class="topic-sub">Custom harnesses</span>
                </span>
                <span class="topic-led" aria-hidden="true"></span>
              </button>

              <button type="button" class="urge-topic-btn vector-chill" onclick="selectUrgeTopic('chill', this)" data-topic="Stand Down &amp; Recharge Bandwidth">
                <span class="topic-icon">
                  <svg class="topic-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M18 8h1a4 4 0 0 1 0 8h-1"></path>
                    <path d="M2 8h16v9a4 4 0 0 1-4 4H6a4 4 0 0 1-4-4V8z"></path>
                    <line x1="6" y1="1" x2="6" y2="4"></line>
                    <line x1="10" y1="1" x2="10" y2="4"></line>
                    <line x1="14" y1="1" x2="14" y2="4"></line>
                  </svg>
                </span>
                <span class="topic-copy">
                  <span class="topic-name">Stand Down &amp; Recharge</span>
                  <span class="topic-sub">Take a breather</span>
                </span>
                <span class="topic-led" aria-hidden="true"></span>
              </button>
            </div>

            <!-- Integrated Direct Endpoint & Copy Bar -->
            <div class="dispatch-endpoint-bar n-stagger">
              <div class="endpoint-target">
                <span class="endpoint-prefix">TO</span>
                <span class="endpoint-email" title="Click to select email address">${AUTHOR_EMAIL}</span>
              </div>
              <button type="button" id="btn-copy-author-email" class="btn-copy-email" onclick="copyAuthorEmail()" aria-label="Copy operator email address">
                <svg class="copy-svg" id="copy-email-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                  <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
                </svg>
                <span id="copy-email-text">COPY</span>
              </button>
            </div>

            <!-- Stage Footer Actions -->
            <div class="notice-stage-footer n-stagger">
              <div class="notice-footer-left">
                <button type="button" class="btn-notice-ghost" onclick="switchNoticeLayer(1)">
                  <svg class="btn-arrow-svg is-prev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <line x1="19" y1="12" x2="5" y2="12"></line>
                    <polyline points="12 19 5 12 12 5"></polyline>
                  </svg>
                  <span>01</span>
                </button>
                <button type="button" class="btn-notice-text" onclick="closeCyberNoticeModal()">Close</button>
              </div>
              <a id="btn-send-urge-mail" href="${initialMailto}" class="btn-notice-primary" target="_blank" rel="noopener noreferrer">
                <span id="mail-btn-text">TRANSMIT DISPATCH</span>
                <svg class="btn-arrow-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <line x1="7" y1="17" x2="17" y2="7"></line>
                  <polyline points="7 7 17 7 17 17"></polyline>
                </svg>
              </a>
            </div>
          </section>
        </div>
      </div>
    </div>`;
  }

  /**
   * Align vertical sliding spine indicator with active tab
   */
  function updateRailGlider() {
    const glider = document.getElementById('notice-rail-glider');
    const activeTab = document.getElementById(`notice-tab-${currentNoticeLayer}`);
    if (!glider || !activeTab) return;
    if (window.innerWidth <= 740) return;

    glider.style.transform = `translateY(${activeTab.offsetTop}px)`;
    glider.style.height = `${activeTab.offsetHeight}px`;
  }

  /**
   * Bind cursor-reactive specular rim lighting & mobile swipe gestures
   */
  function bindInteractiveSurface(modal) {
    const dialog = modal.querySelector('.cyber-notice-dialog');
    if (!dialog || dialog.dataset.bound === '1') return;
    dialog.dataset.bound = '1';

    // Desktop specular light tracking
    dialog.addEventListener('pointermove', (e) => {
      if (e.pointerType !== 'mouse' || prefersReducedMotion()) return;
      if (pointerRaf) return;
      const clientX = e.clientX;
      const clientY = e.clientY;
      pointerRaf = requestAnimationFrame(() => {
        const rect = dialog.getBoundingClientRect();
        const x = clientX - rect.left;
        const y = clientY - rect.top;
        modal.style.setProperty('--mx', `${x.toFixed(1)}px`);
        modal.style.setProperty('--my', `${y.toFixed(1)}px`);
        pointerRaf = null;
      });
    });

    // Mobile horizontal swipe between Channel 01 & 02
    let touchStartX = 0;
    let touchStartY = 0;
    dialog.addEventListener('touchstart', (e) => {
      if (e.touches.length !== 1) return;
      touchStartX = e.touches[0].clientX;
      touchStartY = e.touches[0].clientY;
    }, { passive: true });

    dialog.addEventListener('touchend', (e) => {
      if (!e.changedTouches || !e.changedTouches.length) return;
      const dx = e.changedTouches[0].clientX - touchStartX;
      const dy = e.changedTouches[0].clientY - touchStartY;
      if (Math.abs(dx) > 54 && Math.abs(dx) > Math.abs(dy) * 1.4) {
        if (dx < 0 && currentNoticeLayer === 1) {
          switchNoticeLayer(2);
        } else if (dx > 0 && currentNoticeLayer === 2) {
          switchNoticeLayer(1);
        }
      }
    }, { passive: true });
  }

  /**
   * Ensure the canonical notice modal markup is mounted in the DOM
   */
  function ensureNoticeModalInDOM() {
    let modal = document.getElementById('cyber-notice-modal');
    if (!modal) {
      modal = document.createElement('div');
      modal.id = 'cyber-notice-modal';
      modal.className = 'cyber-notice-overlay';
      modal.setAttribute('role', 'dialog');
      modal.setAttribute('aria-modal', 'true');
      modal.setAttribute('aria-labelledby', 'notice-dialog-title');
      document.body.appendChild(modal);
    }

    modal.onclick = handleNoticeBackdropClick;

    if (!modal.querySelector('.notice-rail')) {
      modal.innerHTML = getCyberNoticeModalHTML();
    }

    bindInteractiveSurface(modal);
  }

  /**
   * Update navbar badge / Channel 02 unread pip once both channels have been viewed
   */
  function syncUnreadIndicators() {
    const pip = document.getElementById('notice-unread-pip');
    if (pip && viewedChannels[2]) {
      pip.classList.add('is-read');
      pip.textContent = 'READ';
    }
    if (viewedChannels[1] && viewedChannels[2]) {
      document.querySelectorAll('.nav-notice-btn').forEach(btn => {
        btn.classList.add('all-read');
      });
    }
  }

  /**
   * Open modal at specified channel (1 or 2)
   */
  function openCyberNoticeModal(layerIndex = 1) {
    ensureNoticeModalInDOM();
    const modal = document.getElementById('cyber-notice-modal');
    if (!modal) return;

    switchNoticeLayer(layerIndex, false);
    modal.classList.add('active');
    safePlaySound('open');

    requestAnimationFrame(() => {
      updateRailGlider();
      const activeAccent = modal.querySelector(`#notice-layer-${currentNoticeLayer} .accent-line`);
      if (activeAccent) decodeAccentLine(activeAccent, 380);
    });
  }

  function isHomePage() {
    const pathname = (window.location && window.location.pathname) ? window.location.pathname : '';
    const lowerPath = pathname.toLowerCase();
    if (lowerPath.includes('/post/') || lowerPath.endsWith('/post') || lowerPath.includes('404.html')) {
      return false;
    }
    if (document.body && (
      document.body.classList.contains('page-post') ||
      document.body.classList.contains('page-post-index') ||
      document.body.classList.contains('page-404')
    )) {
      return false;
    }
    return pathname === '/' || pathname === '' || lowerPath.endsWith('/index.html');
  }

  function hasSeenNoticeThisSession() {
    try {
      return sessionStorage.getItem(NOTICE_SEEN_KEY) === '1';
    } catch (_) {
      return false;
    }
  }

  function markNoticeSeenThisSession() {
    try {
      sessionStorage.setItem(NOTICE_SEEN_KEY, '1');
    } catch (_) {}
  }

  /**
   * Close modal (guarded against duplicate ESC handlers)
   */
  function closeCyberNoticeModal() {
    markNoticeSeenThisSession();
    const modal = document.getElementById('cyber-notice-modal');
    if (!modal || !modal.classList.contains('active')) return;
    modal.classList.remove('active');
    safePlaySound('close');
  }

  function handleNoticeBackdropClick(e) {
    if (e.target && e.target.id === 'cyber-notice-modal') {
      closeCyberNoticeModal();
    }
  }

  /**
   * Switch between Channel 01 (Domain Relocation) and Channel 02 (Operator Dispatch)
   */
  function switchNoticeLayer(layerIndex, playSound = true) {
    const target = layerIndex === 2 ? 2 : 1;
    const prev = currentNoticeLayer;
    const isGoingBack = target < prev;
    currentNoticeLayer = target;
    viewedChannels[target] = true;

    const layer1 = document.getElementById('notice-layer-1');
    const layer2 = document.getElementById('notice-layer-2');
    const tab1 = document.getElementById('notice-tab-1');
    const tab2 = document.getElementById('notice-tab-2');
    const crumb = document.getElementById('notice-stage-crumb');

    if (layer1 && layer2) {
      [layer1, layer2].forEach(l => l.classList.remove('active', 'from-prev'));
      const activeLayer = target === 1 ? layer1 : layer2;
      if (isGoingBack) activeLayer.classList.add('from-prev');
      activeLayer.classList.add('active');

      if (tab1) {
        tab1.classList.toggle('active', target === 1);
        tab1.setAttribute('aria-selected', target === 1 ? 'true' : 'false');
      }
      if (tab2) {
        tab2.classList.toggle('active', target === 2);
        tab2.setAttribute('aria-selected', target === 2 ? 'true' : 'false');
      }

      if (crumb) {
        const text = target === 1 ? '01 — NODE RELOCATION' : '02 — DIRECT DISPATCH QUEUE';
        crumb.innerHTML = `<span class="crumb-slash">//</span><span class="crumb-text">${text}</span>`;
      }

      const progressFill = document.getElementById('rail-progress-fill');
      const progressCount = document.getElementById('rail-progress-count');
      if (progressFill) progressFill.style.width = target === 1 ? '50%' : '100%';
      if (progressCount) progressCount.textContent = target === 1 ? '01 / 02' : '02 / 02';

      if (playSound && prev !== target) {
        const accent = activeLayer.querySelector('.accent-line');
        if (accent) decodeAccentLine(accent, 320);
      }
    }

    syncUnreadIndicators();
    requestAnimationFrame(updateRailGlider);

    if (playSound) {
      safePlaySound('click');
    }
  }

  /**
   * Select research priority vector inside Channel 02
   */
  function selectUrgeTopic(topicKey, btnEl) {
    const vec = VECTORS[topicKey] || VECTORS['0day'];
    const allBtns = document.querySelectorAll('.urge-topic-btn');
    allBtns.forEach(b => b.classList.remove('active'));
    if (btnEl) btnEl.classList.add('active');

    const mailBtn = document.getElementById('btn-send-urge-mail');
    const mailBtnText = document.getElementById('mail-btn-text');
    const vecTag = document.getElementById('dispatch-vector-tag');

    if (vecTag) {
      vecTag.textContent = vec.tag;
      vecTag.classList.toggle('is-chill', vec.isChill);
    }

    if (mailBtn) {
      mailBtn.href = buildMailtoHref(topicKey);
      mailBtn.classList.toggle('is-chill', vec.isChill);
    }

    if (mailBtnText) {
      mailBtnText.textContent = vec.cta;
    }

    if (topicKey === 'chill') {
      safeToast('[DISPATCH] Stand-down note armed. Recharge bandwidth authorized.');
    } else {
      safeToast(`[QUEUE] Armed priority vector: ${vec.name}`);
    }

    safePlaySound('pop');
  }

  /**
   * Copy helper with resilient fallback
   */
  function copyTextToClipboard(text, onSuccess) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(onSuccess).catch(() => {
        fallbackCopy(text, onSuccess);
      });
    } else {
      fallbackCopy(text, onSuccess);
    }
  }

  function fallbackCopy(text, onSuccess) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      onSuccess();
    } catch (_) {
      safeToast(text);
    }
    document.body.removeChild(ta);
  }

  /**
   * Copy operator email address
   */
  function copyAuthorEmail() {
    const btn = document.getElementById('btn-copy-author-email');
    const label = document.getElementById('copy-email-text');
    const svg = document.getElementById('copy-email-svg');

    copyTextToClipboard(AUTHOR_EMAIL, () => {
      safePlaySound('copy');
      safeToast(`[COPIED] ${AUTHOR_EMAIL}`);

      if (btn) btn.classList.add('is-copied');
      if (label) label.textContent = 'COPIED';
      if (svg) svg.innerHTML = '<polyline points="20 6 9 17 4 12"></polyline>';

      if (copyEmailTimer) clearTimeout(copyEmailTimer);
      copyEmailTimer = setTimeout(() => {
        if (btn) btn.classList.remove('is-copied');
        if (label) label.textContent = 'COPY';
        if (svg) {
          svg.innerHTML = '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>';
        }
      }, 2400);
    });
  }

  /**
   * Copy new primary node URL from Layer 01 diagram
   */
  function copyPrimaryNodeUrl() {
    const card = document.getElementById('btn-copy-primary-node');
    const hint = document.getElementById('copy-node-hint');

    copyTextToClipboard(PRIMARY_URL, () => {
      safePlaySound('copy');
      safeToast(`[COPIED] ${PRIMARY_URL}`);

      if (card) card.classList.add('is-copied');
      if (hint) hint.textContent = 'COPIED ✓';

      if (copyNodeTimer) clearTimeout(copyNodeTimer);
      copyNodeTimer = setTimeout(() => {
        if (card) card.classList.remove('is-copied');
        if (hint) hint.textContent = 'COPY URL';
      }, 2400);
    });
  }

  /**
   * Keyboard navigation & resize glider sync
   */
  function setupGlobalListeners() {
    if (listenersBound) return;
    listenersBound = true;

    window.addEventListener('keydown', (e) => {
      const modal = document.getElementById('cyber-notice-modal');
      if (!modal || !modal.classList.contains('active')) return;

      if (e.key === 'Escape') {
        closeCyberNoticeModal();
        return;
      }

      if (e.key === 'ArrowRight' || e.key === '2') {
        if (currentNoticeLayer !== 2) {
          e.preventDefault();
          switchNoticeLayer(2);
        }
      } else if (e.key === 'ArrowLeft' || e.key === '1') {
        if (currentNoticeLayer !== 1) {
          e.preventDefault();
          switchNoticeLayer(1);
        }
      }
    });

    window.addEventListener('resize', () => {
      const modal = document.getElementById('cyber-notice-modal');
      if (modal && modal.classList.contains('active')) {
        updateRailGlider();
      }
    });
  }

  /**
   * Main boot routine
   */
  function initNoticeModal() {
    document.documentElement.style.setProperty('--banner-h', '0px');
    ensureNoticeModalInDOM();
    setupGlobalListeners();

    if (!noticeAutoShownThisPage && isHomePage() && !hasSeenNoticeThisSession()) {
      noticeAutoShownThisPage = true;
      setTimeout(() => {
        if (!hasSeenNoticeThisSession()) {
          markNoticeSeenThisSession();
          openCyberNoticeModal(1);
        }
      }, 700);
    }
  }

  // Export public API
  window.initNoticeModal = initNoticeModal;
  window.openCyberNoticeModal = openCyberNoticeModal;
  window.closeCyberNoticeModal = closeCyberNoticeModal;
  window.switchNoticeLayer = switchNoticeLayer;
  window.selectUrgeTopic = selectUrgeTopic;
  window.copyAuthorEmail = copyAuthorEmail;
  window.copyPrimaryNodeUrl = copyPrimaryNodeUrl;
  window.cycleNoticePixelGlyph = cycleNoticePixelGlyph;
  window.handleNoticeBackdropClick = handleNoticeBackdropClick;
  window.dismissBanner = closeCyberNoticeModal;

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initNoticeModal);
  } else {
    initNoticeModal();
  }
})();

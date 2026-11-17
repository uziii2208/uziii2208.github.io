/**
 * ─────────────────────────────────────────────────────────────
 * uziii2208 // Cyber Notice Dual-Layer Popup System (notice-modal.js)
 * Author: @uziii2208
 *
 * Handles:
 *  - Layer 1: Official Domain Migration Notice (0pwn0.github.io -> uziii2208.github.io)
 *  - Layer 2: Operator Dispatch & Transmission (2033210856@huit.edu.vn)
 *  - Automatic popup on every web visit / access (450ms boot delay)
 *  - Audio feedback integration (Minecraft/Cyber SFX engine)
 *  - Interactive telemetry pills, mailto composer & instant email clipboard copy
 *  - Full keyboard accessibility (ESC, Arrow keys, TAB)
 * ─────────────────────────────────────────────────────────────
 */

(function () {
  'use strict';

  let currentNoticeLayer = 1;
  let noticeAutoShownThisPage = false;
  let activeUrgeTopic = {
    key: '0day',
    name: '0-day & CVE Vulnerability Research'
  };

  /**
   * Safe audio trigger using host app's playCyberSound
   */
  function safePlaySound(type) {
    if (typeof window.playCyberSound === 'function') {
      try {
        window.playCyberSound(type);
      } catch (err) {
        // ignore audio errors
      }
    }
  }

  /**
   * Safe toast trigger using host app's showToast
   */
  function safeToast(msg) {
    if (typeof window.showToast === 'function') {
      try {
        window.showToast(msg);
      } catch (err) {
        // ignore
      }
    }
  }

  /**
   * Full HTML markup for the Cyber Notice Modal
   */
  function getCyberNoticeModalHTML() {
    return `
    <div class="cyber-notice-dialog" onclick="event.stopPropagation()">
      <!-- Corner Laser Brackets & Chamfer Line -->
      <div class="notice-decor-line" aria-hidden="true"></div>
      <div class="notice-corner-bracket top-left" aria-hidden="true"></div>
      <div class="notice-corner-bracket top-right" aria-hidden="true"></div>
      <div class="notice-corner-bracket bottom-left" aria-hidden="true"></div>
      <div class="notice-corner-bracket bottom-right" aria-hidden="true"></div>

      <!-- Modal Header -->
      <div class="notice-header">
        <div class="notice-header-left">
          <span class="notice-status-dot"></span>
          <span class="notice-hud-freq">LIVE HUD // TRANSMISSION CH-0x0D</span>
        </div>
        <div class="notice-tabs" role="tablist">
          <button type="button" id="notice-tab-1" class="notice-tab active" onclick="switchNoticeLayer(1)" role="tab" aria-selected="true" aria-controls="notice-layer-1">
            <span class="tab-index">01</span>
            <span class="tab-label">DOMAIN MIGRATION</span>
          </button>
          <button type="button" id="notice-tab-2" class="notice-tab" onclick="switchNoticeLayer(2)" role="tab" aria-selected="false" aria-controls="notice-layer-2">
            <span class="tab-index">02</span>
            <span class="tab-label">OPERATOR DISPATCH</span>
            <span class="notice-pulse-badge">NEW</span>
          </button>
        </div>
        <button type="button" class="notice-close-btn" onclick="closeCyberNoticeModal()" aria-label="Close Notice (ESC)" title="Close (ESC)">
          <svg class="notice-close-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
        </button>
      </div>

      <!-- Modal Body -->
      <div class="notice-body">
        <!-- ─── LAYER 1: MIGRATION NOTICE ─── -->
        <div id="notice-layer-1" class="notice-layer active" role="tabpanel" aria-labelledby="notice-tab-1">
          <div class="notice-badge-row">
            <span class="notice-cyber-tag tag-sys">SYSTEM BROADCAST</span>
            <span class="notice-cyber-tag tag-alert">NODE MIGRATION</span>
            <span class="notice-layer-indicator">LAYER [01 / 02]</span>
          </div>

          <h3 id="notice-dialog-title" class="notice-title">OFFICIAL DOMAIN MIGRATION &amp; RESEARCH NODE RELOCATION</h3>

          <div class="notice-terminal-box">
            <div class="term-row"><span class="term-dim">&gt; OLD NODE :</span> <span class="term-strike">https://0pwn0.github.io</span> <span class="term-badge badge-warn">[ARCHIVED]</span></div>
            <div class="term-row"><span class="term-dim">&gt; NEW NODE :</span> <span class="term-highlight">https://uziii2208.github.io</span> <span class="term-badge badge-ok">[OPERATIONAL]</span></div>
            <div class="term-row"><span class="term-dim">&gt; PROTOCOL :</span> <span class="term-text">All active 0-day research, CVE disclosures &amp; write-ups are now hosted here.</span></div>
          </div>

          <p class="notice-desc">
            Legacy research node <strong>0pwn0.github.io</strong> is permanently archived and no longer receives active intelligence feeds. All technical vulnerability disclosures, exploit chains, weaponization analysis, and CTF walkthroughs have fully migrated to the primary operational node: <strong>uziii2208.github.io</strong>.
          </p>

          <div class="notice-ext-link-box">
            <span class="ext-prompt">Legacy Archive Mirror:</span>
            <a href="https://0pwn0.github.io" target="_blank" rel="noopener noreferrer" class="notice-ext-link">
              <span>https://0pwn0.github.io</span>
              <svg class="ext-arrow" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="7" y1="17" x2="17" y2="7"></line><polyline points="7 7 17 7 17 17"></polyline></svg>
            </a>
          </div>

          <div class="notice-actions-row">
            <button type="button" class="btn-notice-next" onclick="switchNoticeLayer(2)">
              <span>PROCEED: OPERATOR DISPATCH (LAYER 02)</span>
              <svg class="btn-arrow-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="5" y1="12" x2="19" y2="12"></line><polyline points="12 5 19 12 12 19"></polyline></svg>
            </button>
            <button type="button" class="btn-notice-dismiss" onclick="closeCyberNoticeModal()">ACKNOWLEDGE / ENTER CONSOLE</button>
          </div>
        </div>

        <!-- ─── LAYER 2: AUTHOR BROADCAST ─── -->
        <div id="notice-layer-2" class="notice-layer" role="tabpanel" aria-labelledby="notice-tab-2">
          <div class="notice-badge-row">
            <span class="notice-cyber-tag tag-admin">ADMIN TRANSMISSION</span>
            <span class="notice-cyber-tag tag-chill">OPERATOR: @uziii2208</span>
            <span class="notice-layer-indicator">LAYER [02 / 02]</span>
          </div>

          <h3 class="notice-title">INTERNAL DISPATCH // OPERATOR STATUS</h3>

          <div class="notice-quote-box">
            <div class="quote-prompt-tag">&gt; TRANSMISSION_PAYLOAD // DIRECT_MESSAGE:</div>
            <p class="quote-text">
              “Operational bandwidth has temporarily constrained blog publication frequency. If you want prioritized research releases or specific target walkthroughs, submit your telemetry and topic requests to <strong class="email-highlight">2033210856@huit.edu.vn</strong> for direct queue triage.”
            </p>
          </div>

          <!-- Interactive Urge Hub -->
          <div class="urge-hub">
            <div class="urge-hub-header">
              <span class="urge-tag">// OPERATOR DISPATCH QUEUE:</span>
              <span class="urge-hint">Select research vector to prioritize:</span>
            </div>

            <div class="urge-topics-grid">
              <button type="button" class="urge-topic-btn active" onclick="selectUrgeTopic('0day', this)" data-topic="0-day &amp; CVE Vulnerability Research">
                <span class="topic-icon">
                  <svg class="topic-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon></svg>
                </span>
                <span class="topic-name">Prioritize 0-Day &amp; CVE Research</span>
              </button>
              <button type="button" class="urge-topic-btn" onclick="selectUrgeTopic('ctf', this)" data-topic="HackTheBox &amp; CTF Deep-Dive Writeups">
                <span class="topic-icon">
                  <svg class="topic-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"></path><line x1="4" y1="22" x2="4" y2="15"></line></svg>
                </span>
                <span class="topic-name">HackTheBox &amp; CTF Walkthroughs</span>
              </button>
              <button type="button" class="urge-topic-btn" onclick="selectUrgeTopic('tool', this)" data-topic="Exploit Dev &amp; Security Tooling">
                <span class="topic-icon">
                  <svg class="topic-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
                </span>
                <span class="topic-name">Exploit Dev &amp; Custom Tooling</span>
              </button>
              <button type="button" class="urge-topic-btn" onclick="selectUrgeTopic('chill', this)" data-topic="Stand Down &amp; Recharge Bandwidth">
                <span class="topic-icon">
                  <svg class="topic-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 8h1a4 4 0 0 1 0 8h-1"></path><path d="M2 8h16v9a4 4 0 0 1-4 4H6a4 4 0 0 1-4-4V8z"></path><line x1="6" y1="1" x2="6" y2="4"></line><line x1="10" y1="1" x2="10" y2="4"></line><line x1="14" y1="1" x2="14" y2="4"></line></svg>
                </span>
                <span class="topic-name">Stand Down &amp; Recharge Bandwidth</span>
              </button>
            </div>

            <div class="urge-action-bar">
              <a id="btn-send-urge-mail" href="mailto:2033210856@huit.edu.vn?subject=%5BRESEARCH%20DEMAND%20%2F%2F%20uziii2208%5D%20Requesting%20priority%20write-up%20on%3A%200-day%20%26%20CVE%20Vulnerability%20Research&amp;body=Attention%20Operator%20%40uziii2208%2C%0A%0AFollowing%20your%20advisory%20dispatch%2C%20I%20am%20submitting%20a%20priority%20telemetry%20request%20for%20research%20on%3A%200-day%20%26%20CVE%20Vulnerability%20Research.%0A%0APlease%20queue%20this%20topic%20for%20upcoming%20technical%20disclosure%20and%20write-up%20deployment.%0A%0AOperator%20Handle%20%2F%20Security%20Researcher" class="btn-urge-mail" target="_blank" rel="noopener noreferrer">
                <span class="mail-icon">
                  <svg class="mail-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"></path><polyline points="22,6 12,13 2,6"></polyline></svg>
                </span>
                <span class="mail-btn-text">TRANSMIT RESEARCH DEMAND</span>
              </a>
              <button type="button" id="btn-copy-author-email" class="btn-copy-email" onclick="copyAuthorEmail()">
                <span class="copy-icon">
                  <svg class="copy-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
                </span>
                <span id="copy-email-text">COPY TELEMETRY: 2033210856@huit.edu.vn</span>
              </button>
            </div>
          </div>

          <div class="notice-actions-row">
            <button type="button" class="btn-notice-prev" onclick="switchNoticeLayer(1)">
              <svg class="btn-arrow-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="19" y1="12" x2="5" y2="12"></line><polyline points="12 19 5 12 12 5"></polyline></svg>
              <span>PREVIOUS: LAYER 01</span>
            </button>
            <button type="button" class="btn-notice-confirm" onclick="closeCyberNoticeModal()">
              <span>ACKNOWLEDGE DISPATCH / CLOSE (ESC)</span>
            </button>
          </div>
        </div>
      </div>

      <!-- Modal Footer Status Line -->
      <div class="notice-footer-hud">
        <span class="hud-item"><span class="hud-key">HOST:</span> uziii2208.github.io</span>
        <span class="hud-item"><span class="hud-key">SESSION:</span> LIVE_ACCESS</span>
        <span class="hud-item"><span class="hud-key">KEYBIND:</span> ESC to close, TAB/ARROWS to switch</span>
      </div>
    </div>`;
  }

  /**
   * Ensures the notice modal is in the DOM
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
      modal.onclick = handleNoticeBackdropClick;
      modal.innerHTML = getCyberNoticeModalHTML();
      document.body.appendChild(modal);
    }
  }

  /**
   * Opens the Cyber Notice Modal at specified layer (1 or 2)
   */
  function openCyberNoticeModal(layerIndex = 1) {
    ensureNoticeModalInDOM();
    const modal = document.getElementById('cyber-notice-modal');
    if (!modal) return;

    switchNoticeLayer(layerIndex, false);
    modal.classList.add('active');
    safePlaySound('open');
  }

  /**
   * Closes the Cyber Notice Modal
   */
  function closeCyberNoticeModal() {
    const modal = document.getElementById('cyber-notice-modal');
    if (modal) {
      modal.classList.remove('active');
    }
    safePlaySound('close');
  }

  /**
   * Backdrop click handler
   */
  function handleNoticeBackdropClick(e) {
    if (e.target && e.target.id === 'cyber-notice-modal') {
      closeCyberNoticeModal();
    }
  }

  /**
   * Switches between Layer 1 (Migration) and Layer 2 (Author Broadcast)
   */
  function switchNoticeLayer(layerIndex, playSound = true) {
    currentNoticeLayer = layerIndex;
    const layer1 = document.getElementById('notice-layer-1');
    const layer2 = document.getElementById('notice-layer-2');
    const tab1 = document.getElementById('notice-tab-1');
    const tab2 = document.getElementById('notice-tab-2');

    if (layer1 && layer2) {
      if (layerIndex === 1) {
        layer1.classList.add('active');
        layer2.classList.remove('active');
        if (tab1) {
          tab1.classList.add('active');
          tab1.setAttribute('aria-selected', 'true');
        }
        if (tab2) {
          tab2.classList.remove('active');
          tab2.setAttribute('aria-selected', 'false');
        }
      } else {
        layer1.classList.remove('active');
        layer2.classList.add('active');
        if (tab1) {
          tab1.classList.remove('active');
          tab1.setAttribute('aria-selected', 'false');
        }
        if (tab2) {
          tab2.classList.add('active');
          tab2.setAttribute('aria-selected', 'true');
        }
      }
    }

    if (playSound) {
      safePlaySound('click');
    }
  }

  /**
   * Topic selection inside Urge Hub
   */
  function selectUrgeTopic(topicKey, btnEl) {
    const allBtns = document.querySelectorAll('.urge-topic-btn');
    allBtns.forEach(b => b.classList.remove('active'));
    if (btnEl) btnEl.classList.add('active');

    const topicName = btnEl ? (btnEl.getAttribute('data-topic') || topicKey) : topicKey;
    activeUrgeTopic = { key: topicKey, name: topicName };

    const mailBtn = document.getElementById('btn-send-urge-mail');
    if (mailBtn) {
      let subject = '';
      let body = '';

      if (topicKey === 'chill') {
        subject = encodeURIComponent('[OPERATOR TRANSMISSION] Stand Down Authorization & Energy Recharging');
        body = encodeURIComponent(
          'Attention Operator @uziii2208,\n\n' +
          'Acknowledged your advisory regarding reduced publication bandwidth. Take time to stand down, recharge, and refactor operational capacity.\n\n' +
          'Looking forward to upcoming high-impact 0-day disclosures and offensive research releases.\n\n' +
          'Respectfully,\nSecurity Researcher / Reader'
        );
        safeToast('[TELEMETRY] Operator stand-down acknowledged. New research briefings scheduled soon.');
      } else {
        subject = encodeURIComponent(`[RESEARCH DEMAND // uziii2208] Requesting priority write-up on: ${topicName}`);
        body = encodeURIComponent(
          `Attention Operator @uziii2208,\n\n` +
          `Following your advisory dispatch, I am submitting a priority telemetry request for research on: ${topicName}.\n\n` +
          `Please queue this topic for upcoming technical disclosure and write-up deployment.\n\n` +
          `Operator Handle / Security Researcher`
        );
        safeToast(`[QUEUE UPDATED] Prioritized target: ${topicName}`);
      }

      mailBtn.href = `mailto:2033210856@huit.edu.vn?subject=${subject}&body=${body}`;
    }

    safePlaySound('pop');
  }

  /**
   * Fallback clipboard copy
   */
  function fallbackCopyText(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      safePlaySound('copy');
      safeToast(`[COPIED] ${text}`);
    } catch (e) {
      safeToast(`Email: ${text}`);
    }
    document.body.removeChild(ta);
  }

  /**
   * Copy author email to clipboard with XP chime and toast
   */
  function copyAuthorEmail() {
    const email = '2033210856@huit.edu.vn';
    const copyBtnText = document.getElementById('copy-email-text');

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(email).then(() => {
        safePlaySound('copy');
        if (copyBtnText) copyBtnText.textContent = '[COPIED] 2033210856@huit.edu.vn';
        safeToast('[COPIED] 2033210856@huit.edu.vn // Ready to transmit mail');
        setTimeout(() => {
          if (copyBtnText) copyBtnText.textContent = `COPY TELEMETRY: ${email}`;
        }, 3000);
      }).catch(() => {
        fallbackCopyText(email);
      });
    } else {
      fallbackCopyText(email);
    }
  }

  /**
   * Keyboard shortcuts specifically for the modal:
   * Left/Right arrow or Tab switches layers when modal is open
   */
  function setupKeyboardListeners() {
    window.addEventListener('keydown', function (e) {
      const modal = document.getElementById('cyber-notice-modal');
      if (!modal || !modal.classList.contains('active')) return;

      // Escape is handled by app.js or fallback here
      if (e.key === 'Escape') {
        closeCyberNoticeModal();
        return;
      }

      // Switch layers with Arrow keys
      if (e.key === 'ArrowRight') {
        if (currentNoticeLayer === 1) {
          e.preventDefault();
          switchNoticeLayer(2);
        }
      } else if (e.key === 'ArrowLeft') {
        if (currentNoticeLayer === 2) {
          e.preventDefault();
          switchNoticeLayer(1);
        }
      }
    });
  }

  /**
   * Main boot routine
   */
  function initNoticeModal() {
    // Reset any legacy banner height variable
    document.documentElement.style.setProperty('--banner-h', '0px');

    // Ensure modal DOM elements exist
    ensureNoticeModalInDOM();
    setupKeyboardListeners();

    // Show popup automatically on each web visit / access
    if (!noticeAutoShownThisPage) {
      noticeAutoShownThisPage = true;
      setTimeout(() => {
        openCyberNoticeModal(1);
      }, 450);
    }
  }

  // Export functions to window
  window.initNoticeModal = initNoticeModal;
  window.openCyberNoticeModal = openCyberNoticeModal;
  window.closeCyberNoticeModal = closeCyberNoticeModal;
  window.switchNoticeLayer = switchNoticeLayer;
  window.selectUrgeTopic = selectUrgeTopic;
  window.copyAuthorEmail = copyAuthorEmail;
  window.handleNoticeBackdropClick = handleNoticeBackdropClick;
  window.dismissBanner = closeCyberNoticeModal;

  // Auto-init on DOMContentLoaded or immediate if already loaded
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initNoticeModal);
  } else {
    initNoticeModal();
  }
})();

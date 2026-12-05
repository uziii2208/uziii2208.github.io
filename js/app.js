/* ─────────────────────────────────────────────────────────────
   zeropwn — Security Research Blog Application Logic (app.js)
   Author: @uziii2208 (Tong Hoang Gia)
───────────────────────────────────────────────────────────── */

/* ─── GLOBAL APPLICATION STATE ─── */
let posts = [];
let activeFilter = 'all';
let currentSearchQuery = '';
let sfxEnabled = localStorage.getItem('zeropwn_sfx') !== 'false';
let audioCtx = null;
let cmdSelectedIndex = 0;
let cmdFilteredList = [];
let cmdActionsMap = {};
let specularBound = false;

const THEME_STORAGE_KEY = 'uziii_theme';
const VIEW_MODE_STORAGE_KEY = 'uziii_view_mode';
const SPECULAR_SELECTOR = '.cyber-card, .telemetry-card, .dossier-hero-card, .locked-gate-card, .card-404, .cmd-dialog';

function prefersReducedMotion() {
  return Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
}

/* ─── 0. DUAL THEME ENGINE (OBSIDIAN HARDWARE // DECLASSIFIED PAPER) ─── */
function updateThemeUI(theme) {
  const isLight = theme === 'light';
  const label = isLight ? 'PAPER' : 'OBSIDIAN';

  const desktopStatus = document.getElementById('theme-status');
  const mobileStatus = document.getElementById('mobile-theme-status');
  const toggleBtn = document.getElementById('theme-toggle');

  if (desktopStatus) desktopStatus.textContent = label;
  if (mobileStatus) mobileStatus.textContent = label;
  if (toggleBtn) {
    toggleBtn.classList.toggle('is-light', isLight);
    toggleBtn.setAttribute('aria-pressed', isLight ? 'true' : 'false');
    toggleBtn.title = isLight
      ? 'Switch to Obsidian Hardware (Dark) Mode'
      : 'Switch to Declassified Paper (Light) Mode';
  }
}

function initTheme() {
  let saved = 'dark';
  try {
    saved = localStorage.getItem(THEME_STORAGE_KEY) || document.documentElement.getAttribute('data-theme') || 'dark';
  } catch (e) {
    saved = document.documentElement.getAttribute('data-theme') || 'dark';
  }
  const theme = saved === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', theme);
  updateThemeUI(theme);
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
  const next = current === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, next);
  } catch (e) {}
  updateThemeUI(next);
  playCyberSound('click');
  showToast(next === 'light' ? '[DISPLAY] DECLASSIFIED PAPER MODE' : '[DISPLAY] OBSIDIAN HARDWARE MODE');
  if (typeof window.__redrawCyberCanvas === 'function') {
    try { window.__redrawCyberCanvas(); } catch (e) {}
  }
}
window.toggleTheme = toggleTheme;

/* ─── 0b. GLOBAL SPATIAL SPECULAR RIM ENGINE ─── */
function initSpecularSurfaces() {
  if (specularBound) return;
  if (prefersReducedMotion()) return;
  if (window.matchMedia && window.matchMedia('(pointer: coarse)').matches) return;

  specularBound = true;
  let rafId = null;
  let lastEvent = null;

  window.addEventListener('pointermove', (e) => {
    if (e.pointerType && e.pointerType !== 'mouse' && e.pointerType !== 'pen') return;
    lastEvent = e;
    if (rafId !== null) return;

    rafId = requestAnimationFrame(() => {
      rafId = null;
      if (!lastEvent) return;
      const target = lastEvent.target;
      if (!target || typeof target.closest !== 'function') return;
      const card = target.closest(SPECULAR_SELECTOR);
      if (!card) return;

      const rect = card.getBoundingClientRect();
      const x = lastEvent.clientX - rect.left;
      const y = lastEvent.clientY - rect.top;
      card.style.setProperty('--mx', `${x.toFixed(1)}px`);
      card.style.setProperty('--my', `${y.toFixed(1)}px`);
    });
  }, { passive: true });
}

/* ─── 0c. ARCHIVE VIEW DENSITY SWITCHER (GRID // COMPACT LIST) ─── */
function applyPostViewMode(mode) {
  const normalized = mode === 'list' ? 'list' : 'grid';
  const listEl = document.getElementById('post-list');
  if (listEl) {
    listEl.classList.toggle('view-list', normalized === 'list');
  }

  document.querySelectorAll('.view-mode-btn').forEach(btn => {
    const rawAttr = (btn.dataset.view || btn.dataset.mode || '').toLowerCase();
    let btnMode = rawAttr;
    if (!btnMode) {
      const onclickStr = btn.getAttribute('onclick') || '';
      if (onclickStr.includes("'list'") || onclickStr.includes('"list"') || (btn.id && btn.id.includes('list'))) {
        btnMode = 'list';
      } else {
        btnMode = 'grid';
      }
    }
    const isActive = btnMode === normalized;
    btn.classList.toggle('active', isActive);
    btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
  });

  return normalized;
}

function initViewMode() {
  let saved = 'grid';
  try {
    saved = localStorage.getItem(VIEW_MODE_STORAGE_KEY) || 'grid';
  } catch (e) {}
  applyPostViewMode(saved);
}

function setPostViewMode(mode) {
  const normalized = applyPostViewMode(mode);
  try {
    localStorage.setItem(VIEW_MODE_STORAGE_KEY, normalized);
  } catch (e) {}
  playCyberSound('click');
}
window.setPostViewMode = setPostViewMode;

// Cyberpunk SVG Lock Icon (Vector - Zero raw emoji fallback)
const LOCK_ICON_SVG = '<svg class="ui-icon lock-icon-inline" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="vertical-align:-1px;margin-right:5px;"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>';

/* ─── 1. SYNTHESIZED MINECRAFT & CASUAL-GAME AUDIO ENGINE (ZERO EXTERNAL ASSETS) ─── */
function initAudio() {
  if (!audioCtx && (window.AudioContext || window.webkitAudioContext)) {
    try {
      const AudioContextClass = window.AudioContext || window.webkitAudioContext;
      audioCtx = new AudioContextClass();
    } catch (e) {
      console.warn('Web Audio API not supported', e);
    }
  }
}

function playCyberSound(type = 'click') {
  if (!sfxEnabled) return;
  try {
    initAudio();
    if (!audioCtx) return;
    if (audioCtx.state === 'suspended') {
      audioCtx.resume();
    }
    const now = audioCtx.currentTime;

    if (type === 'click') {
      // Authentic Minecraft UI Wooden Button Click
      // Layer 1: Crisp attack transient (950Hz -> 200Hz in 22ms)
      const osc1 = audioCtx.createOscillator();
      const gain1 = audioCtx.createGain();
      osc1.type = 'triangle';
      osc1.frequency.setValueAtTime(950, now);
      osc1.frequency.exponentialRampToValueAtTime(200, now + 0.022);
      gain1.gain.setValueAtTime(0.32, now);
      gain1.gain.exponentialRampToValueAtTime(0.001, now + 0.022);
      osc1.connect(gain1);
      gain1.connect(audioCtx.destination);
      osc1.start(now);
      osc1.stop(now + 0.022);

      // Layer 2: Hollow wooden resonance body (380Hz -> 310Hz over 55ms)
      const osc2 = audioCtx.createOscillator();
      const gain2 = audioCtx.createGain();
      osc2.type = 'sine';
      osc2.frequency.setValueAtTime(380, now);
      osc2.frequency.exponentialRampToValueAtTime(310, now + 0.055);
      gain2.gain.setValueAtTime(0.28, now);
      gain2.gain.exponentialRampToValueAtTime(0.001, now + 0.055);
      osc2.connect(gain2);
      gain2.connect(audioCtx.destination);
      osc2.start(now);
      osc2.stop(now + 0.055);

    } else if (type === 'pop' || type === 'pickup') {
      // Minecraft Item Pickup Bubble Pop (Rapid upward resonant chirp)
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(420, now);
      osc.frequency.exponentialRampToValueAtTime(1350, now + 0.07);
      gain.gain.setValueAtTime(0.35, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.075);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start(now);
      osc.stop(now + 0.075);

    } else if (type === 'copy' || type === 'success') {
      // Minecraft XP Orb / Casual Game Level-Up Chime (Dual Crystal Harmonic Bells)
      // Bell 1: C6 (1046.5Hz)
      const osc1 = audioCtx.createOscillator();
      const gain1 = audioCtx.createGain();
      osc1.type = 'sine';
      osc1.frequency.setValueAtTime(1046.5, now);
      gain1.gain.setValueAtTime(0.26, now);
      gain1.gain.exponentialRampToValueAtTime(0.001, now + 0.15);
      osc1.connect(gain1);
      gain1.connect(audioCtx.destination);
      osc1.start(now);
      osc1.stop(now + 0.15);

      // Bell 2: G6 (1567.98Hz)
      const osc2 = audioCtx.createOscillator();
      const gain2 = audioCtx.createGain();
      osc2.type = 'sine';
      osc2.frequency.setValueAtTime(1567.98, now + 0.04);
      gain2.gain.setValueAtTime(0.001, now);
      gain2.gain.setValueAtTime(0.30, now + 0.04);
      gain2.gain.exponentialRampToValueAtTime(0.001, now + 0.22);
      osc2.connect(gain2);
      gain2.connect(audioCtx.destination);
      osc2.start(now + 0.04);
      osc2.stop(now + 0.22);

    } else if (type === 'open') {
      // Minecraft Chest Open / Casual Window Reveal (Wood friction sweep)
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(220, now);
      osc.frequency.exponentialRampToValueAtTime(490, now + 0.085);
      gain.gain.setValueAtTime(0.28, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.09);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start(now);
      osc.stop(now + 0.09);

    } else if (type === 'close') {
      // Minecraft Chest Shut / Modal Dismiss (Snap Thud)
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(480, now);
      osc.frequency.exponentialRampToValueAtTime(150, now + 0.06);
      gain.gain.setValueAtTime(0.28, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.065);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start(now);
      osc.stop(now + 0.065);

    } else if (type === 'error') {
      // Minecraft Block Thud / Action Denied
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'sawtooth';
      osc.frequency.setValueAtTime(180, now);
      osc.frequency.exponentialRampToValueAtTime(80, now + 0.09);
      gain.gain.setValueAtTime(0.26, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.09);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start(now);
      osc.stop(now + 0.09);
    }
  } catch (e) {
    // AudioContext blocked or not allowed
  }
}

function toggleSFX() {
  sfxEnabled = !sfxEnabled;
  localStorage.setItem('zeropwn_sfx', sfxEnabled ? 'true' : 'false');
  updateSFXButtonUI();
  if (sfxEnabled) playCyberSound('pop');
  showToast(`Sound Effects: ${sfxEnabled ? 'MINECRAFT / CASUAL ON' : 'MUTED'}`);
}

function updateSFXButtonUI() {
  const btn = document.getElementById('sfx-toggle');
  const statusEl = document.getElementById('sfx-status');
  const mobileStatusEl = document.getElementById('mobile-sfx-status');
  if (btn) {
    if (sfxEnabled) {
      btn.classList.remove('muted');
      if (statusEl) statusEl.textContent = 'ON';
    } else {
      btn.classList.add('muted');
      if (statusEl) statusEl.textContent = 'OFF';
    }
  }
  if (mobileStatusEl) {
    mobileStatusEl.textContent = sfxEnabled ? 'ON' : 'OFF';
    mobileStatusEl.style.color = sfxEnabled ? 'var(--red)' : 'var(--text-muted)';
  }
}

/* ─── MOBILE NAVIGATION DRAWER ─── */
function toggleMobileMenu() {
  if (document.body.classList.contains('mobile-menu-open')) {
    closeMobileMenu();
  } else {
    openMobileMenu();
  }
}

function openMobileMenu() {
  document.body.classList.add('mobile-menu-open');
  const btn = document.getElementById('nav-hamburger-btn');
  const drawer = document.getElementById('mobile-menu-drawer');
  if (btn) {
    btn.classList.add('is-active');
    btn.setAttribute('aria-expanded', 'true');
  }
  if (drawer) {
    drawer.setAttribute('aria-hidden', 'false');
  }
  playCyberSound('open');
}

function closeMobileMenu() {
  document.body.classList.remove('mobile-menu-open');
  const btn = document.getElementById('nav-hamburger-btn');
  const drawer = document.getElementById('mobile-menu-drawer');
  if (btn) {
    btn.classList.remove('is-active');
    btn.setAttribute('aria-expanded', 'false');
  }
  if (drawer) {
    drawer.setAttribute('aria-hidden', 'true');
  }
  playCyberSound('close');
}

/* ─── 2. HACKER TEXT SCRAMBLE / DECODER EFFECT ─── */
const SCRAMBLE_CHARS = '0123456789ABCDEF_#%*<>/\\!$+-';

function scrambleText(element, finalText, duration = 650) {
  if (!element) return;
  const original = finalText || element.textContent;
  if (prefersReducedMotion()) {
    element.textContent = original;
    return;
  }
  const start = performance.now();
  element.style.display = 'inline-block';
  element.style.whiteSpace = 'nowrap';

  function update(now) {
    const elapsed = now - start;
    const progress = Math.min(1, elapsed / duration);
    const resolvedChars = Math.floor(progress * original.length);

    let output = '';
    for (let i = 0; i < original.length; i++) {
      if (original[i] === ' ') {
        output += ' ';
      } else if (i < resolvedChars) {
        output += original[i];
      } else {
        output += SCRAMBLE_CHARS[Math.floor(Math.random() * SCRAMBLE_CHARS.length)];
      }
    }

    element.textContent = output;

    if (progress < 1) {
      requestAnimationFrame(update);
    } else {
      element.textContent = original;
    }
  }

  requestAnimationFrame(update);
}

function initScrambleEffects() {
  // Scramble on hero title on load using its actual HTML text
  const heroRed = document.querySelector('#hero h1 .red');
  if (heroRed) {
    const targetText = (heroRed.getAttribute('data-text') || heroRed.textContent).trim();
    if (targetText) {
      setTimeout(() => {
        scrambleText(heroRed, targetText, 850);
      }, 200);
    }
  }

  // Scramble hover on logo and headers
  document.querySelectorAll('.scramble-hover').forEach(el => {
    el.addEventListener('mouseenter', () => {
      scrambleText(el, el.textContent, 350);
      playCyberSound('click');
    });
  });
}

/* ─── 3. REFINED AMBIENT TELEMETRY CONSTELLATION CANVAS ─── */
function initCyberCanvas() {
  const canvas = document.getElementById('cyber-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const reducedMotion = prefersReducedMotion();
  let width = window.innerWidth;
  let height = window.innerHeight;
  let dpr = Math.min(window.devicePixelRatio || 1, 2);

  function resizeCanvas() {
    width = window.innerWidth;
    height = window.innerHeight;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  resizeCanvas();

  // Subtle architectural telemetry nodes (low density for museum-grade depth)
  const particles = [];
  const particleCount = Math.min(30, Math.max(14, Math.floor(width / 52)));
  const maxDistance = 122;
  const mouse = { x: null, y: null, radius: 135 };

  for (let i = 0; i < particleCount; i++) {
    particles.push({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.28,
      vy: (Math.random() - 0.5) * 0.28,
      size: Math.random() * 1.15 + 0.8,
      baseAlpha: Math.random() * 0.2 + 0.1,
      accent: i % 5 === 0
    });
  }

  function getThemePalette() {
    const isLight = document.documentElement.getAttribute('data-theme') === 'light';
    if (isLight) {
      return {
        accentRgb: '196, 18, 36',
        neutralRgb: '64, 68, 82',
        linkAlpha: 0.085,
        accentLinkAlpha: 0.11,
        mouseAlpha: 0.20,
        nodeScale: 0.92
      };
    }
    return {
      accentRgb: '232, 25, 44',
      neutralRgb: '164, 170, 190',
      linkAlpha: 0.075,
      accentLinkAlpha: 0.105,
      mouseAlpha: 0.22,
      nodeScale: 1.0
    };
  }

  function renderFrame(shouldStep) {
    ctx.clearRect(0, 0, width, height);
    const palette = getThemePalette();

    for (let i = 0; i < particles.length; i++) {
      const p = particles[i];

      if (shouldStep) {
        p.x += p.vx;
        p.y += p.vy;

        if (p.x < 0) p.x = width;
        if (p.x > width) p.x = 0;
        if (p.y < 0) p.y = height;
        if (p.y > height) p.y = 0;

        if (mouse.x !== null && mouse.y !== null) {
          const dx = mouse.x - p.x;
          const dy = mouse.y - p.y;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < mouse.radius && dist > 0) {
            const falloff = 1 - dist / mouse.radius;
            p.x += dx * falloff * 0.018;
            p.y += dy * falloff * 0.018;

            ctx.beginPath();
            ctx.strokeStyle = `rgba(${palette.accentRgb}, ${(palette.mouseAlpha * falloff).toFixed(3)})`;
            ctx.lineWidth = 0.75;
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(mouse.x, mouse.y);
            ctx.stroke();
          }
        }
      }

      // Draw crisp telemetry node
      const nodeRgb = p.accent ? palette.accentRgb : palette.neutralRgb;
      const nodeAlpha = Math.min(0.34, p.baseAlpha * (p.accent ? 1.2 : 0.85) * palette.nodeScale);
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.size, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(${nodeRgb}, ${nodeAlpha.toFixed(3)})`;
      ctx.fill();

      // Connect nearby telemetry nodes with hairline filaments
      for (let j = i + 1; j < particles.length; j++) {
        const p2 = particles[j];
        const dx = p.x - p2.x;
        const dy = p.y - p2.y;
        const dist = Math.sqrt(dx * dx + dy * dy);

        if (dist < maxDistance) {
          const falloff = 1 - dist / maxDistance;
          const isAccentEdge = p.accent || p2.accent;
          const edgeRgb = isAccentEdge ? palette.accentRgb : palette.neutralRgb;
          const edgeAlpha = (isAccentEdge ? palette.accentLinkAlpha : palette.linkAlpha) * falloff;

          ctx.beginPath();
          ctx.strokeStyle = `rgba(${edgeRgb}, ${edgeAlpha.toFixed(3)})`;
          ctx.lineWidth = 0.65;
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(p2.x, p2.y);
          ctx.stroke();
        }
      }
    }
  }

  window.__redrawCyberCanvas = () => renderFrame(false);

  window.addEventListener('resize', () => {
    resizeCanvas();
    if (reducedMotion) {
      renderFrame(false);
    }
  }, { passive: true });

  // Respect prefers-reduced-motion: single clean static frame, zero infinite loop
  if (reducedMotion) {
    renderFrame(false);
    return;
  }

  window.addEventListener('mousemove', (e) => {
    mouse.x = e.clientX;
    mouse.y = e.clientY;
  }, { passive: true });

  window.addEventListener('mouseleave', () => {
    mouse.x = null;
    mouse.y = null;
  }, { passive: true });

  let animRafId = null;

  function animate() {
    if (document.hidden) {
      animRafId = null;
      return;
    }
    renderFrame(true);
    animRafId = requestAnimationFrame(animate);
  }

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && animRafId === null) {
      animRafId = requestAnimationFrame(animate);
    }
  });

  animate();
}

/* ─── 4. READING PROGRESS LASER & TOC LIVE % (ON POST PAGES) ─── */
function initReadingProgressBar() {
  const bar = document.getElementById('reading-progress');
  const hasTocProgress = document.getElementById('toc-progress-pct') || document.getElementById('toc-progress-fill');
  if (!bar && !hasTocProgress) return;

  let rafId = null;

  function updateBar() {
    rafId = null;
    const docHeight = document.documentElement.scrollHeight - window.innerHeight;
    const scrolled = docHeight <= 0 ? 0 : (window.scrollY / docHeight) * 100;
    const clamped = Math.min(100, Math.max(0, scrolled));
    const rounded = Math.round(clamped);

    if (bar) {
      bar.style.width = `${clamped.toFixed(2)}%`;
    }

    const tocPct = document.getElementById('toc-progress-pct');
    const tocFill = document.getElementById('toc-progress-fill');
    if (tocPct) {
      tocPct.textContent = `${rounded}%`;
    }
    if (tocFill) {
      tocFill.style.width = `${clamped.toFixed(1)}%`;
    }
  }

  function onScroll() {
    if (rafId !== null) return;
    rafId = requestAnimationFrame(updateBar);
  }

  window.addEventListener('scroll', onScroll, { passive: true });
  window.addEventListener('resize', onScroll, { passive: true });
  updateBar();
}

/* ─── 5. CODE BLOCKS HIGHLIGHTING & CYBER COPY ─── */
function processCodeBlocks(container) {
  if (!container) return;
  const blocks = container.querySelectorAll('pre code');
  blocks.forEach(codeBlock => {
    if (window.hljs) {
      hljs.highlightElement(codeBlock);
    }

    const pre = codeBlock.parentElement;
    if (pre && !pre.querySelector('.code-header-bar')) {
      // Determine language
      let lang = 'CODE';
      codeBlock.classList.forEach(cls => {
        if (cls.startsWith('language-')) {
          lang = cls.replace('language-', '').toUpperCase();
        }
      });

      // Create Cyber Header Bar
      const bar = document.createElement('div');
      bar.className = 'code-header-bar';
      bar.innerHTML = `
        <div class="code-header-left">
          <span class="code-dot" style="background:#e8192c;"></span>
          <span class="code-dot" style="background:#ffaa44;"></span>
          <span class="code-dot" style="background:#38ef7d;"></span>
          <span class="code-lang-badge">${escapeHtml(lang)}</span>
        </div>
      `;

      // Copy Button
      const copyBtn = document.createElement('button');
      copyBtn.className = 'code-copy-btn';
      copyBtn.innerHTML = 'copy';
      copyBtn.onclick = () => {
        playCyberSound('copy');
        copyCode(codeBlock, copyBtn);
      };

      pre.appendChild(bar);
      pre.appendChild(copyBtn);
    }
  });
}

function copyCode(codeEl, btn) {
  const text = codeEl.innerText || codeEl.textContent;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => {
      showCopiedState(btn);
    }).catch(() => {
      fallbackCopyText(text, btn);
    });
  } else {
    fallbackCopyText(text, btn);
  }
}

function showCopiedState(btn) {
  btn.classList.add('copied');
  btn.innerHTML = '✓ copied // 0x00';
  showToast('Code snippet copied');
  setTimeout(() => {
    btn.classList.remove('copied');
    btn.innerHTML = 'copy';
  }, 2200);
}

function fallbackCopyText(text, btn) {
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  try {
    document.execCommand('copy');
    if (btn && btn.classList) showCopiedState(btn);
    else showToast('Copied to clipboard');
  } catch (err) {
    if (btn) btn.textContent = 'failed';
  }
  document.body.removeChild(textarea);
}

/* ─── 5b. LATEX & KATEX MATH FORMULA RENDERING ENGINE ─── */
function renderLaTeX(root = document) {
  if (typeof katex === 'undefined') {
    return;
  }

  const targetRoot = root || document;

  // 1. Render all structured math elements (.math.inline and .math.block)
  const mathEls = targetRoot.querySelectorAll ? targetRoot.querySelectorAll('.math.inline, .math.block') : [];
  mathEls.forEach(el => {
    if (el.dataset.katexRendered === 'true') return;

    // Strict guard: Never render inside code blocks
    if (el.closest('pre') || el.closest('code') || el.closest('.code-block')) return;

    const isBlock = el.classList.contains('block');
    const rawTex = el.textContent.trim();
    if (!rawTex) return;

    try {
      katex.render(rawTex, el, {
        displayMode: isBlock,
        throwOnError: false,
        strict: false
      });
      el.dataset.katexRendered = 'true';
    } catch (err) {
      console.warn('KaTeX render error:', err);
    }
  });

  // 2. Fallback auto-render for raw TeX delimiters outside code blocks
  if (typeof renderMathInElement === 'function') {
    try {
      renderMathInElement(targetRoot, {
        delimiters: [
          { left: '$$', right: '$$', display: true },
          { left: '$', right: '$', display: false },
          { left: '\\(', right: '\\)', display: false },
          { left: '\\[', right: '\\]', display: true }
        ],
        throwOnError: false,
        ignoredTags: ['script', 'noscript', 'style', 'textarea', 'pre', 'code', 'kbd'],
        ignoredClasses: ['code-block', 'code-line', 'hljs', 'bash', 'powershell', 'python']
      });
    } catch (e) {
      console.warn('KaTeX auto-render error:', e);
    }
  }
}
window.renderLaTeX = renderLaTeX;

/* ─── 6. IMAGE LIGHTBOX FOR EXPLOIT SCREENSHOTS ─── */
function initImageLightbox() {
  const overlay = document.getElementById('image-lightbox');
  const lbImg = document.getElementById('lightbox-img');
  const lbCaption = document.getElementById('lightbox-caption');
  if (!overlay || !lbImg) return;

  document.querySelectorAll('.md-content img').forEach(img => {
    img.style.cursor = 'zoom-in';
    img.addEventListener('click', () => {
      playCyberSound('open');
      lbImg.src = img.src;
      lbCaption.textContent = img.alt || 'Proof of Concept Screenshot';
      overlay.classList.add('active');
    });
  });
}

function closeLightbox() {
  const overlay = document.getElementById('image-lightbox');
  if (overlay) overlay.classList.remove('active');
  playCyberSound('click');
}

/* ─── 7. FLOATING COMMAND PALETTE HUD (Ctrl+K or /) ─── */
function openCmdPalette() {
  const palette = document.getElementById('cmd-palette');
  const input = document.getElementById('cmd-input');
  if (!palette || !input) return;

  playCyberSound('open');
  palette.classList.add('active');
  input.value = '';
  cmdSelectedIndex = 0;
  filterCmdPalette('');
  input.focus();
}

function closeCmdPalette() {
  const palette = document.getElementById('cmd-palette');
  if (palette) palette.classList.remove('active');
}

function getArchiveHref() {
  const isPostPage = document.body.classList.contains('page-post');
  const isPostIndex = document.body.classList.contains('page-post-index');
  if (window.location.protocol === 'file:') {
    if (isPostPage) return '../index.html';
    if (isPostIndex) return 'index.html';
    return 'post/index.html';
  }
  if (isPostPage) return '../../post/';
  if (isPostIndex) return './';
  return 'post/';
}

function getQuickCommands(datasetCount) {
  const isLight = document.documentElement.getAttribute('data-theme') === 'light';
  const companion = document.getElementById('cyber-companion');
  const isCompanionCollapsed = companion ? companion.classList.contains('collapsed') : true;
  const archiveHref = getArchiveHref();

  const commands = [
    {
      id: 'cmd-theme',
      badge: '[DISPLAY]',
      title: `Switch Theme → ${isLight ? 'Obsidian Hardware (Dark)' : 'Declassified Paper (Light)'}`,
      meta: `MODE: ${isLight ? 'PAPER' : 'OBSIDIAN'}`,
      keywords: ['theme', 'paper', 'dark', 'light', 'obsidian', 'display', 'mode', 'color'],
      run: () => {
        closeCmdPalette();
        toggleTheme();
      }
    },
    {
      id: 'cmd-sfx',
      badge: '[AUDIO]',
      title: `Toggle Sound Engine → ${sfxEnabled ? 'Mute SFX' : 'Enable SFX'}`,
      meta: `SFX: ${sfxEnabled ? 'ON' : 'OFF'}`,
      keywords: ['sfx', 'sound', 'audio', 'mute', 'volume', 'minecraft'],
      run: () => {
        closeCmdPalette();
        toggleSFX();
      }
    },
    {
      id: 'cmd-notice',
      badge: '[DISPATCH]',
      title: 'Open Field Dispatch — Domain Relocation & Operator Queue',
      meta: 'LIVE HUD BROADCAST · [2 UPDATES]',
      keywords: ['notice', 'dispatch', 'domain', 'migration', 'operator', 'broadcast', 'email', 'huit', 'thong bao', 'luoi'],
      run: () => {
        closeCmdPalette();
        if (typeof window.openCyberNoticeModal === 'function') {
          window.openCyberNoticeModal(1);
        }
      }
    }
  ];

  if (companion) {
    commands.push({
      id: 'cmd-kira',
      badge: '[0x0D]',
      title: `${isCompanionCollapsed ? 'Summon' : 'Dock'} Operative Kira // Companion HUD`,
      meta: `STATE: ${isCompanionCollapsed ? 'DOCKED' : 'ACTIVE'}`,
      keywords: ['kira', 'companion', 'operative', 'assistant', '0x0d', 'summon', 'dock'],
      run: () => {
        closeCmdPalette();
        toggleCompanionCollapse();
      }
    });
  }

  if (!document.body.classList.contains('page-post-index')) {
    commands.push({
      id: 'cmd-archive',
      badge: '[ARCHIVE]',
      title: 'Browse Full Write-Ups & CVE Archive',
      meta: `${datasetCount} INDEXED`,
      keywords: ['archive', 'writeups', 'write-ups', 'posts', 'catalog', 'index', 'all'],
      run: () => {
        closeCmdPalette();
        playCyberSound('open');
        window.location.href = archiveHref;
      }
    });
  }

  return commands;
}

function executeCmdAction(cmdId) {
  const fn = cmdActionsMap[cmdId];
  if (typeof fn === 'function') {
    fn();
  }
}
window.executeCmdAction = executeCmdAction;

function filterCmdPalette(query) {
  const q = (query || '').toLowerCase().trim();
  const resultsContainer = document.getElementById('cmd-results');
  if (!resultsContainer) return;

  const dataset = Array.isArray(posts) && posts.length ? posts : (window.POSTS_DATA || []);
  const allCommands = getQuickCommands(dataset.length);
  cmdActionsMap = {};

  let matchedCommands = [];
  if (!q) {
    matchedCommands = allCommands;
    cmdFilteredList = dataset;
  } else {
    matchedCommands = allCommands.filter(cmd =>
      cmd.keywords.some(k => k.includes(q) || q.includes(k)) ||
      cmd.title.toLowerCase().includes(q)
    );
    cmdFilteredList = dataset.filter(p => {
      const inTitle = (p.title || '').toLowerCase().includes(q);
      const inExcerpt = (p.excerpt || '').toLowerCase().includes(q);
      const inTags = (p.tags || []).some(t => t.toLowerCase().includes(q));
      const matchLocked = q === 'locked' && Boolean(p.locked);
      return inTitle || inExcerpt || inTags || matchLocked;
    });
  }

  if (matchedCommands.length === 0 && cmdFilteredList.length === 0) {
    resultsContainer.innerHTML = '<div style="padding:18px;text-align:center;font-family:var(--font-meta);color:var(--text-muted);font-size:0.75rem;">no matching targets found</div>';
    return;
  }

  let runningIndex = 0;
  let commandsHtml = '';

  if (matchedCommands.length > 0) {
    const itemsHtml = matchedCommands.map(cmd => {
      cmdActionsMap[cmd.id] = cmd.run;
      const idx = runningIndex++;
      return `
        <div class="cmd-item cmd-action-item${idx === cmdSelectedIndex ? ' selected' : ''}" role="button" tabindex="0" data-cmd-id="${cmd.id}" data-index="${idx}" onclick="executeCmdAction('${cmd.id}')">
          <div class="cmd-item-title" style="display:flex;align-items:center;gap:8px;">
            <span style="color:var(--red);font-family:var(--font-meta);font-size:0.7rem;font-weight:700;">${cmd.badge}</span>
            <span>${escapeHtml(cmd.title)}</span>
          </div>
          <div class="cmd-item-meta">
            <span>${escapeHtml(cmd.meta)}</span>
          </div>
        </div>
      `;
    }).join('');

    commandsHtml = `
      <div class="cmd-section-label" style="padding:8px 18px 4px;font-family:var(--font-meta);font-size:0.66rem;letter-spacing:0.12em;color:var(--text-muted);text-transform:uppercase;">// QUICK COMMANDS</div>
      ${itemsHtml}
    `;
  }

  let postsHtml = '';
  if (cmdFilteredList.length > 0) {
    const isPostPage = document.body.classList.contains('page-post');
    const isPostIndex = document.body.classList.contains('page-post-index');

    const postItemsHtml = cmdFilteredList.map(p => {
      const idx = runningIndex++;
      const postSlug = p.slug || p.id;
      let href = '';

      if (window.location.protocol === 'file:') {
        if (isPostPage) {
          href = `../../post/${postSlug}/index.html`;
        } else if (isPostIndex) {
          href = `${postSlug}/index.html`;
        } else {
          href = `post/${postSlug}/index.html`;
        }
      } else {
        if (isPostPage) {
          href = `../../post/${postSlug}/`;
        } else if (isPostIndex) {
          href = `${postSlug}/`;
        } else {
          href = `post/${postSlug}/`;
        }
      }

      const isLocked = Boolean(p.locked);
      return `
        <a href="${href}" class="cmd-item${idx === cmdSelectedIndex ? ' selected' : ''}" data-index="${idx}">
          <div class="cmd-item-title">${isLocked ? LOCK_ICON_SVG : ''}${escapeHtml(p.title)}</div>
          <div class="cmd-item-meta">
            <span>${p.date || ''}</span>
            ${isLocked ? `<span class="tag tag-locked" style="padding:1px 6px;font-size:0.65rem;border-radius:2px;display:inline-flex;align-items:center;">${LOCK_ICON_SVG}LOCKED</span>` : ''}
            <span>${(p.tags || []).map(t => `[${t}]`).join(' ')}</span>
          </div>
        </a>
      `;
    }).join('');

    postsHtml = `
      ${matchedCommands.length > 0 ? '<div class="cmd-section-label" style="padding:10px 18px 4px;font-family:var(--font-meta);font-size:0.66rem;letter-spacing:0.12em;color:var(--text-muted);text-transform:uppercase;border-top:1px solid var(--border);">// WRITE-UPS &amp; ADVISORIES</div>' : ''}
      ${postItemsHtml}
    `;
  }

  resultsContainer.innerHTML = commandsHtml + postsHtml;
}

/* ─── 8. POST DETAIL PAGE ACTIONS (RAW TOGGLE & SHARE) ─── */
let isRawActive = false;
function toggleRawView() {
  const contentEl = document.getElementById('post-view-content');
  const rawViewEl = document.getElementById('raw-markdown-view');
  const labelEl = document.getElementById('raw-btn-label');
  const tocSidebar = document.getElementById('post-toc-sidebar');

  isRawActive = !isRawActive;
  playCyberSound('click');

  if (isRawActive) {
    if (contentEl) contentEl.style.display = 'none';
    if (rawViewEl) rawViewEl.style.display = 'block';
    if (labelEl) labelEl.textContent = 'RENDERED VIEW';
    if (tocSidebar) tocSidebar.style.display = 'none';
    showToast('Viewing raw Markdown source');
  } else {
    if (contentEl) contentEl.style.display = 'block';
    if (rawViewEl) rawViewEl.style.display = 'none';
    if (labelEl) labelEl.textContent = 'RAW .MD';
    if (tocSidebar) tocSidebar.style.display = 'block';
    showToast('Viewing rendered article');
  }
}

function copyCurrentMarkdown() {
  const rawViewEl = document.getElementById('raw-markdown-view');
  if (!rawViewEl) return;
  const content = rawViewEl.textContent;
  playCyberSound('copy');
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(content).then(() => {
      showToast('Complete Markdown copied to clipboard');
    });
  } else {
    fallbackCopyText(content, null);
  }
}

function sharePost() {
  playCyberSound('copy');
  const url = window.location.href;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(url).then(() => {
      showToast('Article URL copied to clipboard');
    });
  } else {
    fallbackCopyText(url, null);
  }
}

function copyPostCitation() {
  const titleEl = document.querySelector('.post-view-title');
  const title = titleEl
    ? titleEl.textContent.trim().replace(/\s+/g, ' ')
    : document.title.replace(/\s*\|\s*uziii2208\s*$/i, '').trim();

  const dateEl = document.querySelector('#post-meta-date, .post-meta-bar .meta-date, .post-meta-bar .meta-item');
  let dateStr = '';
  if (dateEl) {
    const rawDate = dateEl.textContent.trim().replace(/\s+/g, ' ');
    const isoMatch = rawDate.match(/\b(20\d{2}-\d{2}-\d{2})\b/);
    dateStr = isoMatch ? isoMatch[1] : rawDate;
  }
  if (!dateStr) {
    dateStr = new Date().toISOString().slice(0, 10);
  }

  const url = window.location.href;
  const citation = `[uziii2208] ${title} (${dateStr}) — ${url}`;

  const onCopied = () => showToast('[COPIED] ADVISORY CITATION');
  playCyberSound('copy');
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(citation).then(onCopied).catch(() => {
      const textarea = document.createElement('textarea');
      textarea.value = citation;
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      try { document.execCommand('copy'); } catch (e) {}
      document.body.removeChild(textarea);
      onCopied();
    });
  } else {
    const textarea = document.createElement('textarea');
    textarea.value = citation;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(textarea);
    onCopied();
  }
}
window.copyPostCitation = copyPostCitation;

/* ─── 9. HOMEPAGE SEARCH & FILTERING ─── */
function initData() {
  // 1. Primary: load pre-compiled data
  if (Array.isArray(window.POSTS_DATA) && window.POSTS_DATA.length > 0) {
    posts = [...window.POSTS_DATA];
  }

  // 2. Fallback: fetch posts.json if posts array still empty
  if (posts.length === 0) {
    const isPostIndex = document.body.classList.contains('page-post-index');
    const jsonPath = isPostIndex ? '../posts.json' : 'posts.json';
    fetch(jsonPath)
      .then(res => res.json())
      .then(data => {
        if (Array.isArray(data) && data.length > 0) {
          posts = data;
          if (activeFilter !== 'all' || currentSearchQuery) {
            applyFiltersAndRender();
          }
          updateStats();
        }
      })
      .catch(() => {});
  }

  // 3. Fallback: extract from pre-rendered DOM elements
  if (posts.length === 0) {
    const existingCards = document.querySelectorAll('#post-list .post-item');
    if (existingCards.length > 0) {
      const isPostIndex = document.body.classList.contains('page-post-index');
      posts = Array.from(existingCards).map(card => {
        const titleEl = card.querySelector('.post-title');
        const excerptEl = card.querySelector('.post-excerpt');
        const dateEl = card.querySelector('.meta-date') || card.querySelector('.post-date');
        const readTimeEl = card.querySelector('.meta-readtime') || card.querySelector('.post-readtime');
        const href = card.getAttribute('href') || '';
        const tags = Array.from(card.querySelectorAll('.tag')).map(t => t.textContent.trim().toLowerCase());
        let slug = href;
        if (isPostIndex) {
          slug = href.replace(/\/index\.html$/, '').replace(/\/$/, '');
        } else {
          slug = href.replace(/^post\//, '').replace(/\/index\.html$/, '').replace(/\/$/, '');
        }
        return {
          id: slug,
          slug: slug,
          url: href,
          title: titleEl ? titleEl.textContent : '',
          excerpt: excerptEl ? excerptEl.textContent : '',
          date: dateEl ? dateEl.textContent : '',
          readTime: readTimeEl ? readTimeEl.textContent : '5 min read',
          tags: tags,
          locked: card.classList.contains('is-locked-card')
        };
      });
    }
  }

  // Check URL parameters (e.g. ?tag=cve)
  const urlParams = new URLSearchParams(window.location.search);
  const tagParam = urlParams.get('tag');
  if (tagParam) {
    activeFilter = tagParam.toLowerCase();
    updateFilterButtons();
    applyFiltersAndRender();
  } else {
    // If no filter active and cards already in DOM, ensure list is rendered if DOM is empty
    const listEl = document.getElementById('post-list');
    if (listEl && listEl.children.length === 0 && posts.length > 0) {
      applyFiltersAndRender();
    }
  }

  updateStats();
}

function onSearchInput(query) {
  currentSearchQuery = query.trim().toLowerCase();
  const clearBtn = document.getElementById('search-clear-btn');
  if (clearBtn) clearBtn.style.display = query ? 'block' : 'none';
  applyFiltersAndRender();
}

function clearSearch() {
  const input = document.getElementById('search-input');
  if (input) {
    input.value = '';
    onSearchInput('');
    input.focus();
  }
}

function focusSearch() {
  const input = document.getElementById('search-input');
  if (input) {
    input.focus();
    input.scrollIntoView({ behavior: 'smooth', block: 'center' });
  } else {
    openCmdPalette();
  }
}

function matchesFilterTag(post, filterTag) {
  const tag = (filterTag || 'all').toLowerCase();
  if (tag === 'all') return true;
  if (tag === 'locked') return Boolean(post.locked);
  const postTags = (post.tags || []).map(t => (t || '').toLowerCase());
  if (tag === 'htb' || tag === 'hackthebox') {
    return postTags.includes('htb') || postTags.includes('hackthebox');
  }
  return postTags.includes(tag);
}

function filterPosts(tag) {
  playCyberSound('click');
  activeFilter = (tag || 'all').toLowerCase();
  updateFilterButtons();
  applyFiltersAndRender();
}

function filterByTag(tag) {
  playCyberSound('click');
  activeFilter = tag.toLowerCase();
  updateFilterButtons();
  applyFiltersAndRender();
  const postsSection = document.getElementById('posts');
  if (postsSection) {
    postsSection.scrollIntoView({ behavior: 'smooth' });
  }
}

function resetSearchAndFilter() {
  activeFilter = 'all';
  clearSearch();
  updateFilterButtons();
  applyFiltersAndRender();
}

function updateFilterButtons() {
  const buttons = document.querySelectorAll('#tag-filters .filter-btn');
  buttons.forEach(btn => {
    const btnTag = (btn.dataset.tag || '').toLowerCase();
    const isMatch = btnTag === activeFilter ||
      ((btnTag === 'htb' || btnTag === 'hackthebox') && (activeFilter === 'htb' || activeFilter === 'hackthebox'));
    if (isMatch) {
      btn.classList.add('active');
    } else {
      btn.classList.remove('active');
    }
  });
}

function applyFiltersAndRender() {
  let list = posts;

  // Filter by tag
  if (activeFilter !== 'all') {
    list = list.filter(p => matchesFilterTag(p, activeFilter));
  }

  // Filter by search query
  if (currentSearchQuery) {
    list = list.filter(p => {
      const matchTitle = (p.title || '').toLowerCase().includes(currentSearchQuery);
      const matchExcerpt = (p.excerpt || '').toLowerCase().includes(currentSearchQuery);
      const matchTags = (p.tags || []).some(t => t.toLowerCase().includes(currentSearchQuery));
      const matchContent = (p.content || '').toLowerCase().includes(currentSearchQuery);
      return matchTitle || matchExcerpt || matchTags || matchContent;
    });
  }

  renderPostList(list);
  updateSearchFeedback(list.length);
}

function updateSearchFeedback(matchCount) {
  const statusEl = document.getElementById('search-status-text');
  const countIndicator = document.getElementById('posts-count-indicator');
  
  let label = '';
  if (currentSearchQuery) {
    label = `Found <strong>${matchCount}</strong> match${matchCount === 1 ? '' : 'es'} for "<em>${escapeHtml(currentSearchQuery)}</em>"`;
  } else if (activeFilter !== 'all') {
    label = `Showing <strong>${matchCount}</strong> write-up${matchCount === 1 ? '' : 's'} tagged [${escapeHtml(activeFilter)}]`;
  } else {
    label = `Displaying ${matchCount} write-ups`;
  }
  
  if (statusEl) statusEl.innerHTML = label;
  if (countIndicator) countIndicator.textContent = `${matchCount} write-up${matchCount === 1 ? '' : 's'}`;
}

function navigateToHome(event) {
  playCyberSound('click');
  const isHome = !document.body.classList.contains('page-post') && 
                 !document.body.classList.contains('page-post-index');
  if (isHome) {
    if (event) event.preventDefault();
    window.scrollTo({ top: 0, behavior: 'smooth' });
    if (window.location.hash) {
      history.replaceState(null, '', window.location.pathname);
    }
    return false;
  }
  if (window.location.protocol === 'file:') {
    if (event) event.preventDefault();
    const isPostPage = document.body.classList.contains('page-post');
    const isPostIndex = document.body.classList.contains('page-post-index');
    const rel = isPostPage ? '../../' : (isPostIndex ? '../' : '');
    window.location.href = `${rel}index.html`;
    return false;
  }
}

function navigateToTag(event, tag) {
  playCyberSound('click');
  if (window.location.protocol === 'file:') {
    if (event) event.preventDefault();
    const isPostPage = document.body.classList.contains('page-post');
    const isPostIndex = document.body.classList.contains('page-post-index');
    const rel = isPostPage ? '../../' : (isPostIndex ? '../' : '');
    window.location.href = `${rel}post/index.html?tag=${encodeURIComponent(tag)}`;
    return false;
  }
}

function navigateToPost(event, slug) {
  playCyberSound('open');
  if (window.location.protocol === 'file:') {
    event.preventDefault();
    const isPostIndex = document.body.classList.contains('page-post-index');
    const prefix = isPostIndex ? '' : 'post/';
    window.location.href = `${prefix}${slug}/index.html`;
    return false;
  }
}

function renderPostList(items) {
  const listEl = document.getElementById('post-list');
  const noPostsEl = document.getElementById('no-posts');
  if (!listEl) return;

  if (items.length === 0) {
    listEl.innerHTML = '';
    listEl.classList.remove('single-result');
    if (noPostsEl) noPostsEl.style.display = 'block';
    return;
  }

  if (noPostsEl) noPostsEl.style.display = 'none';

  const isPostIndex = document.body.classList.contains('page-post-index');
  const prefix = isPostIndex ? '' : 'post/';

  listEl.classList.toggle('single-result', items.length === 1);

  listEl.innerHTML = items.map((post, index) => {
    const seqNum = String(index + 1).padStart(2, '0');
    const slug = post.slug || post.id;
    const isLocked = Boolean(post.locked);
    const actionCue = isLocked ? 'ENTER ACCESS KEY' : 'ACCESS WRITE-UP';
    const authBadge = isLocked ? 'CLASSIFIED // RESTRICTED' : 'RESEARCH // VERIFIED';
    const lockTag = isLocked ? `<span class="tag tag-locked" title="Password Protected">${LOCK_ICON_SVG}LOCKED</span>` : '';
    // Under file:// use <prefix><slug>/index.html; on HTTP use <prefix><slug>/
    const url = window.location.protocol === 'file:' ? `${prefix}${slug}/index.html` : `${prefix}${slug}/`;

    return `
      <a href="${url}" class="post-item cyber-card${isLocked ? ' is-locked-card' : ''}" onclick="return navigateToPost(event, '${slug}')">
        <div class="post-header-row">
          <div class="post-meta-inline">
            <span class="post-seq">${seqNum}</span>
            <span class="meta-date">${formatDate(post.date)}</span>
            <span class="meta-sep">/</span>
            <span class="meta-readtime">${post.readTime || '5 min read'}</span>
          </div>
          <div class="post-tags-inline">
            ${lockTag}
            ${(post.tags || []).map(t => `
              <span class="tag tag-${getTagClass(t)}" onclick="event.preventDefault(); event.stopPropagation(); filterByTag('${t}')" title="Filter by tag: ${escapeHtml(t)}">
                ${escapeHtml(t)}
              </span>
            `).join('')}
          </div>
        </div>
        <div class="post-title-block">
          <div class="post-title">${escapeHtml(post.title)}</div>
          ${isLocked ? `
          <div class="redacted-preview" aria-label="Encrypted content preview">
            <div class="redacted-bars" aria-hidden="true">
              <span class="redact-bar w-75"></span>
              <span class="redact-bar w-50"></span>
              <span class="redact-bar w-85"></span>
            </div>
            <div class="redacted-meta">AES-256-GCM // AUTHORIZATION KEY REQUIRED</div>
          </div>` : `<div class="post-excerpt">${escapeHtml(post.excerpt || '')}</div>`}
        </div>
        <div class="post-footer-row">
          <span class="post-action-cue">
            ${actionCue}
            <svg class="arrow-icon" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"></line><polyline points="12 5 19 12 12 19"></polyline></svg>
          </span>
          <span class="post-auth-badge">${authBadge}</span>
        </div>
      </a>
    `;
  }).join('');
}

function getTagClass(tag) {
  const t = (tag || '').toLowerCase();
  if (t === 'easy' || t.includes('easy')) return 'easy';
  if (t === 'medium' || t.includes('medium')) return 'medium';
  if (t === 'hard' || t.includes('hard')) return 'hard';
  if (t === 'insane' || t.includes('insane')) return 'insane';
  if (t.includes('cve')) return 'cve';
  if (t.includes('ctf')) return 'ctf';
  if (t.includes('htb') || t.includes('hackthebox')) return 'htb';
  if (t.includes('research')) return 'research';
  if (t.includes('windows') || t.includes('win')) return 'windows';
  if (t.includes('linux')) return 'linux';
  if (t.includes('challenge')) return 'challenge';
  return 'generic';
}

function hydrateFeaturedDossier(dataset) {
  const list = Array.isArray(dataset) ? dataset : [];
  const hasDossier = document.getElementById('featured-dossier') || document.getElementById('dossier-seg-cve');
  if (!hasDossier) return;

  const sorted = [...list].sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')));
  const unlocked = sorted.filter(p => !p.locked);
  const featured = unlocked.find(p => (p.tags || []).some(t => (t || '').toLowerCase() === 'cve'))
    || unlocked[0]
    || sorted[0];

  if (featured) {
    const slug = featured.slug || featured.id;
    const isPostIndex = document.body.classList.contains('page-post-index');
    const prefix = isPostIndex ? '' : 'post/';
    const href = window.location.protocol === 'file:'
      ? `${prefix}${slug}/index.html`
      : `${prefix}${slug}/`;

    const linkEl = document.getElementById('dossier-link');
    const titleEl = document.getElementById('dossier-title');
    const excerptEl = document.getElementById('dossier-excerpt');
    const dateEl = document.getElementById('dossier-date');
    const readTimeEl = document.getElementById('dossier-readtime');
    const tagsEl = document.getElementById('dossier-tags');

    if (linkEl) {
      linkEl.setAttribute('href', href);
      linkEl.onclick = (event) => navigateToPost(event, slug);
    }
    if (titleEl) titleEl.textContent = featured.title || '';
    if (excerptEl) excerptEl.textContent = featured.excerpt || '';
    if (dateEl) dateEl.textContent = formatDate(featured.date) || featured.date || '';
    if (readTimeEl) readTimeEl.textContent = featured.readTime || '5 min read';
    if (tagsEl) {
      const lockHtml = featured.locked
        ? `<span class="tag tag-locked" title="Password Protected">${LOCK_ICON_SVG}LOCKED</span>`
        : '';
      tagsEl.innerHTML = lockHtml + (featured.tags || []).map(t =>
        `<span class="tag tag-${getTagClass(t)}">${escapeHtml(t)}</span>`
      ).join('');
    }
  }

  // Compute archive composition counts (mutually exclusive partition -> sums to 100%)
  const total = list.length;
  let cveCount = 0;
  let openLabCount = 0;
  let lockedCount = 0;

  list.forEach(p => {
    if (p.locked) {
      lockedCount++;
    } else if ((p.tags || []).some(t => (t || '').toLowerCase() === 'cve')) {
      cveCount++;
    } else {
      openLabCount++;
    }
  });

  const cvePct = total > 0 ? (cveCount / total) * 100 : 0;
  const openPct = total > 0 ? (openLabCount / total) * 100 : 0;
  const lockedPct = total > 0 ? (lockedCount / total) * 100 : 0;

  const segCve = document.getElementById('dossier-seg-cve');
  const segOpen = document.getElementById('dossier-seg-open');
  const segLocked = document.getElementById('dossier-seg-locked');
  if (segCve) segCve.style.width = `${cvePct.toFixed(1)}%`;
  if (segOpen) segOpen.style.width = `${openPct.toFixed(1)}%`;
  if (segLocked) segLocked.style.width = `${lockedPct.toFixed(1)}%`;

  const cntCve = document.getElementById('dossier-cnt-cve');
  const cntOpen = document.getElementById('dossier-cnt-open');
  const cntLocked = document.getElementById('dossier-cnt-locked');
  const ratioLabel = document.getElementById('dossier-ratio-label');

  if (cntCve) cntCve.textContent = `${cveCount} CVE${cveCount === 1 ? '' : 's'}`;
  if (cntOpen) cntOpen.textContent = `${openLabCount} OPEN LAB${openLabCount === 1 ? '' : 'S'}`;
  if (cntLocked) cntLocked.textContent = `${lockedCount} LOCKED`;
  if (ratioLabel) {
    ratioLabel.textContent = `${cveCount + openLabCount} OPEN / ${total} TOTAL`;
  }
}

function updateFilterCounts(dataset) {
  const list = Array.isArray(dataset) ? dataset : [];
  const buttons = document.querySelectorAll('#tag-filters .filter-btn[data-tag]');
  buttons.forEach(btn => {
    const tag = (btn.dataset.tag || '').toLowerCase();
    if (!tag) return;
    const count = list.filter(p => matchesFilterTag(p, tag)).length;
    let countEl = btn.querySelector('.filter-count');
    if (!countEl) {
      countEl = document.createElement('span');
      countEl.className = 'filter-count';
      btn.appendChild(countEl);
    }
    countEl.textContent = String(count);
  });
}

function updateStats() {
  const dataset = Array.isArray(posts) && posts.length > 0 ? posts : (window.POSTS_DATA || []);
  const total = dataset.length;

  const postsCountEl = document.getElementById('stat-posts');
  const cveCountEl = document.getElementById('stat-cve');
  if (postsCountEl) postsCountEl.textContent = total || '5';
  if (cveCountEl) cveCountEl.textContent = '15+';

  hydrateFeaturedDossier(dataset);
  updateFilterCounts(dataset);

  // For post/index.html telemetry cards
  const statsTotalPosts = document.getElementById('stats-total-posts');
  const statsCveCount = document.getElementById('stats-cve-count');
  const statsLabCount = document.getElementById('stats-lab-count');
  const statusCountNum = document.querySelector('.archive-status-badge .count-num');

  if (statsTotalPosts || statsCveCount || statsLabCount || statusCountNum) {
    let cveTotal = 0;
    let labTotal = 0;

    dataset.forEach(p => {
      const tags = (p.tags || []).map(t => (t || '').toLowerCase());
      if (tags.includes('cve')) {
        cveTotal++;
      }
      if (tags.some(t => t === 'htb' || t === 'ctf' || t === 'hackthebox' || t === 'pentest' || t === 'lab')) {
        labTotal++;
      }
    });

    if (statsTotalPosts) statsTotalPosts.textContent = total;
    if (statsCveCount) statsCveCount.textContent = cveTotal;
    if (statsLabCount) statsLabCount.textContent = labTotal;
    if (statusCountNum) statusCountNum.textContent = total;
  }
}

/* ─── 10. SCROLLSPY FOR TABLE OF CONTENTS ─── */
function initScrollSpy() {
  const headings = document.querySelectorAll('.md-content h2, .md-content h3');
  if (headings.length === 0) return;

  function onScroll() {
    const scrollPos = window.scrollY + 130;
    let currentId = null;

    headings.forEach(h => {
      if (h.offsetTop <= scrollPos) {
        currentId = h.id;
      }
    });

    if (!currentId && headings[0]) {
      currentId = headings[0].id;
    }

    document.querySelectorAll('#toc-nav .toc-link').forEach(link => {
      if (link.dataset.slug === currentId) {
        link.classList.add('active');
      } else {
        link.classList.remove('active');
      }
    });
  }

  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();
}

/* ─── 11. FLOATING BACK TO TOP BUTTON ─── */
function initBackToTop() {
  const btn = document.getElementById('back-to-top');
  if (!btn) return;

  window.addEventListener('scroll', () => {
    if (window.scrollY > 380) {
      btn.classList.add('show');
    } else {
      btn.classList.remove('show');
    }
  }, { passive: true });
}

function scrollToTop() {
  playCyberSound('click');
  window.scrollTo({ top: 0, behavior: 'smooth' });
}
window.scrollToTop = scrollToTop;

/* ─── 12. KEYBOARD SHORTCUTS ─── */
document.addEventListener('keydown', (e) => {
  const activeElement = document.activeElement;
  const isEditing = activeElement && (
    activeElement.tagName === 'INPUT' ||
    activeElement.tagName === 'TEXTAREA'
  );

  // Command Palette Open: Ctrl+K or Cmd+K or / (when not typing in form)
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    openCmdPalette();
    return;
  }

  if (e.key === '/' && !isEditing) {
    e.preventDefault();
    openCmdPalette();
    return;
  }

  // Escape key: close overlays or smoothly scroll to top of page
  if (e.key === 'Escape') {
    const noticeModal = document.getElementById('cyber-notice-modal');
    if (noticeModal && noticeModal.classList.contains('active')) {
      closeCyberNoticeModal();
      return;
    }
    if (document.body.classList.contains('mobile-menu-open')) {
      closeMobileMenu();
      return;
    }
    const palette = document.getElementById('cmd-palette');
    const isPaletteOpen = palette && palette.classList.contains('active');
    const lb = document.getElementById('image-lightbox');
    const isLbOpen = lb && lb.classList.contains('active');

    if (isPaletteOpen) {
      closeCmdPalette();
      return;
    }
    if (isLbOpen) {
      closeLightbox();
      return;
    }
    if (activeElement && activeElement.id === 'search-input') {
      clearSearch();
      activeElement.blur();
      return;
    }

    // Default global action when no modals are open: scroll smoothly to top
    scrollToTop();
    return;
  }

  // Inside Command Palette: Arrow navigation and Enter
  const palette = document.getElementById('cmd-palette');
  if (palette && palette.classList.contains('active')) {
    const cmdItems = palette.querySelectorAll('#cmd-results .cmd-item');
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (cmdItems.length) {
        cmdSelectedIndex = (cmdSelectedIndex + 1) % cmdItems.length;
        updateCmdSelection();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (cmdItems.length) {
        cmdSelectedIndex = (cmdSelectedIndex - 1 + cmdItems.length) % cmdItems.length;
        updateCmdSelection();
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const selectedItem = document.querySelector('.cmd-item.selected');
      if (selectedItem) {
        const cmdId = selectedItem.getAttribute('data-cmd-id');
        if (cmdId) {
          executeCmdAction(cmdId);
        } else {
          const href = selectedItem.getAttribute('href');
          if (href) {
            playCyberSound('open');
            window.location.href = href;
          }
        }
      }
    }
  }
});

function updateCmdSelection() {
  document.querySelectorAll('.cmd-item').forEach((item, idx) => {
    if (idx === cmdSelectedIndex) {
      item.classList.add('selected');
      item.scrollIntoView({ block: 'nearest' });
    } else {
      item.classList.remove('selected');
    }
  });
}

// Live filter in command palette input
document.addEventListener('DOMContentLoaded', () => {
  const cmdInput = document.getElementById('cmd-input');
  if (cmdInput) {
    cmdInput.addEventListener('input', (e) => {
      cmdSelectedIndex = 0;
      filterCmdPalette(e.target.value);
    });
  }
});

/* ─── 13. BANNER LOGIC ─── */
function initBanner() {
  document.documentElement.style.setProperty('--banner-h', '0px');
  if (typeof window.initNoticeModal === 'function') {
    window.initNoticeModal();
    return;
  }
  const script = document.createElement('script');
  const isPostPage = document.body.classList.contains('page-post');
  const isPostIndex = document.body.classList.contains('page-post-index');
  let rel = '';
  if (isPostPage) rel = '../../';
  else if (isPostIndex) rel = '../';
  script.src = rel + 'js/notice-modal.js';
  script.defer = true;
  document.head.appendChild(script);
}

function dismissBanner() {
  playCyberSound('click');
  if (typeof window.closeCyberNoticeModal === 'function') {
    window.closeCyberNoticeModal();
  }
}

function _old_dismiss_stub() {
  playCyberSound('click');
  if (typeof window.closeCyberNoticeModal === 'function') {
    window.closeCyberNoticeModal();
    return;
  }
  const script = document.createElement('script');
  const isPostPage = document.body.classList.contains('page-post');
  const isPostIndex = document.body.classList.contains('page-post-index');
  let rel = '';
  if (isPostPage) rel = '../../';
  else if (isPostIndex) rel = '../';
  script.src = rel + 'js/notice-modal.js';
  script.defer = true;
  document.head.appendChild(script);
  return;
  if (banner) banner.style.display = 'none';
  document.documentElement.style.setProperty('--banner-h', '0px');
}

/* ─── 14. UTILITIES & TOAST ─── */
function formatDate(d) {
  if (!d) return '';
  try {
    return new Date(d + 'T12:00:00').toLocaleDateString('en-US', {
      year: 'numeric',
      month: 'short',
      day: '2-digit'
    });
  } catch (e) {
    return d;
  }
}

function escapeHtml(str) {
  if (!str) return '';
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

let toastTimer = null;
function showToast(text) {
  const toast = document.getElementById('toast');
  const toastText = document.getElementById('toast-text');
  if (!toast || !toastText) return;
  toastText.textContent = text;
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toast.classList.remove('show');
  }, 2200);
}

/* ─── 15. CYBER OPERATIVE COMPANION (KIRA // 0x0D) ─── */
const COMPANION_GREETINGS = [
  { text: "Welcome back. Có gì hay để đọc hôm nay không?", expr: "greeting" },
  { text: "Blog mới lên rồi đó - ghé tab writeups xem thử.", expr: "playful" },
  { text: "Hôm nay đang làm gì? Reversing, web, hay AD stuff?", expr: "cool" },
  { text: "Bắt đầu từ đâu? Search bar ở trên, tags ở sidebar.", expr: "cool" },
  { text: "uziii2208 Security Blogs - mọi thứ đều có nguồn, không có bullshit.", expr: "confident" },
  { text: "Chào. Cứ tự nhiên như ở nhà - blog này không log IP.", expr: "greeting" }
];

const COMPANION_QUOTES = [
  { text: "There is no patch for human stupidity.", author: "Kevin Mitnick", expr: "sarcastic" },
  { text: "Security is not a product, but a process.", author: "Bruce Schneier", expr: "confident" },
  { text: "Given enough eyeballs, all bugs are shallow.", author: "Linus's Law", expr: "cool" },
  { text: "In theory, there is no difference between theory and practice. In practice, there is.", author: "Benjamin Brewster", expr: "tease" },
  { text: "Complexity is the worst enemy of security.", author: "Bruce Schneier", expr: "cool" },
  { text: "88 bytes to overwrite RIP and the shell drops. Assembly doesn't lie.", author: "0x0D Research", expr: "confident" },
  { text: "Ring-0 bug không chỉ là crash - đó là ticket lên SYSTEM nếu biết cách dùng.", author: "Kira", expr: "tease" },
  { text: "Trust the primitive, not the password. AES-GCM + PBKDF2 với iteration đủ cao thì brute force chỉ là lãng phí điện.", author: "0x0D", expr: "confident" },
  { text: "Client-side validation là decoration. Server-side mới là gate.", author: "0x0D", expr: "sarcastic" },
  { text: "ROP chain là nghệ thuật ghép gadget - mỗi địa chỉ đều có lý do để ở đó.", author: "0x0D Research", expr: "cool" },
  { text: "Trước khi nghĩ kernel exploit, check sudo -l và SUID trước. Low-hanging fruit vẫn là fruit.", author: "Kira", expr: "tease" },
  { text: "Unconstrained delegation trong AD là dấu hiệu admin chưa đọc BloodHound output.", author: "0x0D", expr: "sarcastic" },
  { text: "Hack to understand, understand to defend.", author: "@uziii2208", expr: "confident" },
  { text: "Hôm nay là 0-day, ngày mai là CVE, năm sau là conference talk.", author: "0x0D", expr: "playful" },
  { text: "Offensive và defensive không phải đối lập - chúng là hai mặt của cùng một tư duy.", author: "Kira", expr: "cool" }
];

const COMPANION_REACTIONS = [
  { text: "Ơ, click tôi làm gì vậy?", expr: "playful" },
  { text: "Đang rảnh à? Có writeup mới trong blog đó.", expr: "tease" },
  { text: "Cần tìm gì thì dùng search bar tiện hơn - tôi không có full-text index đâu.", expr: "cool" },
  { text: "Bạn vừa click vào một AI character trong một security blog. Cuộc đời thú vị nhỉ.", expr: "sarcastic" },
  { text: "Ok ok, tôi thấy bạn rồi. Cần gợi ý bài đọc không?", expr: "greeting" },
  { text: "Next click tôi sẽ random một quote. Hoặc không. Tôi chưa quyết.", expr: "tease" }
];

let companionDialogueTimer = null;
let companionTypewriterTimer = null;
let companionIdleInterval = null;
let companionClickCombo = 0;
let companionClickComboTimer = null;

function getContextualGreeting() {
  const hour = new Date().getHours();
  if (hour >= 5 && hour < 12) {
    return { text: "Buổi sáng. Cà phê xong chưa? Blog có bài mới.", expr: "greeting" };
  } else if (hour >= 12 && hour < 18) {
    return { text: "Chiều rồi. Đang stuck chỗ nào không, hay chỉ đang đọc?", expr: "greeting" };
  } else if (hour >= 18 && hour < 23) {
    return { text: "Tối là giờ làm việc tốt nhất. Ít distraction, nhiều focus.", expr: "confident" };
  } else {
    return { text: "Khuya thế này mà vẫn online. Respect - nhưng ngủ đủ giấc đấy nhé.", expr: "special" };
  }
}

function showCompanionDialogue(message, author = null, duration = 8500, expression = 'default') {
  const dialogue = document.getElementById('companion-dialogue');
  const textEl = document.getElementById('dialogue-text');
  if (!dialogue || !textEl) return;

  // Trigger expressive visual state transition on canvas
  if (typeof setCompanionExpression === 'function') {
    setCompanionExpression(expression || 'default');
  }

  clearTimeout(companionDialogueTimer);
  clearInterval(companionTypewriterTimer);

  dialogue.classList.remove('show');
  textEl.innerHTML = '';

  // Trigger DOM reflow for smooth animation replay
  void dialogue.offsetWidth;
  dialogue.classList.add('show');

  if (typeof playCyberSound === 'function') {
    try { playCyberSound('pop'); } catch (e) {}
  }

  let idx = 0;
  const chars = Array.from(message);
  companionTypewriterTimer = setInterval(() => {
    if (idx < chars.length) {
      textEl.textContent += chars[idx];
      idx++;
    } else {
      clearInterval(companionTypewriterTimer);
      if (author) {
        const authorEl = document.createElement('span');
        authorEl.className = 'quote-author';
        authorEl.textContent = `— ${author}`;
        textEl.appendChild(authorEl);
      }
    }
  }, 16);

  if (duration > 0) {
    companionDialogueTimer = setTimeout(() => {
      dismissDialogue();
    }, duration);
  }
}

function dismissDialogue() {
  const dialogue = document.getElementById('companion-dialogue');
  if (dialogue) {
    dialogue.classList.remove('show');
  }
  clearTimeout(companionDialogueTimer);
  clearInterval(companionTypewriterTimer);

  // Smoothly return to default idle stance
  if (typeof setCompanionExpression === 'function') {
    setCompanionExpression('default');
  }
}

function interactWithCompanion() {
  const companion = document.getElementById('cyber-companion');
  if (!companion) return;

  // If collapsed, clicking restores it
  if (companion.classList.contains('collapsed')) {
    toggleCompanionCollapse();
    return;
  }

  if (typeof playCyberSound === 'function') {
    try { playCyberSound('click'); } catch (e) {}
  }

  // Click combo detection for special face-to-face easter egg (5 rapid clicks)
  companionClickCombo++;
  clearTimeout(companionClickComboTimer);
  companionClickComboTimer = setTimeout(() => {
    companionClickCombo = 0;
  }, 2200);

  if (companionClickCombo >= 5) {
    companionClickCombo = 0;
    showCompanionDialogue(
      "K-khoan đã... click dồn dập thế làm gì! Tôi là security operative chứ có phải plushie đâu! >///<",
      "Kira // Flustered",
      9500,
      "special"
    );
    return;
  }

  // Holographic re-sync glitch animation + tactical bounce feedback
  const modelWrap = companion.querySelector('.companion-model-wrap');
  if (modelWrap) {
    modelWrap.classList.add('is-syncing');
    modelWrap.style.transform = 'translateY(-8px) scale(1.03)';
    setTimeout(() => {
      modelWrap.classList.remove('is-syncing');
      modelWrap.style.transform = '';
    }, 350);
  }

  // 45% quote, 35% reaction, 20% greeting
  const rand = Math.random();
  if (rand < 0.45) {
    const q = COMPANION_QUOTES[Math.floor(Math.random() * COMPANION_QUOTES.length)];
    showCompanionDialogue(q.text, q.author, 9000, q.expr);
  } else if (rand < 0.80) {
    const r = COMPANION_REACTIONS[Math.floor(Math.random() * COMPANION_REACTIONS.length)];
    showCompanionDialogue(r.text, "Kira // Operative", 8000, r.expr);
  } else {
    const g = COMPANION_GREETINGS[Math.floor(Math.random() * COMPANION_GREETINGS.length)];
    showCompanionDialogue(g.text, "Security Telemetry", 8000, g.expr);
  }
}

function toggleCompanionCollapse(e) {
  if (e && typeof e.stopPropagation === 'function') {
    e.stopPropagation();
  }
  const companion = document.getElementById('cyber-companion');
  const toggleBtn = document.getElementById('companion-toggle-btn');
  if (!companion) return;

  const isCollapsed = companion.classList.toggle('collapsed');
  if (toggleBtn) {
    const icon = toggleBtn.querySelector('.toggle-icon') || toggleBtn;
    icon.textContent = isCollapsed ? '+' : '−';
    toggleBtn.title = isCollapsed ? 'Expand companion' : 'Minimize companion';
    toggleBtn.setAttribute('aria-expanded', isCollapsed ? 'false' : 'true');
  }

  if (isCollapsed) {
    dismissDialogue();
  } else {
    showCompanionDialogue(getContextualGreeting().text, "Kira // 0x0D", 6500, 'default');
  }

  try {
    localStorage.setItem('zeropwn_companion_collapsed', isCollapsed ? 'true' : 'false');
  } catch (err) {}

  if (typeof playCyberSound === 'function') {
    try { playCyberSound('click'); } catch (err) {}
  }
}

function onCompanionPedestalClick(e) {
  if (e && e.target && e.target.closest('#companion-toggle-btn')) {
    return;
  }
  const companion = document.getElementById('cyber-companion');
  if (companion && companion.classList.contains('collapsed')) {
    toggleCompanionCollapse(e);
  }
}

function initCompanion() {
  const companion = document.getElementById('cyber-companion');
  if (!companion) return;

  // Restore saved collapse state (default collapsed unless user explicitly saved 'false')
  let isCollapsed = true;
  try {
    const saved = localStorage.getItem('zeropwn_companion_collapsed');
    isCollapsed = saved !== 'false';
  } catch (e) {
    isCollapsed = true;
  }
  const toggleBtn = document.getElementById('companion-toggle-btn');
  if (isCollapsed) {
    companion.classList.add('collapsed');
    if (toggleBtn) {
      const icon = toggleBtn.querySelector('.toggle-icon') || toggleBtn;
      icon.textContent = '+';
      toggleBtn.title = 'Expand companion';
      toggleBtn.setAttribute('aria-expanded', 'false');
    }
  } else {
    companion.classList.remove('collapsed');
    if (toggleBtn) {
      const icon = toggleBtn.querySelector('.toggle-icon') || toggleBtn;
      icon.textContent = '−';
      toggleBtn.title = 'Minimize companion';
      toggleBtn.setAttribute('aria-expanded', 'true');
    }
  }

  // Load encrypted model stream into in-memory canvas
  try {
    loadSecuredCompanionModel();
  } catch (e) {
    console.warn('Companion model load error:', e);
  }

  // Initial greeting after 1.4s if not collapsed
  setTimeout(() => {
    if (!companion.classList.contains('collapsed')) {
      const g = getContextualGreeting();
      showCompanionDialogue(g.text, "Kira // 0x0D", 7500, g.expr);
    }
  }, 1400);

  // Periodic random quote every 45s if idle & not collapsed
  clearInterval(companionIdleInterval);
  companionIdleInterval = setInterval(() => {
    if (!companion.classList.contains('collapsed')) {
      const dialogue = document.getElementById('companion-dialogue');
      if (!dialogue || !dialogue.classList.contains('show')) {
        const q = COMPANION_QUOTES[Math.floor(Math.random() * COMPANION_QUOTES.length)];
        showCompanionDialogue(q.text, q.author, 8500, q.expr);
      }
    }
  }, 45000);
}

/* ═════════════════════════════════════════════════════════════════════
   CYBER DEFENSE: MULTI-EXPRESSION MATRIX RECONSTRUCTOR ENGINE
   Decodes scrambled in-memory packets dynamically into ImageBitmaps.
   ZERO hardcoded secret keys or seeds (pure self-seeding LCG transform).
   Never exposes plain PNG URLs, blobs, or images in DOM.
   ═════════════════════════════════════════════════════════════════════ */

const companionBitmaps = {};
let currentCompanionExpression = 'default';

async function decodeKiraPacket(b64OrBuffer) {
  try {
    let rawBytes;
    if (typeof b64OrBuffer === 'string') {
      const binStr = atob(b64OrBuffer);
      rawBytes = new Uint8Array(binStr.length);
      for (let i = 0; i < binStr.length; i++) {
        rawBytes[i] = binStr.charCodeAt(i);
      }
    } else if (b64OrBuffer instanceof Uint8Array) {
      rawBytes = b64OrBuffer;
    } else if (b64OrBuffer instanceof ArrayBuffer) {
      rawBytes = new Uint8Array(b64OrBuffer);
    } else {
      return null;
    }

    const magic = String.fromCharCode(rawBytes[0], rawBytes[1], rawBytes[2], rawBytes[3]);
    if (magic !== 'KZ8M') {
      return null;
    }

    const view = new DataView(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength);
    const salt = view.getUint16(20);
    const payloadLen = view.getUint32(22);
    const payloadOffset = 26;

    const descrambled = new Uint8Array(payloadLen);
    let state = salt;
    for (let i = 0; i < payloadLen; i++) {
      state = (Math.imul(state, 1103515245) + 12345) & 0x7FFFFFFF;
      descrambled[i] = rawBytes[payloadOffset + i] ^ ((state >> 16) & 0xFF);
    }

    const blob = new Blob([descrambled], { type: 'image/webp' });
    return await createImageBitmap(blob);
  } catch (err) {
    console.warn('[!] Kira packet decode failure:', err);
    return null;
  }
}

async function setCompanionExpression(exprKey) {
  const canvas = document.getElementById('companion-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const targetKey = (window.__KIRA_EXPRESSIONS__ && window.__KIRA_EXPRESSIONS__[exprKey]) ? exprKey : 'default';

  // Decode lazily on demand if not yet cached
  if (!companionBitmaps[targetKey] && window.__KIRA_EXPRESSIONS__ && window.__KIRA_EXPRESSIONS__[targetKey]) {
    try {
      companionBitmaps[targetKey] = await decodeKiraPacket(window.__KIRA_EXPRESSIONS__[targetKey]);
    } catch (e) {
      console.warn('[!] Expression lazy decode error:', targetKey, e);
    }
  }

  const bitmap = companionBitmaps[targetKey] || companionBitmaps['default'];
  if (!bitmap) return;

  if (currentCompanionExpression !== targetKey) {
    currentCompanionExpression = targetKey;
    const modelWrap = document.querySelector('.companion-model-wrap');
    if (modelWrap) {
      modelWrap.classList.add('is-shifting');
      setTimeout(() => modelWrap.classList.remove('is-shifting'), 220);
    }
  }

  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
}

async function loadSecuredCompanionModel() {
  const canvas = document.getElementById('companion-canvas');
  if (!canvas) return;

  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  canvas.width = 416;
  canvas.height = 624;

  // 1. Await in-memory expression matrix if deferred
  if (!window.__KIRA_EXPRESSIONS__) {
    await new Promise(resolve => setTimeout(resolve, 50));
  }

  if (window.__KIRA_EXPRESSIONS__) {
    // 2. Decode 'default' expression first for instant 0ms painting
    try {
      const defaultBmp = await decodeKiraPacket(window.__KIRA_EXPRESSIONS__['default'] || window.__KIRA_MATRIX_DATA__);
      if (defaultBmp) {
        companionBitmaps['default'] = defaultBmp;
        currentCompanionExpression = 'default';
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(defaultBmp, 0, 0, canvas.width, canvas.height);
      }
    } catch (e) {
      console.warn('[!] Companion default decode error:', e);
    }

    // 3. Pre-decode other expressions in background queue
    setTimeout(async () => {
      for (const [key, b64] of Object.entries(window.__KIRA_EXPRESSIONS__)) {
        if (key !== 'default' && !companionBitmaps[key]) {
          try {
            companionBitmaps[key] = await decodeKiraPacket(b64);
          } catch (e) {}
        }
      }
    }, 120);
  } else {
    // 4. Binary stream fetch fallback
    const binPath = canvas.getAttribute('data-model-bin') || 'photos/model.bin';
    try {
      const resp = await fetch(binPath);
      if (resp.ok) {
        const rawBuffer = await resp.arrayBuffer();
        const defaultBmp = await decodeKiraPacket(rawBuffer);
        if (defaultBmp) {
          companionBitmaps['default'] = defaultBmp;
          ctx.clearRect(0, 0, canvas.width, canvas.height);
          ctx.drawImage(defaultBmp, 0, 0, canvas.width, canvas.height);
        }
      }
    } catch (e) {
      console.warn('[!] Fetch matrix stream error:', e);
    }
  }

  // Poison canvas export methods so console / scraper execution returns blank decoy
  canvas.toDataURL = function() {
    return 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
  };
  canvas.toBlob = function(cb) {
    if (typeof cb === 'function') cb(new Blob([], { type: 'image/png' }));
  };
}

function initConsoleDefense() {
  try {
    const bannerStyle = 'color: #e8192c; font-size: 16px; font-weight: bold; font-family: monospace; text-shadow: 0 0 8px rgba(232, 25, 44, 0.7);';
    const infoStyle = 'color: #38ef7d; font-size: 11px; font-family: monospace;';
    const warnStyle = 'color: #8888aa; font-size: 10px; font-family: monospace;';
    console.log('%c[!] uziii2208 // LEVEL-5 ASSET & CONTENT DEFENSE ACTIVE', bannerStyle);
    console.log('%c[+] Anti-Tamper, Steganographic Provenance & OPSEC Shields Enforced.', infoStyle);
    console.log('%c[*] Unauthorized reproduction of Operative Kira (0x0D) & classified exploit research is strictly monitored.', warnStyle);
  } catch (e) {}
}

function initContentShield() {
  // 1. Global Context Menu Shield: Disable right-click across the ENTIRE document
  // (Neutralizes browser context menu shown in error.png)
  window.addEventListener('contextmenu', (e) => {
    const target = e.target;
    // Strictly allow right-click ONLY inside code blocks or text inputs
    const isInsideCode = target && (
      target.closest('pre') ||
      target.closest('code') ||
      target.closest('input') ||
      target.closest('textarea')
    );

    if (!isInsideCode) {
      e.preventDefault();
      if (typeof showToast === 'function') {
        showToast('[OPSEC ALERT] Context extraction locked // Level-5 defense active.');
      }
      if (typeof playCyberSound === 'function') {
        try { playCyberSound('error'); } catch (err) {}
      }
      return false;
    }
  }, true);

  // 2. Anti-Copy Engine: Strictly allow copying ONLY from code blocks or inputs
  document.addEventListener('copy', (e) => {
    const selection = window.getSelection();
    if (!selection || selection.rangeCount === 0 || selection.isCollapsed) return;

    let anchorNode = selection.anchorNode;
    if (anchorNode && anchorNode.nodeType === Node.TEXT_NODE) {
      anchorNode = anchorNode.parentElement;
    }

    const isInsideCode = anchorNode && (
      anchorNode.closest('pre') ||
      anchorNode.closest('code') ||
      anchorNode.closest('.code-block-wrap') ||
      anchorNode.closest('input') ||
      anchorNode.closest('textarea')
    );

    if (!isInsideCode) {
      e.preventDefault();
      if (e.clipboardData) {
        e.clipboardData.clearData();
      }
      if (typeof showToast === 'function') {
        showToast('[OPSEC] Prose copying prohibited. Only code blocks may be copied.');
      }
      if (typeof playCyberSound === 'function') {
        try { playCyberSound('error'); } catch (err) {}
      }
    }
  });

  // 3. Global Drag & Drop Shield: Prevent dragging any canvas, image, or text
  window.addEventListener('dragstart', (e) => {
    e.preventDefault();
    return false;
  }, true);

  // 4. Global Keyboard Shortcut Armor: Block DevTools (F12, Ctrl+Shift+I/J/C), View Source (Ctrl+U), Save (Ctrl+S), Select All (Ctrl+A)
  window.addEventListener('keydown', (e) => {
    const isCtrlOrCmd = e.ctrlKey || e.metaKey;
    const target = e.target;
    const isInput = target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA');

    if (isInput) return;

    // Prevent F12 and DevTools shortcuts (Ctrl+Shift+I / J / C)
    if (e.key === 'F12' || (isCtrlOrCmd && e.shiftKey && ['I', 'i', 'J', 'j', 'C', 'c'].includes(e.key))) {
      e.preventDefault();
      if (typeof showToast === 'function') {
        showToast('[DEFENSE] Debugger console hotkey blocked.');
      }
      return false;
    }

    // Prevent Ctrl+U / Cmd+U (View Source)
    if (isCtrlOrCmd && (e.key === 'u' || e.key === 'U')) {
      e.preventDefault();
      if (typeof showToast === 'function') {
        showToast('[OPSEC] Source payload inspection restricted.');
      }
      return false;
    }

    // Prevent Ctrl+S / Cmd+S (Save page as HTML)
    if (isCtrlOrCmd && (e.key === 's' || e.key === 'S')) {
      e.preventDefault();
      if (typeof showToast === 'function') {
        showToast('[OPSEC] Offline clone extraction blocked.');
      }
      if (typeof playCyberSound === 'function') {
        try { playCyberSound('error'); } catch (err) {}
      }
      return false;
    }

    // Prevent Ctrl+A / Cmd+A outside code blocks
    if (isCtrlOrCmd && (e.key === 'a' || e.key === 'A')) {
      const selection = window.getSelection();
      let isInsideCode = false;
      if (selection && selection.anchorNode) {
        let node = selection.anchorNode.nodeType === Node.TEXT_NODE ? selection.anchorNode.parentElement : selection.anchorNode;
        isInsideCode = node && (node.closest('pre') || node.closest('code'));
      }
      if (!isInsideCode) {
        e.preventDefault();
        if (typeof showToast === 'function') {
          showToast('[OPSEC] Bulk selection disabled.');
        }
        return false;
      }
    }
  }, true);
}

// Global exposure for onclick bindings
window.interactWithCompanion = interactWithCompanion;
window.dismissDialogue = dismissDialogue;
window.toggleCompanionCollapse = toggleCompanionCollapse;
window.onCompanionPedestalClick = onCompanionPedestalClick;
window.setCompanionExpression = setCompanionExpression;

/* ─── INITIAL EXECUTION (ROBUST BOOT WITH READYSTATE CHECK) ─── */
function boot() {
  try { initConsoleDefense(); } catch (e) {}
  try { initContentShield(); } catch (e) {}
  try { initTheme(); } catch (e) { console.warn('Theme init:', e); }
  try { initSpecularSurfaces(); } catch (e) { console.warn('Specular init:', e); }
  try { initBanner(); } catch (e) { console.warn('Banner init:', e); }
  try { updateSFXButtonUI(); } catch (e) { console.warn('SFX UI init:', e); }
  try { initScrambleEffects(); } catch (e) { console.warn('Scramble init:', e); }

  // Canvas background (Hero, post detail view, or post archive view)
  if (document.getElementById('cyber-canvas')) {
    try { initCyberCanvas(); } catch (e) { console.warn('Canvas init:', e); }
  }

  // Interactive Operative Companion
  if (document.getElementById('cyber-companion')) {
    try { initCompanion(); } catch (e) { console.warn('Companion init:', e); }
  }

  // If on homepage or post archive list
  if (document.getElementById('post-list')) {
    try { initViewMode(); } catch (e) { console.warn('ViewMode init:', e); }
    try { initData(); } catch (e) { console.error('Data init error:', e); }
  }

  // If on single post page
  if (document.body.classList.contains('page-post')) {
    try { initReadingProgressBar(); } catch (e) { console.warn('Progress bar:', e); }
    try { processCodeBlocks(document.getElementById('post-view-content')); } catch (e) { console.warn('Code blocks:', e); }
    try { renderLaTeX(document.getElementById('post-view-content') || document.body); } catch (e) { console.warn('LaTeX render:', e); }
    try { initImageLightbox(); } catch (e) { console.warn('Lightbox:', e); }
    try { initScrollSpy(); } catch (e) { console.warn('ScrollSpy:', e); }
  } else {
    try { renderLaTeX(document.body); } catch (e) { console.warn('LaTeX render:', e); }
  }

  try { initBackToTop(); } catch (e) { console.warn('BackToTop:', e); }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot);
} else {
  boot();
}

window.addEventListener('load', () => {
  try {
    const target = document.getElementById('post-view-content') || document.body;
    renderLaTeX(target);
  } catch (e) {}
});

(() => {
  const CHART_MODE_KEY = 'void-chart-mode';
  const THEME_KEY = 'void-theme';
  const RING_RADIUS = 17;
  const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;
  const DONUT_RADIUS = 64;
  const DONUT_CIRCUMFERENCE = 2 * Math.PI * DONUT_RADIUS;

  const prefersReducedMotion = () =>
    Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);

  function loadStoredChartMode() {
    try {
      const m = localStorage.getItem(CHART_MODE_KEY);
      return m === 'bars' || m === 'area' ? m : 'area';
    } catch {
      return 'area';
    }
  }

  const state = {
    activeTab: 'dashboard',
    logStatus: 'all',
    logSearch: '',
    ruleType: 'all',
    ruleSearch: '',
    blocklists: [],
    presets: [],
    rules: [],
    clientNames: {},
    editingClientIP: '',
    pausedUntil: null,
    protectionEnabled: true,
    pollTimer: null,
    pointerDownNode: null,
    chartMode: loadStoredChartMode(),
    lastTimelineBuckets: [],
    kpiValues: {},
    kpiRafs: {},
  };

  // Theme management
  function getPreferredTheme() {
    try {
      const stored = localStorage.getItem(THEME_KEY);
      if (stored === 'light' || stored === 'dark') return stored;
    } catch {
      // ignore storage access issues
    }
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
    return 'light';
  }

  function applyTheme(theme, persist = false) {
    const resolved = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.dataset.theme = resolved;
    const btn = document.getElementById('btn-theme-toggle');
    if (btn) {
      const nextLabel = resolved === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
      btn.setAttribute('aria-label', nextLabel);
      btn.setAttribute('title', nextLabel);
    }
    if (persist) {
      try {
        localStorage.setItem(THEME_KEY, resolved);
      } catch {
        // ignore storage access issues
      }
    }
  }

  function initTheme() {
    applyTheme(getPreferredTheme(), false);
    if (window.matchMedia) {
      const mq = window.matchMedia('(prefers-color-scheme: dark)');
      const onChange = (e) => {
        try {
          const stored = localStorage.getItem(THEME_KEY);
          if (stored === 'light' || stored === 'dark') return;
        } catch {
          // ignore
        }
        applyTheme(e.matches ? 'dark' : 'light', false);
      };
      if (mq.addEventListener) {
        mq.addEventListener('change', onChange);
      }
    }
  }

  document.addEventListener('pointerdown', (e) => {
    state.pointerDownNode = e.target;
  });
  document.addEventListener('pointerup', () => {
    state.pointerDownNode = null;
  });
  document.addEventListener('pointercancel', () => {
    state.pointerDownNode = null;
  });

  function shouldPreserveSelection(container) {
    if (!container) return false;
    if (state.pointerDownNode && container.contains(state.pointerDownNode)) {
      return true;
    }
    const sel = window.getSelection ? window.getSelection() : null;
    if (!sel || sel.isCollapsed || sel.rangeCount === 0) {
      return false;
    }
    return container.contains(sel.anchorNode) || container.contains(sel.focusNode);
  }

  async function copyText(text) {
    if (!text) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      showToast(`Copied ${text}`, 'success');
    } catch {
      showToast('Failed to copy to clipboard', 'error');
    }
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(message, kind = 'info') {
    const container = document.getElementById('toast-container');
    const el = document.createElement('div');
    el.className = `toast toast-${kind}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => el.classList.add('toast-out'), 3200);
    setTimeout(() => el.remove(), 3500);
  }

  async function api(path, options = {}) {
    const opts = {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options,
    };
    const resp = await fetch(path, opts);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function formatNumber(n) {
    return Number(n || 0).toLocaleString();
  }

  function formatTime(iso) {
    if (!iso) return 'Never';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return 'Never';
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function formatDateTime(iso) {
    if (!iso) return 'Never';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return 'Never';
    return d.toLocaleString();
  }

  function animateMetric(elId, target, formatter) {
    const el = document.getElementById(elId);
    if (!el) return;
    const nextVal = Number(target || 0);
    const hasPrev = Object.prototype.hasOwnProperty.call(state.kpiValues, elId);
    const prevVal = hasPrev ? state.kpiValues[elId] : 0;

    if (hasPrev && Math.abs(prevVal - nextVal) < 0.001) {
      return;
    }

    if (state.kpiRafs[elId]) {
      cancelAnimationFrame(state.kpiRafs[elId]);
      delete state.kpiRafs[elId];
    }

    state.kpiValues[elId] = nextVal;

    if (prefersReducedMotion() || (!hasPrev && nextVal === 0)) {
      el.textContent = formatter(nextVal);
      return;
    }

    const duration = 420;
    const start = performance.now();

    function step(now) {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      const current = prevVal + (nextVal - prevVal) * eased;
      el.textContent = formatter(progress < 1 ? current : nextVal);
      if (progress < 1) {
        state.kpiRafs[elId] = requestAnimationFrame(step);
      } else {
        delete state.kpiRafs[elId];
      }
    }

    state.kpiRafs[elId] = requestAnimationFrame(step);
  }

  function updateProtectionUI(enabled) {
    const isOn = Boolean(enabled);
    state.protectionEnabled = isOn;
    const toggle = document.getElementById('blocking-toggle');
    const text = document.getElementById('status-text');
    if (toggle) {
      toggle.classList.toggle('is-on', isOn);
      toggle.classList.toggle('is-off', !isOn);
      toggle.setAttribute('aria-checked', String(isOn));
    }
    if (text) {
      text.textContent = isOn ? 'Blocking On' : 'Blocking Off';
    }
  }

  async function loadStatus() {
    try {
      const data = await api('/api/status');
      document.getElementById('dns-addr-badge').textContent = data.dns_addr || ':5300';
      updateProtectionUI(data.protection_enabled);
    } catch (err) {
      console.error(err);
    }
  }

  async function loadDashboard() {
    try {
      const data = await api('/api/stats');
      const sum = data.summary || {};
      state.clientNames = data.client_names || {};
      updateProtectionUI(data.protection_enabled);

      const totalQueries = Number(sum.total_queries || 0);
      const blockedQueries = Number(sum.blocked_queries || 0);
      const blockPct = Number(sum.block_percentage || 0);
      const blockedDomains = Number(data.blocked_domains_count || 0);
      const cacheRate = Number(sum.cache_hit_rate || 0);
      const latencyMs = Number(sum.avg_latency_ms || 0);
      const cacheEntries = Number(data.cache_entries || 0);

      animateMetric('kpi-total', totalQueries, v => formatNumber(Math.round(v)));
      animateMetric('kpi-blocked', blockedQueries, v => formatNumber(Math.round(v)));
      animateMetric('kpi-block-pct', blockPct, v => `${v.toFixed(1)}%`);
      animateMetric('kpi-domains', blockedDomains, v => formatNumber(Math.round(v)));
      animateMetric('kpi-cache-rate', cacheRate, v => `${v.toFixed(1)}%`);
      animateMetric('kpi-latency', latencyMs, v => `${v.toFixed(1)} ms`);
      animateMetric('kpi-cache-entries', cacheEntries, v => formatNumber(Math.round(v)));

      const blockBar = document.getElementById('kpi-block-bar');
      if (blockBar) {
        blockBar.style.width = `${Math.min(100, Math.max(0, blockPct)).toFixed(1)}%`;
      }

      const ringProg = document.getElementById('kpi-cache-ring-progress');
      if (ringProg) {
        const clamped = Math.min(100, Math.max(0, cacheRate));
        ringProg.style.strokeDasharray = String(RING_CIRCUMFERENCE.toFixed(3));
        ringProg.style.strokeDashoffset = String((RING_CIRCUMFERENCE * (1 - clamped / 100)).toFixed(3));
      }

      const timeline = sum.timeline || [];
      state.lastTimelineBuckets = timeline;
      renderKpiSparkline(timeline);
      renderTimelineChart(timeline);
      renderBreakdownChart(sum);
      renderCountTable('top-blocked-body', sum.top_blocked || [], 'No blocked queries yet', 'blocked');
      renderCountTable('top-clients-body', sum.top_clients || [], 'No client activity yet', 'clients');
    } catch (err) {
      console.error(err);
    }
  }

  function openLogsWithStatus(status) {
    const target = status || 'all';
    state.logStatus = target;
    document.querySelectorAll('#log-status-pills .pill').forEach(p => {
      p.classList.toggle('active', p.dataset.status === target);
    });
    switchTab('logs');
  }

  function buildMonotonePath(points) {
    if (!points.length) return '';
    if (points.length === 1) return `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
    const n = points.length;
    const dx = new Array(n - 1);
    const dy = new Array(n - 1);
    const slopes = new Array(n - 1);
    for (let i = 0; i < n - 1; i++) {
      dx[i] = points[i + 1].x - points[i].x;
      dy[i] = points[i + 1].y - points[i].y;
      slopes[i] = dx[i] !== 0 ? dy[i] / dx[i] : 0;
    }

    const tangents = new Array(n);
    tangents[0] = slopes[0];
    tangents[n - 1] = slopes[n - 2];
    for (let i = 1; i < n - 1; i++) {
      if (slopes[i - 1] * slopes[i] <= 0) {
        tangents[i] = 0;
      } else {
        const w1 = 2 * dx[i] + dx[i - 1];
        const w2 = dx[i] + 2 * dx[i - 1];
        tangents[i] = (w1 + w2) / (w1 / slopes[i - 1] + w2 / slopes[i]);
      }
    }

    let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
    for (let i = 0; i < n - 1; i++) {
      const h = dx[i] / 3;
      const cp1x = points[i].x + h;
      const cp1y = points[i].y + tangents[i] * h;
      const cp2x = points[i + 1].x - h;
      const cp2y = points[i + 1].y - tangents[i + 1] * h;
      d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${points[i + 1].x.toFixed(1)} ${points[i + 1].y.toFixed(1)}`;
    }
    return d;
  }

  function renderKpiSparkline(buckets) {
    const el = document.getElementById('kpi-sparkline');
    if (!el) return;
    const slice = buckets.slice(-20);
    const totals = slice.map(b => Number(b.allowed || 0) + Number(b.blocked || 0));
    const sig = JSON.stringify(totals);
    if (el.dataset.sig === sig) return;
    el.dataset.sig = sig;

    if (totals.length < 2) {
      el.innerHTML = '';
      return;
    }

    const w = 84;
    const h = 26;
    const maxVal = Math.max(...totals, 1);
    const pts = totals.map((val, idx) => ({
      x: (idx / (totals.length - 1)) * w,
      y: h - 3 - (val / maxVal) * (h - 6),
    }));

    const linePath = buildMonotonePath(pts);
    const areaPath = `${linePath} L ${w.toFixed(1)} ${h} L 0 ${h} Z`;

    el.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
        <defs>
          <linearGradient id="kpi-spark-grad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--grad-allowed-1)" stop-opacity="0.32" />
            <stop offset="100%" stop-color="var(--grad-allowed-1)" stop-opacity="0.02" />
          </linearGradient>
        </defs>
        <path d="${areaPath}" fill="url(#kpi-spark-grad)"></path>
        <path d="${linePath}" fill="none" stroke="var(--grad-allowed-1)" stroke-width="1.75" stroke-linecap="round"></path>
      </svg>
    `;
  }

  // Renders a client as a button that opens the naming dialog. Named clients keep their IP visible.
  function clientButton(ip) {
    const name = state.clientNames[ip];
    const label = name
      ? `<span class="client-name truncate">${escapeHtml(name)}</span><span class="client-ip mono">${escapeHtml(ip)}</span>`
      : `<span class="mono truncate">${escapeHtml(ip)}</span>`;
    const title = name ? `Rename ${name} (${ip})` : `Name ${ip}`;
    return `<button type="button" class="client-btn" data-name-client="${escapeHtml(ip)}" title="${escapeHtml(title)}" aria-label="${escapeHtml(title)}">${label}</button>`;
  }

  function renderCountTable(tbodyId, items, emptyMsg, barKind = 'clients') {
    const tbody = document.getElementById(tbodyId);
    if (shouldPreserveSelection(tbody)) return;
    const isClients = barKind === 'clients';
    const sig = JSON.stringify(isClients ? [items, state.clientNames] : items);
    if (tbody.dataset.sig === sig) return;
    tbody.dataset.sig = sig;
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="2" class="empty">${escapeHtml(emptyMsg)}</td></tr>`;
      return;
    }
    const maxCount = Math.max(...items.map(i => Number(i.count || 0)), 1);
    tbody.innerHTML = items.map(item => {
      const pct = Math.max(4, Math.round((Number(item.count || 0) / maxCount) * 100));
      return `
        <tr>
          <td class="mono">
            <div class="rank-cell">
              <div class="domain-cell">
                ${isClients ? clientButton(item.name) : `<span class="truncate" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</span>`}
                <button type="button" class="copy-btn" data-copy="${escapeHtml(item.name)}" title="Copy" aria-label="Copy ${escapeHtml(item.name)}">Copy</button>
              </div>
              <div class="rank-bar-track" aria-hidden="true">
                <div class="rank-bar-fill rank-bar-${escapeHtml(barKind)}" style="width:${pct}%"></div>
              </div>
            </div>
          </td>
          <td class="num">${formatNumber(item.count)}</td>
        </tr>
      `;
    }).join('');
  }

  function renderTimelineChart(buckets) {
    const container = document.getElementById('timeline-chart');
    if (!container) return;
    if (!buckets.length) {
      container.dataset.sig = '';
      container.innerHTML = '<div class="empty">No timeline data</div>';
      return;
    }

    const mode = state.chartMode === 'bars' ? 'bars' : 'area';
    const sig = `${mode}:${JSON.stringify(buckets)}`;
    if (container.dataset.sig === sig) return;

    const shouldAnimate = !container.dataset.sig || container.dataset.mode !== mode;
    container.dataset.sig = sig;
    container.dataset.mode = mode;

    const width = 820;
    const height = 216;
    const padLeft = 40;
    const padRight = 14;
    const padTop = 14;
    const padBottom = 28;
    const plotW = width - padLeft - padRight;
    const plotH = height - padTop - padBottom;
    const baseY = padTop + plotH;

    let maxVal = 1;
    for (const b of buckets) {
      const total = (b.allowed || 0) + (b.blocked || 0);
      if (total > maxVal) maxVal = total;
    }

    const step = plotW / buckets.length;
    const barW = Math.max(4, step - 3.5);

    const defs = `
      <defs>
        <linearGradient id="tl-grad-allowed" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--grad-allowed-1)" stop-opacity="0.34" />
          <stop offset="100%" stop-color="var(--grad-allowed-2)" stop-opacity="0.02" />
        </linearGradient>
        <linearGradient id="tl-grad-blocked" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--grad-blocked-1)" stop-opacity="0.38" />
          <stop offset="100%" stop-color="var(--grad-blocked-2)" stop-opacity="0.04" />
        </linearGradient>
        <linearGradient id="tl-bar-allowed" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--grad-allowed-2)" />
          <stop offset="100%" stop-color="var(--grad-allowed-1)" stop-opacity="0.82" />
        </linearGradient>
        <linearGradient id="tl-bar-blocked" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--grad-blocked-2)" />
          <stop offset="100%" stop-color="var(--grad-blocked-1)" stop-opacity="0.88" />
        </linearGradient>
      </defs>
    `;

    const midVal = Math.round(maxVal / 2);
    const gridLines = `
      <text x="${padLeft - 8}" y="${padTop + 4}" fill="var(--muted)" font-size="11" text-anchor="end">${formatNumber(maxVal)}</text>
      <text x="${padLeft - 8}" y="${padTop + plotH / 2 + 4}" fill="var(--muted)" font-size="11" text-anchor="end">${formatNumber(midVal)}</text>
      <text x="${padLeft - 8}" y="${baseY + 4}" fill="var(--muted)" font-size="11" text-anchor="end">0</text>
      <line x1="${padLeft}" y1="${padTop}" x2="${width - padRight}" y2="${padTop}" stroke="var(--chart-grid)" stroke-dasharray="3 3" />
      <line x1="${padLeft}" y1="${padTop + plotH / 2}" x2="${width - padRight}" y2="${padTop + plotH / 2}" stroke="var(--chart-grid)" stroke-dasharray="3 3" />
      <line x1="${padLeft}" y1="${baseY}" x2="${width - padRight}" y2="${baseY}" stroke="var(--chart-baseline)" />
    `;

    const labelIndices = [0, 15, 30, 45, buckets.length - 1];
    const xLabels = labelIndices
      .filter(idx => idx >= 0 && idx < buckets.length)
      .map(idx => {
        const x = mode === 'bars'
          ? padLeft + idx * step + step / 2
          : padLeft + (buckets.length > 1 ? (idx / (buckets.length - 1)) * plotW : plotW / 2);
        return `<text x="${x.toFixed(1)}" y="${height - 6}" fill="var(--muted)" font-size="11" text-anchor="middle">${escapeHtml(buckets[idx].label)}</text>`;
      }).join('');

    const coords = buckets.map((b, i) => {
      const allowed = Number(b.allowed || 0);
      const blocked = Number(b.blocked || 0);
      const total = allowed + blocked;
      const x = mode === 'bars'
        ? padLeft + i * step + step / 2
        : padLeft + (buckets.length > 1 ? (i / (buckets.length - 1)) * plotW : plotW / 2);
      const allowedY = baseY - (allowed / maxVal) * plotH;
      const totalY = baseY - (total / maxVal) * plotH;
      return { x, allowedY, totalY, allowed, blocked, total, label: b.label };
    });

    let seriesHtml = '';
    if (mode === 'bars') {
      const bars = coords.map((c, i) => {
        const bx = padLeft + i * step + (step - barW) / 2;
        const allowedH = baseY - c.allowedY;
        const blockedH = c.allowedY - c.totalY;
        let rects = '';
        if (allowedH > 0) {
          rects += `<rect class="tl-bar-rect" data-idx="${i}" x="${bx.toFixed(1)}" y="${c.allowedY.toFixed(1)}" width="${barW.toFixed(1)}" height="${allowedH.toFixed(1)}" fill="url(#tl-bar-allowed)" rx="${blockedH > 0 ? 1 : 2.5}"></rect>`;
        }
        if (blockedH > 0) {
          rects += `<rect class="tl-bar-rect" data-idx="${i}" x="${bx.toFixed(1)}" y="${c.totalY.toFixed(1)}" width="${barW.toFixed(1)}" height="${blockedH.toFixed(1)}" fill="url(#tl-bar-blocked)" rx="2.5"></rect>`;
        }
        if (c.total === 0) {
          rects += `<rect class="tl-bar-rect" data-idx="${i}" x="${bx.toFixed(1)}" y="${(baseY - 1.5).toFixed(1)}" width="${barW.toFixed(1)}" height="1.5" fill="var(--chart-baseline)" rx="0.75"></rect>`;
        }
        return rects;
      }).join('');
      seriesHtml = `<g class="tl-series">${bars}</g>`;
    } else {
      const allowedPts = coords.map(c => ({ x: c.x, y: c.allowedY }));
      const totalPts = coords.map(c => ({ x: c.x, y: c.totalY }));
      const allowedLine = buildMonotonePath(allowedPts);
      const totalLine = buildMonotonePath(totalPts);

      const allowedArea = `${allowedLine} L ${coords[coords.length - 1].x.toFixed(1)} ${baseY.toFixed(1)} L ${coords[0].x.toFixed(1)} ${baseY.toFixed(1)} Z`;

      // Stacked blocked band between allowedLine (reversed) and totalLine
      const reversedAllowed = buildMonotonePath([...allowedPts].reverse());
      const blockedBand = `${totalLine} L ${coords[coords.length - 1].x.toFixed(1)} ${coords[coords.length - 1].allowedY.toFixed(1)} ${reversedAllowed.replace(/^M/, 'L')} Z`;

      seriesHtml = `
        <g class="tl-area-series">
          <path d="${allowedArea}" fill="url(#tl-grad-allowed)"></path>
          <path d="${blockedBand}" fill="url(#tl-grad-blocked)"></path>
          <path d="${allowedLine}" fill="none" stroke="var(--grad-allowed-1)" stroke-width="2" stroke-linecap="round"></path>
          <path d="${totalLine}" fill="none" stroke="var(--grad-blocked-1)" stroke-width="2" stroke-linecap="round"></path>
        </g>
      `;
    }

    const hoverOverlay = `
      <line id="tl-crosshair" class="tl-crosshair" x1="0" y1="${padTop}" x2="0" y2="${baseY}" opacity="0"></line>
      <circle id="tl-dot-allowed" class="tl-hover-dot" cx="0" cy="0" r="4.5" fill="var(--grad-allowed-1)" opacity="0"></circle>
      <circle id="tl-dot-blocked" class="tl-hover-dot" cx="0" cy="0" r="4.5" fill="var(--grad-blocked-1)" opacity="0"></circle>
      <rect class="tl-hit-area" x="${padLeft}" y="${padTop}" width="${plotW}" height="${plotH}" fill="transparent" style="cursor:crosshair"></rect>
    `;

    container.classList.toggle('chart-animate', shouldAnimate);
    container.innerHTML = `
      <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="DNS queries timeline">
        ${defs}
        ${gridLines}
        ${seriesHtml}
        ${xLabels}
        ${hoverOverlay}
      </svg>
      <div id="tl-tooltip" class="chart-tooltip" role="status" aria-hidden="true"></div>
    `;

    const svg = container.querySelector('svg');
    const hitArea = svg.querySelector('.tl-hit-area');
    const crosshair = svg.querySelector('#tl-crosshair');
    const dotAllowed = svg.querySelector('#tl-dot-allowed');
    const dotBlocked = svg.querySelector('#tl-dot-blocked');
    const tooltip = container.querySelector('#tl-tooltip');
    const barRects = mode === 'bars' ? Array.from(svg.querySelectorAll('.tl-bar-rect')) : [];

    function hideTooltip() {
      crosshair.setAttribute('opacity', '0');
      dotAllowed.setAttribute('opacity', '0');
      dotBlocked.setAttribute('opacity', '0');
      tooltip.classList.remove('visible');
      tooltip.setAttribute('aria-hidden', 'true');
      if (barRects.length) {
        barRects.forEach(r => r.classList.remove('dimmed'));
      }
    }

    hitArea.addEventListener('pointermove', (e) => {
      const rect = svg.getBoundingClientRect();
      if (!rect.width) return;
      const svgX = ((e.clientX - rect.left) / rect.width) * width;
      const clampedX = Math.min(padLeft + plotW, Math.max(padLeft, svgX));
      let idx = 0;
      if (mode === 'bars') {
        idx = Math.min(coords.length - 1, Math.max(0, Math.floor((clampedX - padLeft) / step)));
      } else if (coords.length > 1) {
        idx = Math.min(coords.length - 1, Math.max(0, Math.round(((clampedX - padLeft) / plotW) * (coords.length - 1))));
      }

      const pt = coords[idx];
      if (!pt) return;

      crosshair.setAttribute('x1', pt.x.toFixed(1));
      crosshair.setAttribute('x2', pt.x.toFixed(1));
      crosshair.setAttribute('opacity', '1');

      dotAllowed.setAttribute('cx', pt.x.toFixed(1));
      dotAllowed.setAttribute('cy', pt.allowedY.toFixed(1));
      dotAllowed.setAttribute('opacity', pt.allowed > 0 || pt.total === 0 ? '1' : '0');

      dotBlocked.setAttribute('cx', pt.x.toFixed(1));
      dotBlocked.setAttribute('cy', pt.totalY.toFixed(1));
      dotBlocked.setAttribute('opacity', pt.blocked > 0 ? '1' : '0');

      if (barRects.length) {
        barRects.forEach(r => r.classList.toggle('dimmed', Number(r.dataset.idx) !== idx));
      }

      const blockPct = pt.total > 0 ? ((pt.blocked / pt.total) * 100).toFixed(1) : '0.0';
      tooltip.innerHTML = `
        <div class="tt-time">${escapeHtml(pt.label)}</div>
        <div class="tt-row">
          <span class="tt-label"><span class="tt-dot" style="background:var(--grad-allowed-1)"></span>Allowed / Cached</span>
          <strong>${formatNumber(pt.allowed)}</strong>
        </div>
        <div class="tt-row">
          <span class="tt-label"><span class="tt-dot" style="background:var(--grad-blocked-1)"></span>Blocked</span>
          <strong>${formatNumber(pt.blocked)}</strong>
        </div>
        <div class="tt-divider"></div>
        <div class="tt-row">
          <span>Total (${blockPct}% blocked)</span>
          <strong>${formatNumber(pt.total)}</strong>
        </div>
      `;

      const containerWidth = container.clientWidth || rect.width;
      const pxX = (pt.x / width) * rect.width;
      const tipW = tooltip.offsetWidth || 170;
      const left = pxX + tipW + 18 > containerWidth
        ? Math.max(8, pxX - tipW - 14)
        : Math.min(containerWidth - tipW - 8, pxX + 14);
      tooltip.style.left = `${left.toFixed(0)}px`;
      tooltip.classList.add('visible');
      tooltip.setAttribute('aria-hidden', 'false');
    });

    hitArea.addEventListener('pointerleave', hideTooltip);
  }

  function renderBreakdownChart(sum) {
    const container = document.getElementById('breakdown-chart');
    if (!container) return;

    const allowed = Number(sum.allowed_queries || 0);
    const cached = Number(sum.cached_queries || 0);
    const blocked = Number(sum.blocked_queries || 0);
    const errored = Number(sum.error_queries || 0);
    const total = allowed + cached + blocked + errored;

    const sig = JSON.stringify([allowed, cached, blocked, errored]);
    if (container.dataset.sig === sig) return;
    container.dataset.sig = sig;

    const slices = [
      { key: 'allowed', label: 'Allowed', count: allowed, grad: 'donut-grad-allowed', swatch: 'linear-gradient(135deg, var(--grad-allowed-1), var(--grad-allowed-2))' },
      { key: 'cached', label: 'Cached', count: cached, grad: 'donut-grad-cached', swatch: 'linear-gradient(135deg, var(--grad-cached-1), var(--grad-cached-2))' },
      { key: 'blocked', label: 'Blocked', count: blocked, grad: 'donut-grad-blocked', swatch: 'linear-gradient(135deg, var(--grad-blocked-1), var(--grad-blocked-2))' },
    ];
    if (errored > 0) {
      slices.push({ key: 'error', label: 'Errors', count: errored, grad: 'donut-grad-error', swatch: 'linear-gradient(135deg, var(--grad-warning-1), var(--grad-warning-2))' });
    }

    const defs = `
      <defs>
        <linearGradient id="donut-grad-allowed" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="var(--grad-allowed-1)" />
          <stop offset="100%" stop-color="var(--grad-allowed-2)" />
        </linearGradient>
        <linearGradient id="donut-grad-cached" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="var(--grad-cached-1)" />
          <stop offset="100%" stop-color="var(--grad-cached-2)" />
        </linearGradient>
        <linearGradient id="donut-grad-blocked" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="var(--grad-blocked-1)" />
          <stop offset="100%" stop-color="var(--grad-blocked-2)" />
        </linearGradient>
        <linearGradient id="donut-grad-error" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="var(--grad-warning-1)" />
          <stop offset="100%" stop-color="var(--grad-warning-2)" />
        </linearGradient>
      </defs>
    `;

    let offset = 0;
    const activeSlices = slices.filter(s => s.count > 0);
    const gap = activeSlices.length > 1 ? 3 : 0;
    const circles = total > 0
      ? activeSlices.map(s => {
          const arcLen = (s.count / total) * DONUT_CIRCUMFERENCE;
          const drawLen = Math.max(2, arcLen - gap);
          const dashOffset = -offset;
          offset += arcLen;
          return `<circle class="donut-slice" data-slice="${s.key}" cx="90" cy="90" r="${DONUT_RADIUS}" fill="none" stroke="url(#${s.grad})" stroke-width="15" stroke-linecap="round" stroke-dasharray="${drawLen.toFixed(2)} ${(DONUT_CIRCUMFERENCE - drawLen).toFixed(2)}" stroke-dashoffset="${dashOffset.toFixed(2)}" transform="rotate(-90 90 90)"><title>${escapeHtml(s.label)}: ${formatNumber(s.count)} — click to view in Query Log</title></circle>`;
        }).join('')
      : '';

    const legendRows = slices.map(s => {
      const pct = total > 0 ? ((s.count / total) * 100).toFixed(1) : '0.0';
      return `
        <div class="breakdown-row" data-slice="${s.key}" role="button" tabindex="0" title="View ${escapeHtml(s.label)} in Query Log">
          <span class="breakdown-name">
            <span class="breakdown-swatch" style="background:${s.swatch}"></span>
            <span>${escapeHtml(s.label)}</span>
          </span>
          <span class="breakdown-stats">
            <span class="breakdown-count">${formatNumber(s.count)}</span>
            <span class="breakdown-pct">${pct}%</span>
            <span class="breakdown-arrow" aria-hidden="true">&#8250;</span>
          </span>
        </div>
      `;
    }).join('');

    container.innerHTML = `
      <div class="donut-stage">
        <svg viewBox="0 0 180 180" role="img" aria-label="DNS query distribution">
          ${defs}
          <circle cx="90" cy="90" r="${DONUT_RADIUS}" fill="none" stroke="var(--surface-subtle)" stroke-width="15"></circle>
          ${circles}
        </svg>
        <div class="donut-center">
          <div class="donut-center-value" id="donut-center-val">${formatNumber(total)}</div>
          <div class="donut-center-label" id="donut-center-lbl">Total queries</div>
        </div>
      </div>
      <div class="breakdown-legend">${legendRows}</div>
    `;

    const centerVal = container.querySelector('#donut-center-val');
    const centerLbl = container.querySelector('#donut-center-lbl');
    const sliceEls = Array.from(container.querySelectorAll('.donut-slice'));
    const rowEls = Array.from(container.querySelectorAll('.breakdown-row'));

    function setActiveSlice(key) {
      if (!key) {
        sliceEls.forEach(el => {
          el.classList.remove('active', 'dimmed');
        });
        rowEls.forEach(el => el.classList.remove('active'));
        centerVal.textContent = formatNumber(total);
        centerLbl.textContent = 'Total queries';
        return;
      }
      const match = slices.find(s => s.key === key);
      if (!match) return;
      const pct = total > 0 ? ((match.count / total) * 100).toFixed(1) : '0.0';
      sliceEls.forEach(el => {
        const isMatch = el.dataset.slice === key;
        el.classList.toggle('active', isMatch);
        el.classList.toggle('dimmed', !isMatch);
      });
      rowEls.forEach(el => el.classList.toggle('active', el.dataset.slice === key));
      centerVal.textContent = `${pct}%`;
      centerLbl.textContent = match.label;
    }

    sliceEls.forEach(el => {
      el.addEventListener('pointerenter', () => setActiveSlice(el.dataset.slice));
      el.addEventListener('pointerleave', () => setActiveSlice(null));
      el.addEventListener('click', () => openLogsWithStatus(el.dataset.slice));
    });
    rowEls.forEach(el => {
      el.addEventListener('pointerenter', () => setActiveSlice(el.dataset.slice));
      el.addEventListener('pointerleave', () => setActiveSlice(null));
      el.addEventListener('click', () => openLogsWithStatus(el.dataset.slice));
      el.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          openLogsWithStatus(el.dataset.slice);
        }
      });
    });
  }

  function syncChartModeButtons() {
    document.querySelectorAll('#chart-mode-toggle .seg-btn').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.chartMode === state.chartMode);
    });
  }

  async function loadLogs() {
    try {
      const params = new URLSearchParams({
        limit: '250',
        status: state.logStatus,
        search: state.logSearch,
      });
      const data = await api(`/api/logs?${params.toString()}`);
      state.clientNames = data.client_names || {};
      renderLogs(data.logs || []);
    } catch (err) {
      console.error(err);
    }
  }

  function renderLogs(logs) {
    const tbody = document.getElementById('logs-body');
    if (shouldPreserveSelection(tbody)) return;
    const sig = JSON.stringify([logs, state.clientNames]);
    if (tbody.dataset.sig === sig) return;
    tbody.dataset.sig = sig;
    if (!logs.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty">No matching DNS queries</td></tr>';
      return;
    }
    tbody.innerHTML = logs.map(e => {
      const badgeClass = `badge-${escapeHtml(e.status)}`;
      const isBlocked = e.status === 'blocked';
      const isError = e.status === 'error';
      const actionType = isBlocked ? 'allow' : 'block';
      const actionLabel = isBlocked ? 'Allow' : 'Block';
      const actionBtnClass = isBlocked ? 'btn-allow' : 'btn-danger';
      const detail = e.source ? `${e.reason} (${e.source})` : e.reason;
      const reasonCell = isError
        ? `<td>
            <div class="error-detail-cell">
              <span class="error-reason">${escapeHtml(e.reason || 'error')}</span>
              ${e.source ? `<span class="error-source">${escapeHtml(e.source)}</span>` : ''}
            </div>
          </td>`
        : `<td class="truncate" title="${escapeHtml(detail)}">${escapeHtml(detail)}</td>`;

      return `
        <tr class="${isError ? 'row-error' : ''}">
          <td class="mono">${escapeHtml(formatTime(e.timestamp))}</td>
          <td>${e.client_ip ? clientButton(e.client_ip) : '-'}</td>
          <td class="mono">
            <div class="domain-cell">
              <span class="truncate" title="${escapeHtml(e.domain)}">${escapeHtml(e.domain)}</span>
              <button type="button" class="copy-btn" data-copy="${escapeHtml(e.domain)}" title="Copy domain" aria-label="Copy ${escapeHtml(e.domain)}">Copy</button>
            </div>
          </td>
          <td><span class="mono">${escapeHtml(e.qtype)}</span></td>
          <td><span class="badge ${badgeClass}">${escapeHtml(e.status)}</span></td>
          ${reasonCell}
          <td class="num mono">${Number(e.duration_ms || 0).toFixed(1)} ms</td>
          <td class="num">
            <button class="btn btn-sm ${actionBtnClass}" data-quick-rule="${actionType}" data-domain="${escapeHtml(e.domain)}">
              ${actionLabel}
            </button>
          </td>
        </tr>
      `;
    }).join('');
  }

  async function loadBlocklists() {
    try {
      const data = await api('/api/blocklists');
      state.blocklists = data.blocklists || [];
      state.presets = data.presets || [];
      renderPresets();
      renderBlocklists();
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function renderPresets() {
    const grid = document.getElementById('presets-grid');
    const existingUrls = new Set(state.blocklists.map(b => b.url.toLowerCase()));
    grid.innerHTML = state.presets.map(p => {
      const added = existingUrls.has(p.url.toLowerCase());
      return `
        <div class="preset-card">
          <div>
            <div class="preset-title">${escapeHtml(p.name)}</div>
            <div class="preset-desc">${escapeHtml(p.description)}</div>
          </div>
          <div>
            <button class="btn btn-sm ${added ? 'btn-secondary' : 'btn-primary'}"
              data-add-preset="${escapeHtml(p.id)}" ${added ? 'disabled' : ''}>
              ${added ? 'Added' : 'Quick Add'}
            </button>
          </div>
        </div>
      `;
    }).join('');
  }

  function renderBlocklists() {
    const tbody = document.getElementById('blocklists-body');
    if (!state.blocklists.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty">No blocklists configured yet</td></tr>';
      return;
    }
    tbody.innerHTML = state.blocklists.map(bl => `
      <tr>
        <td>
          <input type="checkbox" data-toggle-bl="${escapeHtml(bl.id)}" ${bl.enabled ? 'checked' : ''} aria-label="Enable ${escapeHtml(bl.name)}" />
        </td>
        <td>
          <strong>${escapeHtml(bl.name)}</strong>
          ${bl.last_error ? `<div class="err-text">${escapeHtml(bl.last_error)}</div>` : ''}
        </td>
        <td class="mono truncate" title="${escapeHtml(bl.url)}">${escapeHtml(bl.url)}</td>
        <td class="num mono">${formatNumber(bl.domain_count)}</td>
        <td>${escapeHtml(formatDateTime(bl.last_updated))}</td>
        <td class="num">
          <div class="action-group">
            <button class="btn btn-secondary btn-sm" data-refresh-bl="${escapeHtml(bl.id)}">Refresh</button>
            <button class="btn btn-danger btn-sm" data-delete-bl="${escapeHtml(bl.id)}">Delete</button>
          </div>
        </td>
      </tr>
    `).join('');
  }

  async function loadRules() {
    try {
      const data = await api('/api/rules');
      state.rules = data.rules || [];
      renderRules();
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function renderRules() {
    const tbody = document.getElementById('rules-body');
    const search = state.ruleSearch.toLowerCase();
    const filtered = state.rules.filter(r => {
      if (state.ruleType !== 'all' && r.type !== state.ruleType) return false;
      if (search && !r.domain.toLowerCase().includes(search) && !(r.comment || '').toLowerCase().includes(search)) {
        return false;
      }
      return true;
    });

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty">No manual rules matching filter</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map(r => `
      <tr>
        <td>
          <input type="checkbox" data-toggle-rule="${escapeHtml(r.id)}" ${r.enabled ? 'checked' : ''} aria-label="Enable rule for ${escapeHtml(r.domain)}" />
        </td>
        <td>
          <span class="badge ${r.type === 'allow' ? 'badge-allowed' : 'badge-blocked'}">${escapeHtml(r.type)}</span>
        </td>
        <td class="mono">${escapeHtml(r.domain)}</td>
        <td>${r.include_subdomains ? 'Yes (*.domain)' : 'Exact only'}</td>
        <td>${escapeHtml(r.comment || '-')}</td>
        <td class="num">
          <button class="btn btn-danger btn-sm" data-delete-rule="${escapeHtml(r.id)}">Delete</button>
        </td>
      </tr>
    `).join('');
  }

  async function loadSettings() {
    try {
      const s = await api('/api/settings');
      document.getElementById('set-upstreams').value = (s.upstreams || []).join('\n');
      document.getElementById('set-blockmode').value = s.block_mode || 'null';
      document.getElementById('set-refresh').value = s.refresh_interval_hours || 24;
      document.getElementById('set-cache').checked = Boolean(s.cache_enabled);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll('.nav-tab').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.tab === tab);
    });
    document.querySelectorAll('.tab-panel').forEach(panel => {
      panel.classList.toggle('active', panel.id === `tab-${tab}`);
    });

    if (tab === 'dashboard') loadDashboard();
    if (tab === 'logs') loadLogs();
    if (tab === 'blocklists') loadBlocklists();
    if (tab === 'rules') loadRules();
    if (tab === 'settings') loadSettings();
  }

  function startPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(() => {
      if (state.activeTab === 'dashboard') {
        loadDashboard();
      } else {
        loadStatus();
        if (state.activeTab === 'logs' && document.getElementById('log-autorefresh').checked) {
          loadLogs();
        }
      }
    }, 2000);
  }

  // Theme toggle button
  const themeBtn = document.getElementById('btn-theme-toggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const current = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
      applyTheme(current === 'dark' ? 'light' : 'dark', true);
    });
  }

  // Chart mode segmented control
  const chartToggle = document.getElementById('chart-mode-toggle');
  if (chartToggle) {
    chartToggle.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-chart-mode]');
      if (!btn) return;
      const mode = btn.dataset.chartMode === 'bars' ? 'bars' : 'area';
      if (state.chartMode === mode) return;
      state.chartMode = mode;
      try {
        localStorage.setItem(CHART_MODE_KEY, mode);
      } catch {
        // ignore storage access issues
      }
      syncChartModeButtons();
      renderTimelineChart(state.lastTimelineBuckets);
    });
  }

  // Copy-to-clipboard button delegation
  document.addEventListener('click', (e) => {
    const copyBtn = e.target.closest('[data-copy]');
    if (copyBtn) {
      copyText(copyBtn.dataset.copy);
    }
  });

  // Client naming dialog
  const clientDialog = document.getElementById('client-dialog');
  const clientNameInput = document.getElementById('client-name');

  document.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-name-client]');
    if (!btn) return;
    const ip = btn.dataset.nameClient;
    state.editingClientIP = ip;
    document.getElementById('client-dialog-ip').textContent = ip;
    clientNameInput.value = state.clientNames[ip] || '';
    document.getElementById('btn-remove-client-name').hidden = !state.clientNames[ip];
    clientDialog.showModal();
    clientNameInput.select();
  });

  async function saveClientName(name) {
    const ip = state.editingClientIP;
    const path = `/api/clients/${encodeURIComponent(ip)}`;
    try {
      if (name) {
        await api(path, { method: 'PUT', body: JSON.stringify({ name }) });
      } else if (state.clientNames[ip]) {
        await api(path, { method: 'DELETE' });
      }
      clientDialog.close();
      showToast(name ? `${ip} is now ${name}` : `${ip} has no name`, 'success');
      if (state.activeTab === 'logs') loadLogs();
      else loadDashboard();
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  document.getElementById('form-client-name').addEventListener('submit', (e) => {
    e.preventDefault();
    saveClientName(clientNameInput.value.trim());
  });
  document.getElementById('btn-remove-client-name').addEventListener('click', () => saveClientName(''));
  document.getElementById('btn-cancel-client-name').addEventListener('click', () => clientDialog.close());

  // Navigation events
  document.querySelectorAll('.nav-tab').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  // Blocking On/Off toggle
  const blockingToggle = document.getElementById('blocking-toggle');
  if (blockingToggle) {
    blockingToggle.addEventListener('click', async () => {
      const nextEnabled = !state.protectionEnabled;
      blockingToggle.disabled = true;
      try {
        const res = await api('/api/protection', {
          method: 'POST',
          body: JSON.stringify({ enabled: nextEnabled, duration_minutes: 0 }),
        });
        updateProtectionUI(res.protection_enabled);
        showToast(
          res.protection_enabled ? 'Blocking enabled' : 'Blocking off — routing requests upstream',
          res.protection_enabled ? 'success' : 'info'
        );
        loadStatus();
      } catch (err) {
        showToast(err.message, 'error');
      } finally {
        blockingToggle.disabled = false;
      }
    });
  }

  // Query Log filters & actions
  document.querySelectorAll('#log-status-pills .pill').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#log-status-pills .pill').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      state.logStatus = btn.dataset.status;
      loadLogs();
    });
  });

  document.getElementById('log-search').addEventListener('input', (e) => {
    state.logSearch = e.target.value;
    loadLogs();
  });

  document.getElementById('btn-refresh-logs').addEventListener('click', loadLogs);

  document.getElementById('btn-clear-logs').addEventListener('click', async () => {
    try {
      await api('/api/logs', { method: 'DELETE' });
      showToast('Query log cleared', 'success');
      loadLogs();
      loadDashboard();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('logs-body').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-quick-rule]');
    if (!btn) return;
    const ruleType = btn.dataset.quickRule;
    const domain = btn.dataset.domain;
    try {
      await api('/api/rules', {
        method: 'POST',
        body: JSON.stringify({
          domain,
          type: ruleType,
          include_subdomains: false,
          comment: 'Added from Query Log',
        }),
      });
      showToast(`${ruleType === 'allow' ? 'Allowed' : 'Blocked'} ${domain}`, 'success');
      loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // Blocklists forms & table actions
  document.getElementById('form-add-blocklist').addEventListener('submit', async (e) => {
    e.preventDefault();
    const nameInput = document.getElementById('bl-name');
    const urlInput = document.getElementById('bl-url');
    const btn = e.target.querySelector('button[type="submit"]');
    btn.disabled = true;
    try {
      const bl = await api('/api/blocklists', {
        method: 'POST',
        body: JSON.stringify({ name: nameInput.value, url: urlInput.value, enabled: true }),
      });
      nameInput.value = '';
      urlInput.value = '';
      if (bl.last_error) {
        showToast(`Added "${bl.name}" (fetch error: ${bl.last_error})`, 'error');
      } else {
        showToast(`Added "${bl.name}" (${formatNumber(bl.domain_count)} domains)`, 'success');
      }
      loadBlocklists();
      loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById('presets-grid').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-add-preset]');
    if (!btn) return;
    const preset = state.presets.find(p => p.id === btn.dataset.addPreset);
    if (!preset) return;
    btn.disabled = true;
    btn.textContent = 'Adding...';
    try {
      const bl = await api('/api/blocklists', {
        method: 'POST',
        body: JSON.stringify({ name: preset.name, url: preset.url, enabled: true }),
      });
      if (bl.last_error) {
        showToast(`Added "${bl.name}" (fetch error: ${bl.last_error})`, 'error');
      } else {
        showToast(`Added "${bl.name}" (${formatNumber(bl.domain_count)} domains)`, 'success');
      }
      loadBlocklists();
      loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
      btn.disabled = false;
      btn.textContent = 'Quick Add';
    }
  });

  document.getElementById('btn-update-all').addEventListener('click', async (e) => {
    const btn = e.target;
    btn.disabled = true;
    btn.textContent = 'Updating...';
    try {
      await api('/api/blocklists/refresh', { method: 'POST' });
      showToast('Blocklists updated', 'success');
      loadBlocklists();
      loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Update All Lists';
    }
  });

  document.getElementById('blocklists-body').addEventListener('change', async (e) => {
    const chk = e.target.closest('[data-toggle-bl]');
    if (!chk) return;
    try {
      await api(`/api/blocklists/${encodeURIComponent(chk.dataset.toggleBl)}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: chk.checked }),
      });
      showToast(chk.checked ? 'Blocklist enabled' : 'Blocklist disabled', 'success');
      loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
      loadBlocklists();
    }
  });

  document.getElementById('blocklists-body').addEventListener('click', async (e) => {
    const refreshBtn = e.target.closest('[data-refresh-bl]');
    if (refreshBtn) {
      refreshBtn.disabled = true;
      refreshBtn.textContent = 'Syncing...';
      try {
        const bl = await api(`/api/blocklists/${encodeURIComponent(refreshBtn.dataset.refreshBl)}/refresh`, { method: 'POST' });
        if (bl.last_error) {
          showToast(`Refresh failed: ${bl.last_error}`, 'error');
        } else {
          showToast(`Updated "${bl.name}" (${formatNumber(bl.domain_count)} domains)`, 'success');
        }
        loadBlocklists();
        loadStatus();
      } catch (err) {
        showToast(err.message, 'error');
      }
      return;
    }

    const delBtn = e.target.closest('[data-delete-bl]');
    if (delBtn) {
      try {
        await api(`/api/blocklists/${encodeURIComponent(delBtn.dataset.deleteBl)}`, { method: 'DELETE' });
        showToast('Blocklist deleted', 'success');
        loadBlocklists();
        loadStatus();
      } catch (err) {
        showToast(err.message, 'error');
      }
    }
  });

  // Manual Rules forms & table actions
  document.getElementById('form-add-rule').addEventListener('submit', async (e) => {
    e.preventDefault();
    const domainEl = document.getElementById('rule-domain');
    const typeEl = document.getElementById('rule-type');
    const subEl = document.getElementById('rule-subdomains');
    const commentEl = document.getElementById('rule-comment');
    try {
      await api('/api/rules', {
        method: 'POST',
        body: JSON.stringify({
          domain: domainEl.value,
          type: typeEl.value,
          include_subdomains: subEl.checked,
          comment: commentEl.value,
        }),
      });
      domainEl.value = '';
      commentEl.value = '';
      subEl.checked = false;
      showToast('Manual rule added', 'success');
      loadRules();
      loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.querySelectorAll('#rule-type-pills .pill').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#rule-type-pills .pill').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      state.ruleType = btn.dataset.type;
      renderRules();
    });
  });

  document.getElementById('rule-search').addEventListener('input', (e) => {
    state.ruleSearch = e.target.value;
    renderRules();
  });

  document.getElementById('rules-body').addEventListener('change', async (e) => {
    const chk = e.target.closest('[data-toggle-rule]');
    if (!chk) return;
    try {
      await api(`/api/rules/${encodeURIComponent(chk.dataset.toggleRule)}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: chk.checked }),
      });
      showToast(chk.checked ? 'Rule enabled' : 'Rule disabled', 'success');
      loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
      loadRules();
    }
  });

  document.getElementById('rules-body').addEventListener('click', async (e) => {
    const delBtn = e.target.closest('[data-delete-rule]');
    if (!delBtn) return;
    try {
      await api(`/api/rules/${encodeURIComponent(delBtn.dataset.deleteRule)}`, { method: 'DELETE' });
      showToast('Rule deleted', 'success');
      loadRules();
      loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // Settings & Domain Test Tool
  document.getElementById('form-settings').addEventListener('submit', async (e) => {
    e.preventDefault();
    const rawUpstreams = document.getElementById('set-upstreams').value;
    const upstreams = rawUpstreams
      .split(/[\n,]+/)
      .map(s => s.trim())
      .filter(Boolean);

    try {
      const saved = await api('/api/settings', {
        method: 'PUT',
        body: JSON.stringify({
          upstreams,
          block_mode: document.getElementById('set-blockmode').value,
          refresh_interval_hours: Number(document.getElementById('set-refresh').value),
          cache_enabled: document.getElementById('set-cache').checked,
        }),
      });
      document.getElementById('set-upstreams').value = (saved.upstreams || []).join('\n');
      showToast('Settings saved', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('btn-flush-cache').addEventListener('click', async () => {
    try {
      await api('/api/cache/flush', { method: 'POST' });
      showToast('DNS cache flushed', 'success');
      loadDashboard();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('form-test-domain').addEventListener('submit', async (e) => {
    e.preventDefault();
    const domain = document.getElementById('test-domain-input').value;
    const qtype = document.getElementById('test-qtype').value;
    const resolve = document.getElementById('test-resolve').checked;
    const box = document.getElementById('test-result');

    try {
      const res = await api('/api/test', {
        method: 'POST',
        body: JSON.stringify({ domain, qtype, resolve }),
      });
      const dec = res.decision || {};
      const badge = dec.blocked
        ? '<span class="badge badge-blocked">Blocked</span>'
        : '<span class="badge badge-allowed">Allowed</span>';

      let resolveHtml = '';
      if (resolve) {
        if (res.resolve_error) {
          resolveHtml = `<div><strong>Resolution:</strong> <span class="err-text">${escapeHtml(res.resolve_error)}</span></div>`;
        } else {
          resolveHtml = `
            <div><strong>Resolution Status:</strong> ${escapeHtml(res.status)} (${escapeHtml(res.rcode || 'NOERROR')}, ${res.answer_count || 0} answers, ${Number(res.duration_ms || 0).toFixed(1)} ms)</div>
            ${res.upstream_used ? `<div><strong>Upstream:</strong> <code>${escapeHtml(res.upstream_used)}</code></div>` : ''}
          `;
        }
      }

      box.className = 'test-result';
      box.innerHTML = `
        <div><strong>Domain:</strong> <code>${escapeHtml(res.domain)}</code> (${escapeHtml(res.qtype)}) ${badge}</div>
        <div style="margin-top:6px;"><strong>Match Reason:</strong> ${escapeHtml(dec.reason || 'default')}
          ${dec.source ? ` — Source: <strong>${escapeHtml(dec.source)}</strong>` : ''}
          ${dec.matched_domain ? ` (rule: <code>${escapeHtml(dec.matched_domain)}</code>)` : ''}
        </div>
        ${resolveHtml ? `<div style="margin-top:6px;">${resolveHtml}</div>` : ''}
      `;
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // Initial load
  initTheme();
  syncChartModeButtons();
  loadStatus();
  loadDashboard();
  startPolling();
})();

(() => {
  const CHART_MODE_KEY = 'void-chart-mode';
  const THEME_KEY = 'void-theme';
  const THEMES = {
    'tokyo-night': 'tokyo night',
    catppuccin: 'catppuccin',
    gruvbox: 'gruvbox',
    everforest: 'everforest',
    'matte-black': 'matte black',
    'osaka-jade': 'osaka jade',
    'catppuccin-latte': 'catppuccin latte',
  };
  const STATUS_LABELS = { allowed: 'allowed', cached: 'cached', blocked: 'blocked', error: 'error' };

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
    lastTotals: null,
    hole: null,
    kpiValues: {},
    kpiRafs: {},
  };

  // Theme management
  const currentTheme = () => document.documentElement.dataset.theme;

  function showThemeName() {
    document.getElementById('btn-theme').textContent = THEMES[currentTheme()];
  }

  function applyTheme(theme) {
    if (theme === currentTheme()) return;
    const viewport = { left: 0, top: 0, width: window.innerWidth, height: window.innerHeight };
    VoidFx.dissolve(VoidFx.cssColor('--bg'), viewport, 420);
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      // The theme then lasts until the page is reloaded.
    }
    showThemeName();
    VoidFx.themeChanged();
  }

  function nextTheme() {
    const names = Object.keys(THEMES);
    applyTheme(names[(names.indexOf(currentTheme()) + 1) % names.length]);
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
      // The first frame's timestamp can be earlier than start.
      const progress = Math.min(1, Math.max(0, (now - start) / duration));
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
      text.textContent = isOn ? 'blocking on' : 'blocking off';
    }
    document.documentElement.dataset.blocking = isOn ? 'on' : 'off';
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

      document.getElementById('kpi-cache-bar').style.width = `${Math.min(100, Math.max(0, cacheRate)).toFixed(1)}%`;

      // Queries since the previous update, for the black hole. Clearing the log makes these negative.
      const last = state.lastTotals;
      if (last) {
        const newBlocked = blockedQueries - last.blocked;
        state.hole.feed(newBlocked, totalQueries - last.total - newBlocked);
      }
      state.lastTotals = { total: totalQueries, blocked: blockedQueries };

      const timeline = sum.timeline || [];
      state.lastTimelineBuckets = timeline;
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
              <div class="meter ${isClients ? 'series-allowed' : 'series-blocked'}" aria-hidden="true">
                <div class="meter-fill" style="width:${pct}%"></div>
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
    if (!buckets.length) {
      container.dataset.sig = '';
      container.innerHTML = '<div class="empty">No timeline data</div>';
      return;
    }
    const sig = `${state.chartMode}:${JSON.stringify(buckets)}`;
    if (container.dataset.sig === sig) return;
    container.dataset.sig = sig;

    if (!container.querySelector('.plot')) buildTimelinePlot(container);
    drawTimeline();
  }

  const timelineMax = () => {
    const max = Math.max(...state.lastTimelineBuckets.map(b => b.allowed + b.blocked));
    // An even maximum keeps the middle label a whole number.
    return Math.max(2, max + (max % 2));
  };

  function drawTimeline() {
    const plot = document.querySelector('#timeline-chart .plot');
    const buckets = state.lastTimelineBuckets;
    if (!plot || !buckets.length) return;
    const max = timelineMax();
    plot.querySelector('.plot-max').textContent = formatNumber(max);
    plot.querySelector('.plot-mid').textContent = formatNumber(max / 2);
    plot.querySelectorAll('.plot-x').forEach(el => {
      const idx = Math.min(buckets.length - 1, Number(el.dataset.idx));
      el.textContent = buckets[idx].label;
      el.style.left = `${((idx + 0.5) / buckets.length) * 100}%`;
    });
    const total = buckets.reduce((sum, b) => sum + b.allowed + b.blocked, 0);
    const blocked = buckets.reduce((sum, b) => sum + b.blocked, 0);
    plot.setAttribute('aria-label', `Queries per minute over the last hour: ${formatNumber(total)} in total, ${formatNumber(blocked)} blocked. Use the left and right arrow keys to read each minute.`);
    VoidFx.timeline(plot.querySelector('canvas'), buckets, max, state.chartMode);
    showTimelinePoint();
  }

  let timelinePoint = null;

  function showTimelinePoint() {
    const plot = document.querySelector('#timeline-chart .plot');
    const cursor = plot.querySelector('.plot-cursor');
    const tooltip = plot.querySelector('.chart-tooltip');
    const buckets = state.lastTimelineBuckets;
    const b = timelinePoint === null ? null : buckets[timelinePoint];
    cursor.hidden = tooltip.hidden = !b;
    if (!b) return;
    const total = b.allowed + b.blocked;
    const pct = total > 0 ? ((b.blocked / total) * 100).toFixed(1) : '0.0';
    tooltip.innerHTML = `
      <strong>${escapeHtml(b.label)}</strong>
      <div class="tt-row"><span><span class="swatch series-allowed"></span>allowed</span><span>${formatNumber(b.allowed)}</span></div>
      <div class="tt-row"><span><span class="swatch series-blocked"></span>blocked</span><span>${formatNumber(b.blocked)}</span></div>
      <div class="tt-row"><span>total</span><span>${formatNumber(total)} (${pct}% blocked)</span></div>
    `;
    const step = plot.clientWidth / buckets.length;
    cursor.style.left = `${timelinePoint * step}px`;
    cursor.style.width = `${Math.max(2, step)}px`;
    const after = (timelinePoint + 1) * step + 10;
    const fits = after + tooltip.offsetWidth <= plot.clientWidth;
    tooltip.style.left = `${fits ? after : Math.max(0, timelinePoint * step - tooltip.offsetWidth - 10)}px`;
  }

  function buildTimelinePlot(container) {
    container.innerHTML = `
      <div class="plot" role="img" tabindex="0">
        <div class="plot-line" style="top:0"></div>
        <div class="plot-line" style="top:50%"></div>
        <span class="plot-y plot-max" style="top:0"></span>
        <span class="plot-y plot-mid" style="top:50%"></span>
        <span class="plot-y" style="top:100%">0</span>
        ${[2, 15, 30, 45, 57].map(i => `<span class="plot-x" data-idx="${i}"></span>`).join('')}
        <canvas></canvas>
        <div class="plot-cursor" hidden></div>
        <div class="chart-tooltip" role="status" hidden></div>
      </div>
    `;
    const plot = container.querySelector('.plot');
    const select = idx => {
      timelinePoint = idx;
      showTimelinePoint();
    };
    plot.addEventListener('pointermove', (e) => {
      const rect = plot.getBoundingClientRect();
      const n = state.lastTimelineBuckets.length;
      select(Math.min(n - 1, Math.max(0, Math.floor(((e.clientX - rect.left) / rect.width) * n))));
    });
    plot.addEventListener('pointerleave', () => select(null));
    plot.addEventListener('blur', () => select(null));
    plot.addEventListener('keydown', (e) => {
      const n = state.lastTimelineBuckets.length;
      if (e.key === 'ArrowLeft') select(timelinePoint === null ? n - 1 : Math.max(0, timelinePoint - 1));
      else if (e.key === 'ArrowRight') select(timelinePoint === null ? 0 : Math.min(n - 1, timelinePoint + 1));
      else return;
      e.preventDefault();
    });
    new ResizeObserver(drawTimeline).observe(plot);
  }

  function renderBreakdownChart(sum) {
    const container = document.getElementById('breakdown-chart');
    const rows = ['allowed', 'cached', 'blocked', 'error']
      .map(key => ({ key, count: Number(sum[`${key}_queries`] || 0) }));
    const sig = JSON.stringify(rows);
    if (container.dataset.sig === sig) return;
    container.dataset.sig = sig;
    const total = rows.reduce((n, r) => n + r.count, 0);

    if (!container.childElementCount) {
      container.innerHTML = rows.map(({ key }) => `
        <button type="button" class="breakdown-row series-${key}" data-status="${key}" title="View ${key} queries in the log">
          <span class="breakdown-head">
            <span><span class="swatch" aria-hidden="true"></span>${STATUS_LABELS[key]}</span>
            <span><span class="breakdown-count"></span> <span class="breakdown-pct"></span></span>
          </span>
          <span class="meter" aria-hidden="true"><span class="meter-fill" style="width:0"></span></span>
        </button>
      `).join('') + '<div class="breakdown-total"><span>total</span><span></span></div>';
      container.addEventListener('click', (e) => {
        const row = e.target.closest('.breakdown-row');
        if (row) openLogsWithStatus(row.dataset.status);
      });
    }
    rows.forEach(({ key, count }) => {
      const row = container.querySelector(`[data-status="${key}"]`);
      const pct = total > 0 ? (count / total) * 100 : 0;
      row.querySelector('.breakdown-count').textContent = formatNumber(count);
      row.querySelector('.breakdown-pct').textContent = `${pct.toFixed(1)}%`;
      row.querySelector('.meter-fill').style.width = `${pct}%`;
    });
    container.querySelector('.breakdown-total span:last-child').textContent = formatNumber(total);
  }

  const statusBadge = (status, label = status) =>
    `<span class="badge series-${escapeHtml(status)}"><span class="swatch" aria-hidden="true"></span>${escapeHtml(label)}</span>`;

  function syncChartModeButtons() {
    document.querySelectorAll('#chart-mode-toggle button').forEach(btn => {
      const active = btn.dataset.chartMode === state.chartMode;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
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
      const isBlocked = e.status === 'blocked';
      const isError = e.status === 'error';
      const actionType = isBlocked ? 'allow' : 'block';
      const actionLabel = isBlocked ? 'Allow' : 'Block';
      const actionBtnClass = isBlocked ? '' : 'btn-danger';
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
        <tr>
          <td class="mono nowrap">${escapeHtml(formatTime(e.timestamp))}</td>
          <td>${e.client_ip ? clientButton(e.client_ip) : '-'}</td>
          <td class="mono">
            <div class="domain-cell">
              <span class="truncate" title="${escapeHtml(e.domain)}">${escapeHtml(e.domain)}</span>
              <button type="button" class="copy-btn" data-copy="${escapeHtml(e.domain)}" title="Copy domain" aria-label="Copy ${escapeHtml(e.domain)}">Copy</button>
            </div>
          </td>
          <td><span class="mono">${escapeHtml(e.qtype)}</span></td>
          <td>${statusBadge(e.status)}</td>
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
        <td class="nowrap">${escapeHtml(formatDateTime(bl.last_updated))}</td>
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
          ${statusBadge(r.type === 'allow' ? 'allowed' : 'blocked', r.type)}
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
    if (state.activeTab !== tab) {
      const rect = document.querySelector('main').getBoundingClientRect();
      const top = Math.max(0, rect.top);
      const height = Math.min(window.innerHeight, rect.bottom) - top;
      VoidFx.dissolve(VoidFx.cssColor('--panel'), { left: rect.left, top, width: rect.width, height }, 200);
      window.scrollTo(0, 0);
    }
    state.activeTab = tab;
    document.querySelectorAll('.nav-tab').forEach(btn => {
      const active = btn.dataset.tab === tab;
      btn.classList.toggle('active', active);
      if (active) btn.setAttribute('aria-current', 'page');
      else btn.removeAttribute('aria-current');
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

  document.getElementById('btn-theme').addEventListener('click', nextTheme);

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
    btn.textContent = 'updating...';
    try {
      await api('/api/blocklists/refresh', { method: 'POST' });
      showToast('Blocklists updated', 'success');
      loadBlocklists();
      loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'update all';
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
        ? statusBadge('blocked')
        : statusBadge('allowed');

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

  // Command menu and keyboard shortcuts
  const palette = document.getElementById('palette');
  const paletteInput = document.getElementById('palette-input');
  const paletteList = document.getElementById('palette-list');
  let paletteMatches = [];
  let paletteIndex = 0;

  function focusSearch() {
    if (state.activeTab !== 'rules') switchTab('logs');
    document.getElementById(state.activeTab === 'rules' ? 'rule-search' : 'log-search').focus();
  }

  const click = id => document.getElementById(id).click();

  function commands() {
    return [
      { name: 'Go to dashboard', key: '1', run: () => switchTab('dashboard') },
      { name: 'Go to query log', key: '2', run: () => switchTab('logs') },
      { name: 'Go to blocklists', key: '3', run: () => switchTab('blocklists') },
      { name: 'Go to rules', key: '4', run: () => switchTab('rules') },
      { name: 'Go to config', key: '5', run: () => switchTab('settings') },
      { name: `Turn blocking ${state.protectionEnabled ? 'off' : 'on'}`, key: 'shift+b', run: () => click('blocking-toggle') },
      { name: 'Search the query log', key: '/', run: () => { switchTab('logs'); focusSearch(); } },
      { name: 'Next theme', key: 't', run: nextTheme },
      { name: 'Start screensaver', key: 'z', run: startScreensaver },
      { name: 'Update all blocklists', key: '', run: () => { switchTab('blocklists'); click('btn-update-all'); } },
      { name: 'Flush DNS cache', key: '', run: () => click('btn-flush-cache') },
      ...Object.entries(THEMES).map(([id, name]) => ({
        name: `Theme: ${name}`,
        key: id === currentTheme() ? 'current' : '',
        run: () => applyTheme(id),
      })),
    ];
  }

  function renderPalette() {
    const words = paletteInput.value.toLowerCase().split(/\s+/).filter(Boolean);
    paletteMatches = commands().filter(c => words.every(w => c.name.toLowerCase().includes(w)));
    paletteIndex = Math.max(0, Math.min(paletteIndex, paletteMatches.length - 1));
    paletteList.innerHTML = paletteMatches.map((c, i) => `
      <li id="palette-${i}" class="palette-item" role="option" data-index="${i}" aria-selected="${i === paletteIndex}">
        <span>${escapeHtml(c.name)}</span><span>${escapeHtml(c.key)}</span>
      </li>
    `).join('') || '<li class="empty">No matching command</li>';
    if (paletteMatches.length) paletteInput.setAttribute('aria-activedescendant', `palette-${paletteIndex}`);
    else paletteInput.removeAttribute('aria-activedescendant');
    paletteList.children[paletteIndex].scrollIntoView({ block: 'nearest' });
  }

  function openPalette() {
    paletteInput.value = '';
    paletteIndex = 0;
    palette.showModal();
    renderPalette();
  }

  function runPaletteCommand(index) {
    const command = paletteMatches[index];
    if (!command) return;
    palette.close();
    command.run();
  }

  paletteInput.addEventListener('input', () => {
    paletteIndex = 0;
    renderPalette();
  });
  paletteInput.addEventListener('keydown', (e) => {
    const n = paletteMatches.length;
    if (e.key === 'Enter') runPaletteCommand(paletteIndex);
    else if (e.key === 'ArrowDown' && n) paletteIndex = (paletteIndex + 1) % n;
    else if (e.key === 'ArrowUp' && n) paletteIndex = (paletteIndex + n - 1) % n;
    else return;
    e.preventDefault();
    if (palette.open) renderPalette();
  });
  paletteList.addEventListener('click', (e) => {
    const item = e.target.closest('.palette-item');
    if (item) runPaletteCommand(Number(item.dataset.index));
  });
  palette.addEventListener('click', (e) => {
    if (e.target === palette) palette.close();
  });
  document.querySelectorAll('[data-open-palette]').forEach(btn => btn.addEventListener('click', openPalette));

  const screensaver = document.getElementById('screensaver');
  let screensaverHole = null;

  function startScreensaver() {
    screensaver.showModal();
    // Kept for next time; it doesn't draw while the dialog is closed.
    screensaverHole ??= VoidFx.blackHole(screensaver.querySelector('canvas'), 4);
    const hole = screensaverHole;
    const timer = setInterval(() => hole.feed(3, 2), 2000);
    let origin = null;
    const stop = (e) => {
      // Ignore the small movement that comes with letting go of the mouse.
      if (e.type === 'pointermove') {
        origin ??= [e.clientX, e.clientY];
        if (Math.hypot(e.clientX - origin[0], e.clientY - origin[1]) < 12) return;
      }
      e.preventDefault();
      e.stopPropagation();
      screensaver.close();
    };
    const events = ['keydown', 'pointerdown', 'pointermove'];
    events.forEach(type => screensaver.addEventListener(type, stop));
    screensaver.addEventListener('close', () => {
      clearInterval(timer);
      events.forEach(type => screensaver.removeEventListener(type, stop));
    }, { once: true });
  }

  const keyActions = {
    search: focusSearch,
    theme: nextTheme,
    blocking: () => click('blocking-toggle'),
    screensaver: startScreensaver,
  };
  document.querySelectorAll('[data-key-action]').forEach(btn => {
    btn.addEventListener('click', () => keyActions[btn.dataset.keyAction]());
  });

  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (!document.querySelector('dialog[open]')) openPalette();
      return;
    }
    if (e.metaKey || e.ctrlKey || e.altKey || e.repeat || document.querySelector('dialog[open]')) return;
    if (e.target.matches('input:not([type=checkbox]), select, textarea')) {
      if (e.key === 'Escape') e.target.blur();
      return;
    }
    const tab = document.querySelectorAll('.nav-tab')[Number(e.key) - 1];
    const action = { '/': focusSearch, ':': openPalette, '?': openPalette, t: nextTheme, B: keyActions.blocking, z: startScreensaver }[e.key];
    if (tab) switchTab(tab.dataset.tab);
    else if (action) action();
    else return;
    e.preventDefault();
  });

  function updateClock() {
    const now = new Date();
    document.getElementById('clock').textContent =
      `${now.toLocaleDateString([], { weekday: 'long' })} ${now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
  }

  // Initial load
  if (!THEMES[currentTheme()]) document.documentElement.dataset.theme = 'tokyo-night';
  showThemeName();
  VoidFx.wallpaper(document.getElementById('wallpaper'));
  VoidFx.onThemeChange(drawTimeline);
  state.hole = VoidFx.blackHole(document.getElementById('hole'), 3);
  updateClock();
  setInterval(updateClock, 1000);
  syncChartModeButtons();
  loadStatus();
  loadDashboard();
  startPolling();
})();

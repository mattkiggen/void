(() => {
  const state = {
    activeTab: 'dashboard',
    logStatus: 'all',
    logSearch: '',
    ruleType: 'all',
    ruleSearch: '',
    blocklists: [],
    presets: [],
    rules: [],
    pausedUntil: null,
    protectionEnabled: true,
    pollTimer: null,
  };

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

  function updateProtectionUI(enabled, pausedUntil) {
    state.protectionEnabled = enabled;
    state.pausedUntil = pausedUntil;
    const pill = document.getElementById('status-pill');
    const text = document.getElementById('status-text');
    if (enabled) {
      pill.className = 'status-pill status-active';
      text.textContent = 'Protection Active';
    } else {
      pill.className = 'status-pill status-paused';
      if (pausedUntil) {
        const diffSec = Math.max(0, Math.round((new Date(pausedUntil).getTime() - Date.now()) / 1000));
        const mins = Math.floor(diffSec / 60);
        const secs = diffSec % 60;
        text.textContent = `Paused (${mins}m ${String(secs).padStart(2, '0')}s)`;
      } else {
        text.textContent = 'Paused Indefinitely';
      }
    }
  }

  async function loadStatus() {
    try {
      const data = await api('/api/status');
      document.getElementById('dns-addr-badge').textContent = data.dns_addr || ':5300';
      updateProtectionUI(data.protection_enabled, data.paused_until);
    } catch (err) {
      console.error(err);
    }
  }

  async function loadDashboard() {
    try {
      const data = await api('/api/stats');
      const sum = data.summary || {};
      updateProtectionUI(data.protection_enabled, data.paused_until);

      document.getElementById('kpi-total').textContent = formatNumber(sum.total_queries);
      document.getElementById('kpi-blocked').textContent = formatNumber(sum.blocked_queries);
      document.getElementById('kpi-block-pct').textContent = `${Number(sum.block_percentage || 0).toFixed(1)}%`;
      document.getElementById('kpi-domains').textContent = formatNumber(data.blocked_domains_count);
      document.getElementById('kpi-cache-rate').textContent = `${Number(sum.cache_hit_rate || 0).toFixed(1)}%`;
      document.getElementById('kpi-latency').textContent = `${Number(sum.avg_latency_ms || 0).toFixed(1)} ms`;
      document.getElementById('kpi-cache-entries').textContent = formatNumber(data.cache_entries);

      renderTimelineChart(sum.timeline || []);
      renderCountTable('top-blocked-body', sum.top_blocked || [], 'No blocked queries yet');
      renderCountTable('top-clients-body', sum.top_clients || [], 'No client activity yet');
    } catch (err) {
      console.error(err);
    }
  }

  function renderCountTable(tbodyId, items, emptyMsg) {
    const tbody = document.getElementById(tbodyId);
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="2" class="empty">${escapeHtml(emptyMsg)}</td></tr>`;
      return;
    }
    tbody.innerHTML = items.map(item => `
      <tr>
        <td class="mono truncate" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</td>
        <td class="num">${formatNumber(item.count)}</td>
      </tr>
    `).join('');
  }

  function renderTimelineChart(buckets) {
    const container = document.getElementById('timeline-chart');
    if (!buckets.length) {
      container.innerHTML = '<div class="empty">No timeline data</div>';
      return;
    }

    const width = 960;
    const height = 190;
    const padLeft = 36;
    const padRight = 10;
    const padTop = 10;
    const padBottom = 26;
    const plotW = width - padLeft - padRight;
    const plotH = height - padTop - padBottom;

    let maxVal = 1;
    for (const b of buckets) {
      const total = (b.allowed || 0) + (b.blocked || 0);
      if (total > maxVal) maxVal = total;
    }

    const step = plotW / buckets.length;
    const barW = Math.max(4, step - 3);

    const bars = buckets.map((b, i) => {
      const allowed = b.allowed || 0;
      const blocked = b.blocked || 0;
      const total = allowed + blocked;
      const x = padLeft + i * step + 1.5;

      const allowedH = (allowed / maxVal) * plotH;
      const blockedH = (blocked / maxVal) * plotH;
      const allowedY = padTop + plotH - allowedH;
      const blockedY = allowedY - blockedH;

      const title = `${b.label} — Allowed/Cached: ${allowed}, Blocked: ${blocked}`;
      let rects = '';
      if (allowedH > 0) {
        rects += `<rect x="${x.toFixed(1)}" y="${allowedY.toFixed(1)}" width="${barW.toFixed(1)}" height="${allowedH.toFixed(1)}" fill="#38bdf8" rx="1.5"><title>${escapeHtml(title)}</title></rect>`;
      }
      if (blockedH > 0) {
        rects += `<rect x="${x.toFixed(1)}" y="${blockedY.toFixed(1)}" width="${barW.toFixed(1)}" height="${blockedH.toFixed(1)}" fill="#ef4444" rx="1.5"><title>${escapeHtml(title)}</title></rect>`;
      }
      if (total === 0) {
        rects += `<rect x="${x.toFixed(1)}" y="${(padTop + plotH - 1).toFixed(1)}" width="${barW.toFixed(1)}" height="1" fill="#334155"><title>${escapeHtml(title)}</title></rect>`;
      }
      return rects;
    }).join('');

    const labelIndices = [0, 15, 30, 45, buckets.length - 1];
    const xLabels = labelIndices
      .filter(idx => idx >= 0 && idx < buckets.length)
      .map(idx => {
        const x = padLeft + idx * step + barW / 2;
        return `<text x="${x.toFixed(1)}" y="${height - 6}" fill="#94a3b8" font-size="11" text-anchor="middle">${escapeHtml(buckets[idx].label)}</text>`;
      }).join('');

    const midVal = Math.round(maxVal / 2);
    const yLabels = `
      <text x="${padLeft - 6}" y="${padTop + 10}" fill="#94a3b8" font-size="11" text-anchor="end">${maxVal}</text>
      <text x="${padLeft - 6}" y="${padTop + plotH / 2 + 4}" fill="#94a3b8" font-size="11" text-anchor="end">${midVal}</text>
      <text x="${padLeft - 6}" y="${padTop + plotH}" fill="#94a3b8" font-size="11" text-anchor="end">0</text>
      <line x1="${padLeft}" y1="${padTop}" x2="${width - padRight}" y2="${padTop}" stroke="#334155" stroke-dasharray="3 3" />
      <line x1="${padLeft}" y1="${padTop + plotH / 2}" x2="${width - padRight}" y2="${padTop + plotH / 2}" stroke="#334155" stroke-dasharray="3 3" />
      <line x1="${padLeft}" y1="${padTop + plotH}" x2="${width - padRight}" y2="${padTop + plotH}" stroke="#334155" />
    `;

    container.innerHTML = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="DNS queries timeline">${yLabels}${bars}${xLabels}</svg>`;
  }

  async function loadLogs() {
    try {
      const params = new URLSearchParams({
        limit: '250',
        status: state.logStatus,
        search: state.logSearch,
      });
      const data = await api(`/api/logs?${params.toString()}`);
      renderLogs(data.logs || []);
    } catch (err) {
      console.error(err);
    }
  }

  function renderLogs(logs) {
    const tbody = document.getElementById('logs-body');
    if (!logs.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty">No matching DNS queries</td></tr>';
      return;
    }
    tbody.innerHTML = logs.map(e => {
      const badgeClass = `badge-${escapeHtml(e.status)}`;
      const isBlocked = e.status === 'blocked';
      const actionType = isBlocked ? 'allow' : 'block';
      const actionLabel = isBlocked ? 'Allow' : 'Block';
      const actionBtnClass = isBlocked ? 'btn-allow' : 'btn-danger';
      const detail = e.source ? `${e.reason} (${e.source})` : e.reason;

      return `
        <tr>
          <td class="mono">${escapeHtml(formatTime(e.timestamp))}</td>
          <td class="mono">${escapeHtml(e.client_ip || '-')}</td>
          <td class="mono truncate" title="${escapeHtml(e.domain)}">${escapeHtml(e.domain)}</td>
          <td><span class="mono">${escapeHtml(e.qtype)}</span></td>
          <td><span class="badge ${badgeClass}">${escapeHtml(e.status)}</span></td>
          <td class="truncate" title="${escapeHtml(detail)}">${escapeHtml(detail)}</td>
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
      loadStatus();
      if (state.activeTab === 'dashboard') {
        loadDashboard();
      } else if (state.activeTab === 'logs' && document.getElementById('log-autorefresh').checked) {
        loadLogs();
      }
    }, 2000);
  }

  // Navigation events
  document.querySelectorAll('.nav-tab').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  // Pause / Resume dropdown
  document.getElementById('pause-select').addEventListener('change', async (e) => {
    const val = e.target.value;
    e.target.value = '';
    if (!val) return;
    try {
      if (val === 'resume') {
        await api('/api/protection', { method: 'POST', body: JSON.stringify({ enabled: true }) });
        showToast('Protection resumed', 'success');
      } else if (val === 'indefinite') {
        await api('/api/protection', { method: 'POST', body: JSON.stringify({ enabled: false, duration_minutes: 0 }) });
        showToast('Protection paused indefinitely', 'info');
      } else {
        const mins = Number(val);
        await api('/api/protection', { method: 'POST', body: JSON.stringify({ enabled: false, duration_minutes: mins }) });
        showToast(`Protection paused for ${mins} minutes`, 'info');
      }
      loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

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
  loadStatus();
  loadDashboard();
  startPolling();
})();

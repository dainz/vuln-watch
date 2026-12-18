'use strict';

const state = {
  activeTab: 'alerts',
  dashboard: null,
  findings: [],
  technologies: [],
  sources: [],
  settings: null,
  scheduleInfo: null,
  logs: [],
  scanPollTimer: null
};

const SOURCE_TYPE_LABELS = {
  internet_search: 'Internet Search',
  cisa_kev: 'CISA KEV',
  nvd_api: 'NIST NVD API',
  rss: 'RSS / Atom Feed',
  webpage: 'Advisory Web Page'
};

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeHref(url) {
  if (!url) return '';
  const trimmed = String(url).trim();
  return /^https?:\/\//i.test(trimmed) ? trimmed : '';
}

function formatDateTime(iso) {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Unknown';
  return d.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit'
  });
}

function toast(message, kind = 'info') {
  const container = $('toast-container');
  const el = document.createElement('div');
  el.className = `toast ${kind === 'error' ? 'toast-error' : kind === 'ok' ? 'toast-ok' : ''}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 4200);
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function openModal(id) {
  $(id).classList.remove('hidden');
}

function closeModal(id) {
  $(id).classList.add('hidden');
}

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `tab-${tabName}`);
  });
}

function initTheme() {
  const saved = localStorage.getItem('vulnwatch_theme') || 'light';
  document.documentElement.setAttribute('data-theme', saved);
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  const next = current === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem('vulnwatch_theme', next);
}

async function loadAllData() {
  const [dash, techRes, srcRes, settingsRes, logsRes] = await Promise.all([
    api('./api/dashboard'),
    api('./api/technologies'),
    api('./api/sources'),
    api('./api/settings'),
    api('./api/scan/logs')
  ]);

  state.dashboard = dash;
  state.technologies = techRes.technologies || [];
  state.sources = srcRes.sources || [];
  state.settings = settingsRes.settings;
  state.scheduleInfo = settingsRes.scheduleInfo;
  state.logs = logsRes.logs || [];

  renderHeaderAndKpis();
  populateFilterDropdowns();
  renderTechnologies();
  renderSources();
  renderSettings();
  renderHistory();
  await loadFindings();

  if (dash.scanState && dash.scanState.running) {
    startScanPolling();
  }
}

async function loadFindings() {
  const params = new URLSearchParams({
    status: $('filter-status').value,
    severity: $('filter-severity').value,
    tech: $('filter-tech').value,
    sourceId: $('filter-source').value,
    q: $('filter-search').value.trim()
  });
  const data = await api(`./api/findings?${params.toString()}`);
  state.findings = data.findings || [];
  renderFindings();
}

function renderHeaderAndKpis() {
  const d = state.dashboard;
  if (!d) return;

  $('kpi-new').textContent = String(d.stats.newCount);
  $('kpi-critical').textContent = String(d.stats.criticalOrKevCount);
  $('kpi-techs').textContent = String(d.stats.enabledTechnologies);
  $('kpi-sources').textContent = String(d.stats.enabledSources);
  $('kpi-last-scan').textContent = d.lastScan
    ? `Last scan: ${formatDateTime(d.lastScan.finishedAt)}`
    : 'Last scan: Never (click Scan Now)';

  $('tab-alerts-badge').textContent = String(d.stats.newCount);
  $('tab-tech-badge').textContent = String(d.stats.enabledTechnologies);
  $('tab-sources-badge').textContent = String(d.stats.enabledSources);

  if (d.scheduleInfo && d.scheduleInfo.enabled) {
    $('schedule-pill-text').textContent = `Next Scan: ${d.scheduleInfo.nextRunLabel}`;
  } else {
    $('schedule-pill-text').textContent = 'Schedule: Paused';
  }

  const emailDot = $('email-pill-dot');
  const emailText = $('email-pill-text');
  if (d.emailEnabled) {
    emailDot.className = 'dot dot-ok';
    emailText.textContent = 'Email Push: Active';
  } else {
    emailDot.className = 'dot dot-muted';
    emailText.textContent = 'Email Push: Off (Ready)';
  }
}

function populateFilterDropdowns() {
  const techSelect = $('filter-tech');
  const prevTech = techSelect.value;
  techSelect.innerHTML = '<option value="all">All Technologies</option>';
  for (const t of state.technologies) {
    const opt = document.createElement('option');
    opt.value = t.name;
    opt.textContent = t.name;
    techSelect.appendChild(opt);
  }
  if (Array.from(techSelect.options).some((o) => o.value === prevTech)) {
    techSelect.value = prevTech;
  }

  const srcSelect = $('filter-source');
  const prevSrc = srcSelect.value;
  srcSelect.innerHTML = '<option value="all">All Sources</option>';
  for (const s of state.sources) {
    const opt = document.createElement('option');
    opt.value = s.id;
    opt.textContent = s.name;
    srcSelect.appendChild(opt);
  }
  if (Array.from(srcSelect.options).some((o) => o.value === prevSrc)) {
    srcSelect.value = prevSrc;
  }
}

function renderFindings() {
  const container = $('findings-list');
  if (!state.findings || state.findings.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <h3>No findings match the current filter</h3>
        <p class="muted">Click <strong>Scan Now</strong> in the top right to search internet news, CISA KEV, NVD CVEs, and advisories for your technology stack.</p>
      </div>`;
    return;
  }

  container.innerHTML = state.findings
    .map((f) => {
      const link = safeHref(f.link);
      const techsHtml = (f.matchedTechnologies || [])
        .map((t) => `<span class="tech-tag">${escapeHtml(t)}</span>`)
        .join('');
      const cvesHtml = (f.cves || [])
        .map((c) => `<span class="cve-tag">${escapeHtml(c)}</span>`)
        .join('');
      const alsoSeen =
        Array.isArray(f.alsoSeenIn) && f.alsoSeenIn.length > 0
          ? `<span class="badge" title="${escapeHtml(f.alsoSeenIn.join(', '))}">+${f.alsoSeenIn.length} more source${f.alsoSeenIn.length > 1 ? 's' : ''}</span>`
          : '';
      const cvssBadge =
        f.cvssScore !== null && f.cvssScore !== undefined
          ? `<span class="badge">CVSS ${escapeHtml(f.cvssScore)}</span>`
          : '';
      const kevBadge = f.isKev ? '<span class="kev-pill">ACTIVELY EXPLOITED (KEV)</span>' : '';

      return `
        <article class="finding-card sev-${escapeHtml(f.severity)}" data-finding-id="${escapeHtml(f.id)}">
          <div class="finding-top">
            <div class="finding-badges">
              <span class="sev-badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              ${kevBadge}
              ${cvssBadge}
              <span class="badge">${escapeHtml(f.sourceName || 'Source')}</span>
              ${alsoSeen}
            </div>
            <div class="muted small">
              Published: ${escapeHtml(formatDateTime(f.publishedAt))} &middot; Found: ${escapeHtml(formatDateTime(f.discoveredAt))}
            </div>
          </div>

          <h3 class="finding-title">
            ${
              link
                ? `<a href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">${escapeHtml(f.title)}</a>`
                : escapeHtml(f.title)
            }
          </h3>

          ${f.summary ? `<p class="finding-summary">${escapeHtml(f.summary)}</p>` : ''}

          <div class="tag-row">
            ${techsHtml}
            ${cvesHtml}
          </div>

          <div class="finding-footer">
            <div class="finding-notes-wrap">
              <input type="text" class="finding-note-input" value="${escapeHtml(f.notes || '')}" placeholder="Team triage note (e.g. Patched on prod, Not affected)...">
              <button type="button" class="btn btn-ghost btn-sm save-note-btn">Save Note</button>
            </div>
            <div class="finding-actions">
              <select class="finding-status-select" aria-label="Finding status">
                <option value="new" ${f.status === 'new' ? 'selected' : ''}>New</option>
                <option value="investigating" ${f.status === 'investigating' ? 'selected' : ''}>Investigating</option>
                <option value="acknowledged" ${f.status === 'acknowledged' ? 'selected' : ''}>Acknowledged</option>
                <option value="dismissed" ${f.status === 'dismissed' ? 'selected' : ''}>Dismissed</option>
              </select>
              ${
                link
                  ? `<a class="btn btn-secondary btn-sm" href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">Open Advisory</a>`
                  : ''
              }
            </div>
          </div>
        </article>`;
    })
    .join('');
}

function renderTechnologies() {
  const grid = $('technologies-grid');
  if (state.technologies.length === 0) {
    grid.innerHTML = `
      <div class="empty-state">
        <h3>No technologies configured</h3>
        <p class="muted">Add technologies above so VulnWatch knows what to monitor.</p>
      </div>`;
    return;
  }

  grid.innerHTML = state.technologies
    .map((t) => {
      const kws = (t.keywords || [])
        .map((k) => `<span class="badge">${escapeHtml(k)}</span>`)
        .join(' ');
      return `
        <div class="tech-card ${t.enabled ? '' : 'disabled'}" data-tech-id="${escapeHtml(t.id)}">
          <div class="card-head">
            <div>
              <div class="card-title">${escapeHtml(t.name)}</div>
              <div class="muted small">${escapeHtml(t.category || 'Software / Service')}</div>
            </div>
            <span class="badge ${t.enabled ? 'badge-ok' : ''}">${t.enabled ? 'Enabled' : 'Paused'}</span>
          </div>
          <div class="tag-row">${kws}</div>
          ${t.notes ? `<div class="muted small">${escapeHtml(t.notes)}</div>` : ''}
          <div class="code-line" title="Internet search query">${escapeHtml(t.searchQuery || '')}</div>
          <div class="card-actions">
            <button type="button" class="btn btn-ghost btn-sm toggle-tech-btn">${t.enabled ? 'Pause' : 'Enable'}</button>
            <button type="button" class="btn btn-secondary btn-sm edit-tech-btn">Edit</button>
            <button type="button" class="btn btn-danger btn-sm delete-tech-btn">Remove</button>
          </div>
        </div>`;
    })
    .join('');
}

function renderSources() {
  const list = $('sources-list');
  if (state.sources.length === 0) {
    list.innerHTML = `
      <div class="empty-state">
        <h3>No vulnerability sources configured</h3>
        <p class="muted">Click <strong>+ Add New Source</strong> to add RSS feeds, vendor pages, or internet search queries.</p>
      </div>`;
    return;
  }

  list.innerHTML = state.sources
    .map((s) => {
      const typeLabel = SOURCE_TYPE_LABELS[s.type] || s.type;
      const statusBadge =
        s.lastStatus === 'ok'
          ? `<span class="badge badge-ok">OK (${s.lastMatchedCount || 0} matched / ${s.lastItemCount || 0} scanned)</span>`
          : s.lastStatus === 'error'
          ? `<span class="badge badge-err" title="${escapeHtml(s.lastError)}">Error: ${escapeHtml(s.lastError)}</span>`
          : '<span class="badge">Not checked yet</span>';

      const targetInfo =
        s.type === 'internet_search'
          ? s.query
            ? `Query: ${s.query}`
            : 'Auto-searches each enabled technology via Google News RSS'
          : s.url;

      return `
        <div class="source-card ${s.enabled ? '' : 'disabled'}" data-source-id="${escapeHtml(s.id)}">
          <div class="card-head">
            <div>
              <div class="card-title">${escapeHtml(s.name)}</div>
              <div class="muted small">${escapeHtml(s.description || '')}</div>
            </div>
            <div class="finding-badges">
              <span class="badge">${escapeHtml(typeLabel)}</span>
              <span class="badge">${s.matchMode === 'all_items' ? 'All Items' : 'Stack Match'}</span>
              ${statusBadge}
            </div>
          </div>
          <div class="code-line">${escapeHtml(targetInfo)}</div>
          <div class="finding-footer" style="margin-top: 10px;">
            <span class="muted small">Last checked: ${escapeHtml(formatDateTime(s.lastCheckedAt))}</span>
            <div class="card-actions" style="margin-top: 0;">
              <button type="button" class="btn btn-secondary btn-sm test-source-btn">Test Source</button>
              <button type="button" class="btn btn-ghost btn-sm toggle-source-btn">${s.enabled ? 'Disable' : 'Enable'}</button>
              <button type="button" class="btn btn-secondary btn-sm edit-source-btn">Edit</button>
              <button type="button" class="btn btn-danger btn-sm delete-source-btn">Delete</button>
            </div>
          </div>
        </div>`;
    })
    .join('');
}

function renderSettings() {
  const s = state.settings;
  if (!s) return;

  $('setting-sched-enabled').checked = Boolean(s.schedule.enabled);
  $('setting-sched-time').value = s.schedule.time || '08:00';
  $('setting-sched-weekdays').checked = Boolean(s.schedule.weekdaysOnly);
  $('setting-lookback').value = String(s.scanner.lookbackDays || 7);
  $('setting-include-kev').checked = Boolean(s.scanner.includeAllKev);
  $('setting-nvd-key').value = '';
  $('nvd-key-hint').textContent = s.scanner.hasNvdApiKey
    ? 'An NVD API key is saved on the server.'
    : 'Optional. Public NVD works without a key.';

  $('setting-email-enabled').checked = Boolean(s.email.enabled);
  $('email-config-badge').textContent = s.email.enabled
    ? 'Enabled'
    : 'Disabled (Built & Ready)';
  $('email-config-badge').className = s.email.enabled ? 'badge badge-ok' : 'badge';

  $('setting-smtp-host').value = s.email.host || '';
  $('setting-smtp-port').value = String(s.email.port || 587);
  $('setting-smtp-security').value = s.email.security || 'starttls';
  $('setting-email-min-sev').value = s.email.minSeverity || 'MEDIUM';
  $('setting-smtp-user').value = s.email.username || '';
  $('setting-smtp-pass').value = '';
  $('smtp-pass-hint').textContent = s.email.hasPassword
    ? 'SMTP password is configured (saved or via SMTP_PASSWORD env var).'
    : 'Leave blank for unauthenticated internal SMTP relays.';
  $('setting-from-name').value = s.email.fromName || 'VulnWatch Alerts';
  $('setting-from-email').value = s.email.fromEmail || '';
  $('setting-recipients').value = s.email.recipients || '';
  $('setting-dashboard-url').value = s.email.dashboardUrl || 'http://localhost:3456';
  $('setting-email-empty').checked = Boolean(s.email.sendWhenEmpty);
}

function renderHistory() {
  const container = $('history-list');
  if (!state.logs || state.logs.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <h3>No scans recorded yet</h3>
        <p class="muted">Run your first scan with <strong>Scan Now</strong> or wait for the scheduled 8:00 AM sweep.</p>
      </div>`;
    return;
  }

  container.innerHTML = state.logs
    .map((log) => {
      const sec = ((log.durationMs || 0) / 1000).toFixed(1);
      const emailText = log.emailStatus
        ? log.emailStatus.sent
          ? `Sent to ${log.emailStatus.recipientCount}`
          : log.emailStatus.error
          ? `Error: ${log.emailStatus.error}`
          : log.emailStatus.reason || 'Skipped'
        : 'Skipped';

      const rows = (log.sourceResults || [])
        .map(
          (r) => `
          <div class="small muted" style="display:flex;justify-content:space-between;gap:8px;padding:3px 0;border-bottom:1px solid var(--border);">
            <span>${escapeHtml(r.sourceName)}</span>
            <span>${
              r.status === 'ok'
                ? `${r.newCount} new / ${r.matchedCount} matched (${r.rawCount} raw)`
                : `Error: ${escapeHtml(r.error)}`
            }</span>
          </div>`
        )
        .join('');

      return `
        <div class="history-card">
          <div class="card-head">
            <div>
              <div class="card-title">${log.trigger === 'scheduled' ? 'Scheduled 8:00 AM Scan' : 'Manual Scan'} &middot; ${escapeHtml(formatDateTime(log.finishedAt))}</div>
              <div class="muted small">Duration: ${sec}s &middot; Sources checked: ${log.sourcesChecked} &middot; Email: ${escapeHtml(emailText)}</div>
            </div>
            <div class="finding-badges">
              <span class="badge ${log.newFindingsCount > 0 ? 'badge-ok' : ''}">${log.newFindingsCount} new</span>
              <span class="badge">${log.updatedFindingsCount || 0} updated</span>
            </div>
          </div>
          <details>
            <summary class="small muted" style="cursor:pointer;">Source-by-source breakdown</summary>
            <div style="margin-top:8px;">${rows}</div>
          </details>
        </div>`;
    })
    .join('');
}

function updateScanProgressUi(scanState) {
  const banner = $('scan-progress-banner');
  const btn = $('scan-now-btn');
  const label = $('scan-now-label');

  if (!scanState || !scanState.running) {
    banner.classList.add('hidden');
    btn.disabled = false;
    label.textContent = 'Scan Now';
    return;
  }

  banner.classList.remove('hidden');
  btn.disabled = true;
  label.textContent = 'Scanning...';

  const total = Math.max(scanState.totalSources || 1, 1);
  const done = scanState.completedSources || 0;
  const pct = Math.min(100, Math.round((done / total) * 100));

  $('scan-progress-title').textContent = scanState.currentSource
    ? `Checking: ${scanState.currentSource}`
    : 'Scanning vulnerability sources...';
  $('scan-progress-detail').textContent = ` (${scanState.newFindingsCount || 0} new warnings found so far)`;
  $('scan-progress-count').textContent = `${done} / ${total}`;
  $('scan-progress-bar').style.width = `${pct}%`;
}

function startScanPolling() {
  if (state.scanPollTimer) clearInterval(state.scanPollTimer);
  const poll = async () => {
    try {
      const { scanState } = await api('./api/scan/status');
      updateScanProgressUi(scanState);
      if (!scanState.running) {
        clearInterval(state.scanPollTimer);
        state.scanPollTimer = null;
        await loadAllData();
        toast('Vulnerability scan completed', 'ok');
      }
    } catch {
      clearInterval(state.scanPollTimer);
      state.scanPollTimer = null;
    }
  };
  poll();
  state.scanPollTimer = setInterval(poll, 1200);
}

async function triggerManualScan() {
  try {
    const res = await api('./api/scan', { method: 'POST' });
    updateScanProgressUi(res.scanState);
    startScanPolling();
  } catch (err) {
    toast(err.message, 'error');
  }
}

function openTechModal(tech = null) {
  $('tech-edit-id').value = tech ? tech.id : '';
  $('tech-modal-title').textContent = tech ? `Edit ${tech.name}` : 'Add Technology';
  $('tech-name').value = tech ? tech.name : '';
  $('tech-category').value = tech ? tech.category || '' : '';
  $('tech-keywords').value = tech ? (tech.keywords || []).join(', ') : '';
  $('tech-query').value = tech ? tech.searchQuery || '' : '';
  $('tech-notes').value = tech ? tech.notes || '' : '';
  openModal('tech-modal');
}

function syncSourceModalFields() {
  const type = $('source-type').value;
  $('source-query-group').classList.toggle('hidden', type !== 'internet_search');
  $('source-url-group').classList.toggle('hidden', type === 'internet_search');
}

function openSourceModal(source = null, preset = null) {
  const src = source || preset;
  $('source-edit-id').value = source ? source.id : '';
  $('source-modal-title').textContent = source ? `Edit ${source.name}` : 'Add Vulnerability Source';
  $('source-name').value = src ? src.name || '' : '';
  $('source-type').value = src ? src.type || 'rss' : 'rss';
  $('source-url').value = src ? src.url || '' : '';
  $('source-query').value = src ? src.query || '' : '';
  $('source-match-mode').value = src ? src.matchMode || 'tech_match' : 'tech_match';
  $('source-description').value = src ? src.description || '' : '';
  syncSourceModalFields();
  openModal('source-modal');
}

function collectSettingsPayload() {
  return {
    schedule: {
      enabled: $('setting-sched-enabled').checked,
      time: $('setting-sched-time').value || '08:00',
      weekdaysOnly: $('setting-sched-weekdays').checked
    },
    scanner: {
      lookbackDays: Number($('setting-lookback').value || 7),
      includeAllKev: $('setting-include-kev').checked,
      nvdApiKey: $('setting-nvd-key').value.trim()
    },
    email: {
      enabled: $('setting-email-enabled').checked,
      host: $('setting-smtp-host').value.trim(),
      port: Number($('setting-smtp-port').value || 587),
      security: $('setting-smtp-security').value,
      minSeverity: $('setting-email-min-sev').value,
      username: $('setting-smtp-user').value.trim(),
      password: $('setting-smtp-pass').value,
      fromName: $('setting-from-name').value.trim(),
      fromEmail: $('setting-from-email').value.trim(),
      recipients: $('setting-recipients').value.trim(),
      dashboardUrl: $('setting-dashboard-url').value.trim(),
      sendWhenEmpty: $('setting-email-empty').checked
    }
  };
}

function bindEvents() {
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  $('email-pill').addEventListener('click', () => switchTab('settings'));
  $('theme-toggle-btn').addEventListener('click', toggleTheme);
  $('scan-now-btn').addEventListener('click', triggerManualScan);

  document.querySelectorAll('[data-close-modal]').forEach((el) => {
    el.addEventListener('click', () => closeModal(el.dataset.closeModal));
  });

  ['filter-status', 'filter-severity', 'filter-tech', 'filter-source'].forEach((id) => {
    $(id).addEventListener('change', () => loadFindings().catch((e) => toast(e.message, 'error')));
  });
  let searchTimer = null;
  $('filter-search').addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      loadFindings().catch((e) => toast(e.message, 'error'));
    }, 180);
  });

  $('copy-brief-btn').addEventListener('click', async () => {
    if (state.findings.length === 0) {
      toast('No findings in the current view to copy', 'info');
      return;
    }
    const lines = [
      `VulnWatch Morning Brief (${new Date().toLocaleDateString()}) — ${state.findings.length} item(s)`,
      ''
    ];
    for (const f of state.findings.slice(0, 30)) {
      const techs = (f.matchedTechnologies || []).join(', ') || 'General';
      const cves = (f.cves || []).join(', ');
      lines.push(`[${f.severity}] ${f.title}`);
      lines.push(`Tech: ${techs}${cves ? ` | CVEs: ${cves}` : ''}`);
      if (f.link) lines.push(`Link: ${f.link}`);
      lines.push('');
    }
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      toast('Morning brief copied to clipboard', 'ok');
    } catch {
      toast('Could not access clipboard in this browser', 'error');
    }
  });

  $('ack-all-btn').addEventListener('click', async () => {
    try {
      const res = await api('./api/findings/bulk-status', {
        method: 'POST',
        body: JSON.stringify({ status: 'acknowledged' })
      });
      toast(`Marked ${res.updated} new finding(s) as acknowledged`, 'ok');
      await loadAllData();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Findings event delegation
  $('findings-list').addEventListener('change', async (e) => {
    if (!e.target.classList.contains('finding-status-select')) return;
    const card = e.target.closest('[data-finding-id]');
    if (!card) return;
    try {
      await api(`./api/findings/${encodeURIComponent(card.dataset.findingId)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: e.target.value })
      });
      toast('Finding status updated', 'ok');
      await loadAllData();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('findings-list').addEventListener('click', async (e) => {
    if (!e.target.classList.contains('save-note-btn')) return;
    const card = e.target.closest('[data-finding-id]');
    if (!card) return;
    const noteInput = card.querySelector('.finding-note-input');
    try {
      await api(`./api/findings/${encodeURIComponent(card.dataset.findingId)}`, {
        method: 'PATCH',
        body: JSON.stringify({ notes: noteInput.value })
      });
      toast('Note saved', 'ok');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Technologies
  $('open-add-tech-btn').addEventListener('click', () => openTechModal());

  $('bulk-tech-btn').addEventListener('click', async () => {
    const names = $('bulk-tech-input').value.trim();
    if (!names) {
      toast('Paste at least one technology name first', 'error');
      return;
    }
    try {
      const res = await api('./api/technologies/bulk', {
        method: 'POST',
        body: JSON.stringify({
          names,
          category: $('bulk-tech-category').value.trim() || 'Software / Service'
        })
      });
      $('bulk-tech-input').value = '';
      toast(
        `Added ${res.added.length} technology(ies)${res.skipped.length ? ` (${res.skipped.length} already existed)` : ''}`,
        'ok'
      );
      await loadAllData();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('tech-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const editId = $('tech-edit-id').value;
    const payload = {
      name: $('tech-name').value.trim(),
      category: $('tech-category').value.trim(),
      keywords: $('tech-keywords').value,
      searchQuery: $('tech-query').value.trim(),
      notes: $('tech-notes').value.trim()
    };

    try {
      if (editId) {
        await api(`./api/technologies/${encodeURIComponent(editId)}`, {
          method: 'PUT',
          body: JSON.stringify(payload)
        });
        toast('Technology updated', 'ok');
      } else {
        await api('./api/technologies', {
          method: 'POST',
          body: JSON.stringify(payload)
        });
        toast('Technology added to watchlist', 'ok');
      }
      closeModal('tech-modal');
      await loadAllData();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('technologies-grid').addEventListener('click', async (e) => {
    const card = e.target.closest('[data-tech-id]');
    if (!card) return;
    const id = card.dataset.techId;
    const tech = state.technologies.find((t) => t.id === id);
    if (!tech) return;

    try {
      if (e.target.classList.contains('toggle-tech-btn')) {
        await api(`./api/technologies/${encodeURIComponent(id)}`, {
          method: 'PUT',
          body: JSON.stringify({ enabled: !tech.enabled })
        });
        await loadAllData();
      } else if (e.target.classList.contains('edit-tech-btn')) {
        openTechModal(tech);
      } else if (e.target.classList.contains('delete-tech-btn')) {
        if (!confirm(`Remove "${tech.name}" from your watchlist?`)) return;
        await api(`./api/technologies/${encodeURIComponent(id)}`, { method: 'DELETE' });
        toast('Technology removed', 'ok');
        await loadAllData();
      }
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Sources
  $('open-add-source-btn').addEventListener('click', () => openSourceModal());
  $('source-type').addEventListener('change', syncSourceModalFields);

  document.querySelectorAll('.preset-source-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      openSourceModal(null, {
        name: btn.dataset.name,
        type: btn.dataset.type,
        url: btn.dataset.url,
        query: btn.dataset.query || '',
        matchMode: btn.dataset.match || 'tech_match',
        description: btn.dataset.desc || ''
      });
    });
  });

  $('source-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const editId = $('source-edit-id').value;
    const payload = {
      name: $('source-name').value.trim(),
      type: $('source-type').value,
      url: $('source-url').value.trim(),
      query: $('source-query').value.trim(),
      matchMode: $('source-match-mode').value,
      description: $('source-description').value.trim()
    };

    try {
      if (editId) {
        await api(`./api/sources/${encodeURIComponent(editId)}`, {
          method: 'PUT',
          body: JSON.stringify(payload)
        });
        toast('Source updated', 'ok');
      } else {
        await api('./api/sources', {
          method: 'POST',
          body: JSON.stringify(payload)
        });
        toast('New vulnerability source added', 'ok');
      }
      closeModal('source-modal');
      await loadAllData();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('sources-list').addEventListener('click', async (e) => {
    const card = e.target.closest('[data-source-id]');
    if (!card) return;
    const id = card.dataset.sourceId;
    const src = state.sources.find((s) => s.id === id);
    if (!src) return;

    try {
      if (e.target.classList.contains('test-source-btn')) {
        e.target.disabled = true;
        e.target.textContent = 'Testing...';
        try {
          const result = await api(`./api/sources/${encodeURIComponent(id)}/test`, { method: 'POST' });
          $('preview-modal-title').textContent = `Source Test: ${result.sourceName}`;
          const sampleHtml =
            result.samples.length === 0
              ? '<p class="muted">Connection succeeded, but 0 items matched your current enabled technologies in the lookback window.</p>'
              : result.samples
                  .map((item) => {
                    const href = safeHref(item.link);
                    return `
                      <div style="padding:10px 0;border-bottom:1px solid var(--border);">
                        <div><span class="sev-badge sev-${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span> <strong>${escapeHtml(item.title)}</strong></div>
                        <div class="small muted" style="margin-top:4px;">Tech: ${escapeHtml((item.matchedTechnologies || []).join(', ') || 'None')}</div>
                        ${href ? `<div class="small" style="margin-top:4px;"><a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(href)}</a></div>` : ''}
                      </div>`;
                  })
                  .join('');

          $('preview-modal-body').innerHTML = `
            <p><strong>Fetched ${result.rawCount} raw item(s)</strong> in ${(result.durationMs / 1000).toFixed(1)}s &middot; <strong>${result.matchedCount} matched</strong> your filters.</p>
            <div>${sampleHtml}</div>`;
          openModal('preview-modal');
          await loadAllData();
        } finally {
          e.target.disabled = false;
          e.target.textContent = 'Test Source';
        }
      } else if (e.target.classList.contains('toggle-source-btn')) {
        await api(`./api/sources/${encodeURIComponent(id)}`, {
          method: 'PUT',
          body: JSON.stringify({ enabled: !src.enabled })
        });
        await loadAllData();
      } else if (e.target.classList.contains('edit-source-btn')) {
        openSourceModal(src);
      } else if (e.target.classList.contains('delete-source-btn')) {
        if (!confirm(`Delete source "${src.name}"?`)) return;
        await api(`./api/sources/${encodeURIComponent(id)}`, { method: 'DELETE' });
        toast('Source removed', 'ok');
        await loadAllData();
      }
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Settings & Email
  $('save-settings-btn').addEventListener('click', async () => {
    try {
      await api('./api/settings', {
        method: 'PUT',
        body: JSON.stringify(collectSettingsPayload())
      });
      toast('Settings saved', 'ok');
      await loadAllData();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('preview-email-btn').addEventListener('click', async () => {
    try {
      // Save any form changes first so preview reflects current dashboard URL / settings
      await api('./api/settings', {
        method: 'PUT',
        body: JSON.stringify(collectSettingsPayload())
      });
      const preview = await api('./api/email/preview', { method: 'POST' });
      $('preview-modal-title').textContent = 'Morning Email Digest Preview';
      $('preview-modal-body').innerHTML = `
        <div style="margin-bottom:10px;"><strong>Subject:</strong> ${escapeHtml(preview.subject)}</div>
        <iframe class="preview-iframe" sandbox="" srcdoc="${escapeHtml(preview.html)}"></iframe>`;
      openModal('preview-modal');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('test-email-btn').addEventListener('click', async () => {
    const btn = $('test-email-btn');
    btn.disabled = true;
    btn.textContent = 'Sending...';
    try {
      await api('./api/settings', {
        method: 'PUT',
        body: JSON.stringify(collectSettingsPayload())
      });
      const res = await api('./api/email/test', { method: 'POST' });
      toast(`Test email sent to ${res.recipientCount} recipient(s)`, 'ok');
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Send Test Email';
    }
  });
}

document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  bindEvents();
  loadAllData().catch((err) => {
    toast(`Failed to load dashboard: ${err.message}`, 'error');
  });
});

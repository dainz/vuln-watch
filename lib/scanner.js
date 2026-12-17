'use strict';

const { parseFeedXml, stripHtml } = require('./xml');
const { readDb, writeDb, createId } = require('./store');

const SEVERITY_RANK = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1
};

const scanState = {
  running: false,
  startedAt: null,
  trigger: null,
  currentSource: '',
  completedSources: 0,
  totalSources: 0,
  newFindingsCount: 0,
  updatedFindingsCount: 0,
  sourceResults: []
};

function getScanState() {
  return {
    ...scanState,
    sourceResults: [...scanState.sourceResults]
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const headers = {
      'User-Agent': 'VulnWatch/1.0 (+https://localhost:3456; Security Advisory Monitor)',
      Accept: 'application/json, application/rss+xml, application/atom+xml, application/xml, text/xml, text/html;q=0.9, */*;q=0.8',
      ...(options.headers || {})
    };
    const response = await fetch(url, {
      ...options,
      headers,
      signal: controller.signal
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status} ${response.statusText}`);
    }
    return response;
  } finally {
    clearTimeout(timer);
  }
}

function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Extract unique uppercase CVE identifiers from text.
 */
function extractCves(text) {
  if (!text) return [];
  const matches = String(text).match(/\bCVE-\d{4}-\d{4,}\b/gi);
  if (!matches) return [];
  return Array.from(new Set(matches.map((m) => m.toUpperCase())));
}

/**
 * Match enabled watched technologies against a text blob using boundary-safe regexes.
 */
function matchTechnologies(text, technologies) {
  if (!text || !Array.isArray(technologies)) return [];
  const normalized = String(text);
  const matched = [];

  for (const tech of technologies) {
    if (!tech.enabled) continue;
    const terms = Array.from(
      new Set([tech.name, ...(tech.keywords || [])].map((t) => String(t).trim()).filter(Boolean))
    );

    const hit = terms.some((term) => {
      const escaped = escapeRegex(term);
      // Use non-alphanumeric boundaries so ".net" or "rhsa-" still match cleanly while avoiding partial word hits
      const pattern = new RegExp(`(^|[^a-zA-Z0-9])${escaped}(?=$|[^a-zA-Z0-9])`, 'i');
      return pattern.test(normalized);
    });

    if (hit) {
      matched.push(tech.name);
    }
  }

  return matched;
}

/**
 * Determine severity from KEV status, CVSS score, or title/summary keywords.
 */
function classifySeverity({ cvssScore = null, isKev = false, title = '', summary = '' }) {
  if (isKev) {
    return {
      severity: 'CRITICAL',
      severitySource: 'CISA KEV',
      cvssScore: cvssScore !== null ? Number(cvssScore) : null
    };
  }

  if (cvssScore !== null && !Number.isNaN(Number(cvssScore))) {
    const score = Number(cvssScore);
    let severity = 'INFO';
    if (score >= 9.0) severity = 'CRITICAL';
    else if (score >= 7.0) severity = 'HIGH';
    else if (score >= 4.0) severity = 'MEDIUM';
    else if (score > 0) severity = 'LOW';
    return { severity, severitySource: 'CVSS', cvssScore: score };
  }

  const blob = `${title} ${summary}`.toLowerCase();
  if (
    /\b(zero-day|0-day|actively exploited|in the wild|remote code execution|unauthenticated rce|critical vulnerability|cvss 9\.|cvss 10)\b/i.test(
      blob
    )
  ) {
    return { severity: 'CRITICAL', severitySource: 'Estimated', cvssScore: null };
  }
  if (
    /\b(critical|rce|authentication bypass|privilege escalation|arbitrary code|command injection|sql injection|high severity|emergency patch|out-of-band)\b/i.test(
      blob
    )
  ) {
    return { severity: 'HIGH', severitySource: 'Estimated', cvssScore: null };
  }
  if (
    /\b(vulnerability|cve-\d{4}-|security update|advisory|patch|xss|cross-site|ssrf|csrf|denial of service|dos|disclosure|flaw)\b/i.test(
      blob
    )
  ) {
    return { severity: 'MEDIUM', severitySource: 'Estimated', cvssScore: null };
  }
  return { severity: 'LOW', severitySource: 'Estimated', cvssScore: null };
}

function isWithinLookback(dateStr, lookbackDays) {
  if (!dateStr) return true;
  const parsed = new Date(dateStr);
  if (Number.isNaN(parsed.getTime())) return true;
  const cutoff = Date.now() - lookbackDays * 24 * 60 * 60 * 1000;
  return parsed.getTime() >= cutoff;
}

function normalizeUrl(rawUrl) {
  if (!rawUrl) return '';
  try {
    const u = new URL(rawUrl);
    const trackingParams = [
      'utm_source',
      'utm_medium',
      'utm_campaign',
      'utm_term',
      'utm_content',
      'oc',
      'ved',
      'usg'
    ];
    for (const p of trackingParams) {
      u.searchParams.delete(p);
    }
    return u.toString();
  } catch {
    return String(rawUrl).trim();
  }
}

function formatNvdDate(date) {
  return date.toISOString().replace(/\.\d{3}Z$/, '.000');
}

function extractNvdMetrics(metrics) {
  if (!metrics || typeof metrics !== 'object') return null;
  const groups = ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'];
  for (const key of groups) {
    const list = metrics[key];
    if (Array.isArray(list) && list.length > 0) {
      const primary = list.find((m) => m.type === 'Primary') || list[0];
      const score = primary && primary.cvssData ? primary.cvssData.baseScore : null;
      if (score !== null && score !== undefined) {
        return Number(score);
      }
    }
  }
  return null;
}

function extractNvdCpes(configurations) {
  if (!Array.isArray(configurations)) return '';
  const parts = [];
  for (const cfg of configurations) {
    for (const node of cfg.nodes || []) {
      for (const match of node.cpeMatch || []) {
        if (match.criteria) parts.push(match.criteria);
      }
    }
  }
  return parts.join(' ');
}

async function fetchInternetSearchSource(source, technologies, settings) {
  const lookbackDays = settings.scanner.lookbackDays || 7;
  const timeoutMs = settings.scanner.requestTimeoutMs || 15000;
  const enabledTechs = technologies.filter((t) => t.enabled);
  const baseUrl = source.url && /^https?:\/\//i.test(source.url)
    ? source.url
    : 'https://news.google.com/rss/search';

  const items = [];
  let totalRawItems = 0;

  if (source.query && source.query.trim()) {
    const queryStr = `${source.query.trim()} when:${lookbackDays}d`;
    const searchUrl = `${baseUrl}?q=${encodeURIComponent(queryStr)}&hl=en-US&gl=US&ceid=US:en`;
    const res = await fetchWithTimeout(searchUrl, {}, timeoutMs);
    const xml = await res.text();
    const parsed = parseFeedXml(xml);
    totalRawItems += parsed.length;

    for (const entry of parsed) {
      if (!isWithinLookback(entry.publishedAt, lookbackDays)) continue;
      const blob = `${entry.title} ${entry.summary}`;
      const matched = matchTechnologies(blob, enabledTechs);
      if (source.matchMode === 'tech_match' && matched.length === 0) continue;

      const cves = extractCves(blob);
      const sev = classifySeverity({ title: entry.title, summary: entry.summary });
      items.push({
        title: entry.title,
        summary: entry.summary || `Matched via internet search query "${source.query.trim()}".`,
        link: normalizeUrl(entry.link),
        publishedAt: entry.publishedAt || new Date().toISOString(),
        sourceId: source.id,
        sourceName: entry.sourceName ? `${source.name} (${entry.sourceName})` : source.name,
        sourceType: source.type,
        matchedTechnologies: matched,
        cves,
        isKev: false,
        ...sev
      });
    }
    return { items, rawCount: totalRawItems };
  }

  for (let i = 0; i < enabledTechs.length; i += 1) {
    const tech = enabledTechs[i];
    const q = `${tech.searchQuery || `"${tech.name}" (vulnerability OR CVE OR security)`} when:${lookbackDays}d`;
    const searchUrl = `${baseUrl}?q=${encodeURIComponent(q)}&hl=en-US&gl=US&ceid=US:en`;

    try {
      const res = await fetchWithTimeout(searchUrl, {}, timeoutMs);
      const xml = await res.text();
      const parsed = parseFeedXml(xml).slice(0, 12);
      totalRawItems += parsed.length;

      for (const entry of parsed) {
        if (!isWithinLookback(entry.publishedAt, lookbackDays)) continue;
        const blob = `${entry.title} ${entry.summary}`;
        // Ensure either the searched tech or security terms are genuinely present
        const matched = Array.from(new Set([tech.name, ...matchTechnologies(blob, enabledTechs)]));
        const cves = extractCves(blob);
        const sev = classifySeverity({ title: entry.title, summary: entry.summary });

        items.push({
          title: entry.title,
          summary: entry.summary || `Internet search result for ${tech.name}.`,
          link: normalizeUrl(entry.link),
          publishedAt: entry.publishedAt || new Date().toISOString(),
          sourceId: source.id,
          sourceName: entry.sourceName ? `Web Search (${entry.sourceName})` : source.name,
          sourceType: source.type,
          matchedTechnologies: matched,
          cves,
          isKev: false,
          ...sev
        });
      }
    } catch (err) {
      // Continue querying remaining technologies even if one query temporarily fails
      if (enabledTechs.length === 1) throw err;
    }

    if (i < enabledTechs.length - 1) {
      await sleep(250);
    }
  }

  return { items, rawCount: totalRawItems };
}

async function fetchCisaKevSource(source, technologies, settings) {
  const lookbackDays = settings.scanner.lookbackDays || 7;
  const timeoutMs = settings.scanner.requestTimeoutMs || 15000;
  const res = await fetchWithTimeout(source.url, {}, timeoutMs);
  const json = await res.json();
  const vulns = Array.isArray(json.vulnerabilities) ? json.vulnerabilities : [];
  const enabledTechs = technologies.filter((t) => t.enabled);

  const items = [];
  let recentCount = 0;

  for (const v of vulns) {
    const dateAdded = v.dateAdded ? `${v.dateAdded}T00:00:00.000Z` : '';
    if (!isWithinLookback(dateAdded, lookbackDays)) continue;
    recentCount += 1;

    const blob = `${v.cveID || ''} ${v.vendorProject || ''} ${v.product || ''} ${v.vulnerabilityName || ''} ${v.shortDescription || ''}`;
    const matched = matchTechnologies(blob, enabledTechs);
    const includeAll = settings.scanner.includeAllKev || source.matchMode === 'all_items';

    if (!includeAll && matched.length === 0) continue;

    const cves = v.cveID ? [String(v.cveID).toUpperCase()] : extractCves(blob);
    const title = `${v.cveID}: ${v.vendorProject || ''} ${v.product || ''} - ${v.vulnerabilityName || 'Known Exploited Vulnerability'}`.replace(/\s+/g, ' ').trim();
    const summaryParts = [
      v.shortDescription || '',
      v.requiredAction ? `Required Action: ${v.requiredAction}` : '',
      v.dueDate ? `Due Date: ${v.dueDate}` : ''
    ].filter(Boolean);

    items.push({
      title,
      summary: summaryParts.join(' | '),
      link: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID || '')}`,
      publishedAt: dateAdded || new Date().toISOString(),
      sourceId: source.id,
      sourceName: source.name,
      sourceType: source.type,
      matchedTechnologies: matched,
      cves,
      isKev: true,
      severity: 'CRITICAL',
      severitySource: 'CISA KEV',
      cvssScore: null
    });
  }

  return { items, rawCount: recentCount };
}

async function fetchNvdApiSource(source, technologies, settings) {
  const lookbackDays = Math.min(settings.scanner.lookbackDays || 7, 120);
  const timeoutMs = settings.scanner.requestTimeoutMs || 15000;
  const enabledTechs = technologies.filter((t) => t.enabled);
  const endDate = new Date();
  const startDate = new Date(endDate.getTime() - lookbackDays * 24 * 60 * 60 * 1000);

  const headers = {};
  if (settings.scanner.nvdApiKey) {
    headers.apiKey = settings.scanner.nvdApiKey;
  }

  const items = [];
  let totalRaw = 0;
  const maxPages = 2;
  const resultsPerPage = 200;

  for (let page = 0; page < maxPages; page += 1) {
    const startIndex = page * resultsPerPage;
    const url = new URL(source.url);
    url.searchParams.set('pubStartDate', formatNvdDate(startDate));
    url.searchParams.set('pubEndDate', formatNvdDate(endDate));
    url.searchParams.set('resultsPerPage', String(resultsPerPage));
    url.searchParams.set('startIndex', String(startIndex));

    const res = await fetchWithTimeout(url.toString(), { headers }, Math.max(timeoutMs, 20000));
    const data = await res.json();
    const list = Array.isArray(data.vulnerabilities) ? data.vulnerabilities : [];
    totalRaw += list.length;

    for (const entry of list) {
      const cve = entry && entry.cve ? entry.cve : null;
      if (!cve || !cve.id) continue;

      const enDesc =
        (Array.isArray(cve.descriptions)
          ? (cve.descriptions.find((d) => d.lang === 'en') || cve.descriptions[0])?.value
          : '') || '';
      const cpeText = extractNvdCpes(cve.configurations);
      const matchBlob = `${cve.id} ${enDesc} ${cpeText}`;
      const matched = matchTechnologies(matchBlob, enabledTechs);

      if (source.matchMode !== 'all_items' && matched.length === 0) continue;

      const cvssScore = extractNvdMetrics(cve.metrics);
      const sev = classifySeverity({ cvssScore, title: cve.id, summary: enDesc });
      const shortSummary = enDesc.length > 500 ? `${enDesc.slice(0, 497)}...` : enDesc;

      items.push({
        title: `${cve.id}${matched.length ? ` (${matched.join(', ')})` : ''} - ${shortSummary.slice(0, 90)}`,
        summary: shortSummary,
        link: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`,
        publishedAt: cve.published || new Date().toISOString(),
        sourceId: source.id,
        sourceName: source.name,
        sourceType: source.type,
        matchedTechnologies: matched,
        cves: [cve.id.toUpperCase()],
        isKev: false,
        ...sev
      });
    }

    const totalResults = Number(data.totalResults || 0);
    if (startIndex + list.length >= totalResults || list.length === 0) {
      break;
    }
    await sleep(settings.scanner.nvdApiKey ? 300 : 1200);
  }

  return { items, rawCount: totalRaw };
}

async function fetchRssSource(source, technologies, settings) {
  const lookbackDays = settings.scanner.lookbackDays || 7;
  const timeoutMs = settings.scanner.requestTimeoutMs || 15000;
  const enabledTechs = technologies.filter((t) => t.enabled);

  const res = await fetchWithTimeout(source.url, {}, timeoutMs);
  const xml = await res.text();
  const parsed = parseFeedXml(xml);

  const items = [];
  for (const entry of parsed) {
    if (!isWithinLookback(entry.publishedAt, lookbackDays)) continue;
    const blob = `${entry.title} ${entry.summary}`;
    const matched = matchTechnologies(blob, enabledTechs);
    if (source.matchMode !== 'all_items' && matched.length === 0) continue;

    const cves = extractCves(blob);
    const sev = classifySeverity({ title: entry.title, summary: entry.summary });
    items.push({
      title: entry.title,
      summary: entry.summary,
      link: normalizeUrl(entry.link),
      publishedAt: entry.publishedAt || new Date().toISOString(),
      sourceId: source.id,
      sourceName: source.name,
      sourceType: source.type,
      matchedTechnologies: matched,
      cves,
      isKev: false,
      ...sev
    });
  }

  return { items, rawCount: parsed.length };
}

async function fetchWebpageSource(source, technologies, settings) {
  const timeoutMs = settings.scanner.requestTimeoutMs || 15000;
  const enabledTechs = technologies.filter((t) => t.enabled);

  const res = await fetchWithTimeout(source.url, {}, timeoutMs);
  const html = await res.text();

  const anchorRegex = /<a\b[^>]*href\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*>([\s\S]*?)<\/a>/gi;
  const seenUrls = new Set();
  const items = [];
  let rawLinks = 0;
  let match;

  while ((match = anchorRegex.exec(html)) !== null) {
    const rawHref = (match[1] || match[2] || '').trim();
    const linkText = stripHtml(match[3] || '');
    if (!rawHref || !linkText || linkText.length < 8) continue;
    if (/^(javascript:|mailto:|#)/i.test(rawHref)) continue;

    let resolved;
    try {
      resolved = new URL(rawHref, source.url).toString();
    } catch {
      continue;
    }
    if (!/^https?:\/\//i.test(resolved)) continue;
    const normalized = normalizeUrl(resolved);
    if (seenUrls.has(normalized)) continue;
    seenUrls.add(normalized);
    rawLinks += 1;

    const blob = `${linkText} ${normalized}`;
    const matched = matchTechnologies(blob, enabledTechs);
    const isSecurityRelevant =
      /\b(cve-\d{4}-|vulnerability|advisory|security|bulletin|exploit|zero-day|patch|hotfix|critical)\b/i.test(
        blob
      );

    if (!isSecurityRelevant && matched.length === 0) continue;
    if (source.matchMode !== 'all_items' && matched.length === 0) continue;

    const cves = extractCves(blob);
    const sev = classifySeverity({ title: linkText, summary: normalized });
    items.push({
      title: linkText.slice(0, 220),
      summary: `Found on monitored advisory page: ${source.url}`,
      link: normalized,
      publishedAt: new Date().toISOString(),
      sourceId: source.id,
      sourceName: source.name,
      sourceType: source.type,
      matchedTechnologies: matched,
      cves,
      isKev: false,
      ...sev
    });
  }

  return { items: items.slice(0, 50), rawCount: rawLinks };
}

async function fetchFromSource(source, technologies, settings) {
  switch (source.type) {
    case 'internet_search':
      return fetchInternetSearchSource(source, technologies, settings);
    case 'cisa_kev':
      return fetchCisaKevSource(source, technologies, settings);
    case 'nvd_api':
      return fetchNvdApiSource(source, technologies, settings);
    case 'webpage':
      return fetchWebpageSource(source, technologies, settings);
    case 'rss':
    default:
      return fetchRssSource(source, technologies, settings);
  }
}

function mergeIntoFindings(db, candidates) {
  const newFindings = [];
  let updatedCount = 0;
  const now = new Date().toISOString();

  for (const cand of candidates) {
    const candLink = normalizeUrl(cand.link);
    const primaryCve = Array.isArray(cand.cves) && cand.cves.length === 1 ? cand.cves[0] : null;

    const existing = db.findings.find((f) => {
      if (candLink && f.link && normalizeUrl(f.link) === candLink) return true;
      if (primaryCve && Array.isArray(f.cves) && f.cves.includes(primaryCve)) return true;
      if (
        cand.title &&
        f.title &&
        cand.title.trim().toLowerCase() === f.title.trim().toLowerCase()
      ) {
        return true;
      }
      return false;
    });

    if (existing) {
      let changed = false;
      const mergedTechs = Array.from(
        new Set([...(existing.matchedTechnologies || []), ...(cand.matchedTechnologies || [])])
      );
      if (mergedTechs.length !== (existing.matchedTechnologies || []).length) {
        existing.matchedTechnologies = mergedTechs;
        changed = true;
      }

      const mergedCves = Array.from(new Set([...(existing.cves || []), ...(cand.cves || [])]));
      if (mergedCves.length !== (existing.cves || []).length) {
        existing.cves = mergedCves;
        changed = true;
      }

      if (cand.sourceName && cand.sourceName !== existing.sourceName) {
        const also = new Set(existing.alsoSeenIn || []);
        if (!also.has(cand.sourceName)) {
          also.add(cand.sourceName);
          existing.alsoSeenIn = Array.from(also);
          changed = true;
        }
      }

      if (cand.isKev && !existing.isKev) {
        existing.isKev = true;
        changed = true;
      }

      if (cand.cvssScore !== null && cand.cvssScore !== undefined) {
        if (existing.cvssScore === null || cand.cvssScore > existing.cvssScore) {
          existing.cvssScore = cand.cvssScore;
          changed = true;
        }
      }

      const currentRank = SEVERITY_RANK[existing.severity] || 1;
      const incomingRank = SEVERITY_RANK[cand.severity] || 1;
      if (incomingRank > currentRank) {
        existing.severity = cand.severity;
        existing.severitySource = cand.severitySource;
        changed = true;
      }

      if (changed) {
        existing.lastSeenAt = now;
        updatedCount += 1;
      }
      continue;
    }

    const record = {
      id: createId('vuln'),
      status: 'new',
      discoveredAt: now,
      lastSeenAt: now,
      publishedAt: cand.publishedAt || now,
      title: cand.title,
      summary: cand.summary || '',
      link: candLink,
      sourceId: cand.sourceId,
      sourceName: cand.sourceName,
      sourceType: cand.sourceType,
      matchedTechnologies: cand.matchedTechnologies || [],
      cves: cand.cves || [],
      severity: cand.severity || 'MEDIUM',
      severitySource: cand.severitySource || 'Estimated',
      cvssScore: cand.cvssScore ?? null,
      isKev: Boolean(cand.isKev),
      alsoSeenIn: [],
      notes: ''
    };

    db.findings.unshift(record);
    newFindings.push(record);
  }

  // Keep the database tidy: cap stored findings at 2000 most recent items
  if (db.findings.length > 2000) {
    db.findings = db.findings.slice(0, 2000);
  }

  return { newFindings, updatedCount };
}

/**
 * Run a full vulnerability scan across all enabled sources.
 */
async function runScan({ trigger = 'manual', onComplete } = {}) {
  if (scanState.running) {
    return { alreadyRunning: true, state: getScanState() };
  }

  const db = readDb();
  const enabledSources = db.sources.filter((s) => s.enabled);

  scanState.running = true;
  scanState.startedAt = new Date().toISOString();
  scanState.trigger = trigger;
  scanState.currentSource = '';
  scanState.completedSources = 0;
  scanState.totalSources = enabledSources.length;
  scanState.newFindingsCount = 0;
  scanState.updatedFindingsCount = 0;
  scanState.sourceResults = [];

  const startedMs = Date.now();
  const allNewFindings = [];
  let totalUpdated = 0;

  try {
    for (const source of enabledSources) {
      scanState.currentSource = source.name;
      const sourceStart = Date.now();
      const resultEntry = {
        sourceId: source.id,
        sourceName: source.name,
        status: 'ok',
        rawCount: 0,
        matchedCount: 0,
        newCount: 0,
        error: '',
        durationMs: 0
      };

      try {
        const latestDb = readDb();
        const { items, rawCount } = await fetchFromSource(
          source,
          latestDb.technologies,
          latestDb.settings
        );
        const { newFindings, updatedCount } = mergeIntoFindings(latestDb, items);

        const targetSource = latestDb.sources.find((s) => s.id === source.id);
        if (targetSource) {
          targetSource.lastCheckedAt = new Date().toISOString();
          targetSource.lastStatus = 'ok';
          targetSource.lastError = '';
          targetSource.lastItemCount = rawCount;
          targetSource.lastMatchedCount = items.length;
        }
        writeDb(latestDb);

        allNewFindings.push(...newFindings);
        totalUpdated += updatedCount;
        scanState.newFindingsCount = allNewFindings.length;
        scanState.updatedFindingsCount = totalUpdated;

        resultEntry.rawCount = rawCount;
        resultEntry.matchedCount = items.length;
        resultEntry.newCount = newFindings.length;
      } catch (err) {
        const latestDb = readDb();
        const targetSource = latestDb.sources.find((s) => s.id === source.id);
        const errMsg = err && err.name === 'AbortError'
          ? 'Request timed out'
          : (err && err.message) || 'Unknown fetch error';

        if (targetSource) {
          targetSource.lastCheckedAt = new Date().toISOString();
          targetSource.lastStatus = 'error';
          targetSource.lastError = errMsg;
        }
        writeDb(latestDb);

        resultEntry.status = 'error';
        resultEntry.error = errMsg;
      }

      resultEntry.durationMs = Date.now() - sourceStart;
      scanState.sourceResults.push(resultEntry);
      scanState.completedSources += 1;
    }

    let emailResult = { skipped: true, reason: 'Not triggered' };
    if (typeof onComplete === 'function') {
      try {
        emailResult = await onComplete(allNewFindings);
      } catch (err) {
        emailResult = { sent: false, error: err.message || 'Email notification error' };
      }
    }

    const latestDb = readDb();
    const logEntry = {
      id: createId('scan'),
      trigger,
      startedAt: scanState.startedAt,
      finishedAt: new Date().toISOString(),
      durationMs: Date.now() - startedMs,
      sourcesChecked: enabledSources.length,
      newFindingsCount: allNewFindings.length,
      updatedFindingsCount: totalUpdated,
      emailStatus: emailResult,
      sourceResults: scanState.sourceResults
    };
    latestDb.scanLogs.unshift(logEntry);
    if (latestDb.scanLogs.length > 100) {
      latestDb.scanLogs = latestDb.scanLogs.slice(0, 100);
    }
    writeDb(latestDb);

    return {
      alreadyRunning: false,
      log: logEntry,
      newFindings: allNewFindings
    };
  } finally {
    scanState.running = false;
    scanState.currentSource = '';
  }
}

/**
 * Test a single source without modifying stored findings.
 */
async function testSource(sourceId) {
  const db = readDb();
  const source = db.sources.find((s) => s.id === sourceId);
  if (!source) {
    throw new Error('Source not found');
  }

  const startedMs = Date.now();
  const { items, rawCount } = await fetchFromSource(source, db.technologies, db.settings);
  source.lastCheckedAt = new Date().toISOString();
  source.lastStatus = 'ok';
  source.lastError = '';
  source.lastItemCount = rawCount;
  source.lastMatchedCount = items.length;
  writeDb(db);

  return {
    sourceName: source.name,
    durationMs: Date.now() - startedMs,
    rawCount,
    matchedCount: items.length,
    samples: items.slice(0, 8)
  };
}

module.exports = {
  SEVERITY_RANK,
  extractCves,
  matchTechnologies,
  classifySeverity,
  runScan,
  testSource,
  getScanState
};

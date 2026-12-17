'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');

function createId(prefix = 'id') {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
}

function buildDefaultSearchQuery(name, keywords) {
  const terms = [name, ...(keywords || [])]
    .map((t) => String(t).trim())
    .filter(Boolean);
  const unique = Array.from(new Set(terms)).slice(0, 3);
  const quoted = unique.map((t) => (t.includes(' ') ? `"${t}"` : t)).join(' OR ');
  const subject = unique.length > 1 ? `(${quoted})` : quoted;
  return `${subject} (vulnerability OR CVE OR security OR exploit)`;
}

function createDefaultData() {
  const now = new Date().toISOString();

  const technologies = [
    {
      id: 'tech-mura',
      name: 'Mura CMS',
      category: 'Web / CMS',
      keywords: ['mura cms', 'masa cms', 'muracms', 'mura'],
      searchQuery: '("Mura CMS" OR "Masa CMS") (vulnerability OR CVE OR security OR exploit)',
      enabled: true,
      notes: 'Also monitors Masa CMS fork advisories',
      createdAt: now
    },
    {
      id: 'tech-windows-server',
      name: 'Windows Server',
      category: 'Operating System',
      keywords: ['windows server', 'microsoft windows server', 'windows iis', 'active directory'],
      searchQuery: '"Windows Server" (vulnerability OR CVE OR zero-day OR "security update")',
      enabled: true,
      notes: 'Patch Tuesday & out-of-band Windows Server CVEs',
      createdAt: now
    },
    {
      id: 'tech-aspnet',
      name: 'ASP.NET',
      category: 'Framework',
      keywords: ['asp.net', 'aspnet', '.net core', '.net framework', 'microsoft .net'],
      searchQuery: '("ASP.NET" OR ".NET Framework" OR ".NET Core") (vulnerability OR CVE OR security)',
      enabled: true,
      notes: 'Covers ASP.NET, .NET Core, and .NET Framework',
      createdAt: now
    },
    {
      id: 'tech-onbase',
      name: 'Hyland OnBase',
      category: 'Enterprise App',
      keywords: ['onbase', 'hyland onbase', 'hyland software'],
      searchQuery: '("Hyland OnBase" OR "OnBase") (vulnerability OR CVE OR "security advisory")',
      enabled: true,
      notes: 'Hyland OnBase enterprise content management',
      createdAt: now
    },
    {
      id: 'tech-lucee',
      name: 'Lucee',
      category: 'App Server',
      keywords: ['lucee', 'lucee server', 'cfml'],
      searchQuery: '"Lucee" (vulnerability OR CVE OR security OR exploit)',
      enabled: true,
      notes: 'Lucee CFML engine & admin interface advisories',
      createdAt: now
    },
    {
      id: 'tech-redhat',
      name: 'Red Hat (RHEL)',
      category: 'Operating System',
      keywords: ['red hat', 'rhel', 'red hat enterprise linux', 'rhsa-'],
      searchQuery: '("Red Hat" OR "RHEL") (vulnerability OR CVE OR "security advisory")',
      enabled: true,
      notes: 'Red Hat Enterprise Linux security advisories',
      createdAt: now
    },
    {
      id: 'tech-coldfusion',
      name: 'Adobe ColdFusion',
      category: 'App Server',
      keywords: ['coldfusion', 'adobe coldfusion'],
      searchQuery: '"ColdFusion" (vulnerability OR CVE OR zero-day OR security)',
      enabled: true,
      notes: 'Adobe ColdFusion APSB security bulletins',
      createdAt: now
    },
    {
      id: 'tech-netscaler',
      name: 'Citrix NetScaler',
      category: 'Network / Security',
      keywords: ['netscaler', 'citrix adc', 'citrix gateway', 'citrix netscaler'],
      searchQuery: '("NetScaler" OR "Citrix ADC") (vulnerability OR CVE OR zero-day OR exploit)',
      enabled: true,
      notes: 'Citrix NetScaler ADC & Gateway appliances',
      createdAt: now
    },
    {
      id: 'tech-sqlserver',
      name: 'Microsoft SQL Server',
      category: 'Database',
      keywords: ['sql server', 'mssql', 'microsoft sql server'],
      searchQuery: '"SQL Server" (vulnerability OR CVE OR "security update")',
      enabled: true,
      notes: 'Microsoft SQL Server engine and drivers',
      createdAt: now
    },
    {
      id: 'tech-iboss',
      name: 'iboss',
      category: 'Network / Security',
      keywords: ['iboss', 'iboss cloud', 'iboss zero trust'],
      searchQuery: '"iboss" (vulnerability OR CVE OR security OR advisory)',
      enabled: true,
      notes: 'iboss cloud / Zero Trust SASE platform',
      createdAt: now
    }
  ];

  const sources = [
    {
      id: 'src-internet-search',
      name: 'Internet Security News Search (Auto per Tech)',
      type: 'internet_search',
      url: 'https://news.google.com/rss/search',
      query: '',
      matchMode: 'tech_match',
      enabled: true,
      builtIn: true,
      description: 'Searches live internet security news for every enabled technology in your stack (great for early zero-day reports and niche enterprise software).',
      lastCheckedAt: null,
      lastStatus: 'never',
      lastError: '',
      lastItemCount: 0,
      lastMatchedCount: 0
    },
    {
      id: 'src-cisa-kev',
      name: 'CISA Known Exploited Vulnerabilities (KEV)',
      type: 'cisa_kev',
      url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      query: '',
      matchMode: 'tech_match',
      enabled: true,
      builtIn: true,
      description: 'Official CISA catalog of vulnerabilities actively being exploited in the wild.',
      lastCheckedAt: null,
      lastStatus: 'never',
      lastError: '',
      lastItemCount: 0,
      lastMatchedCount: 0
    },
    {
      id: 'src-nvd',
      name: 'NIST NVD Recent CVEs (API v2)',
      type: 'nvd_api',
      url: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
      query: '',
      matchMode: 'tech_match',
      enabled: true,
      builtIn: true,
      description: 'Official National Vulnerability Database (NVD) CVE records published in the lookback window.',
      lastCheckedAt: null,
      lastStatus: 'never',
      lastError: '',
      lastItemCount: 0,
      lastMatchedCount: 0
    },
    {
      id: 'src-cisa-advisories',
      name: 'CISA Cybersecurity Advisories',
      type: 'rss',
      url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml',
      query: '',
      matchMode: 'tech_match',
      enabled: true,
      builtIn: true,
      description: 'CISA ICS and enterprise cybersecurity alerts and advisories.',
      lastCheckedAt: null,
      lastStatus: 'never',
      lastError: '',
      lastItemCount: 0,
      lastMatchedCount: 0
    },
    {
      id: 'src-msrc',
      name: 'Microsoft MSRC Security Updates',
      type: 'rss',
      url: 'https://api.msrc.microsoft.com/update-guide/rss',
      query: '',
      matchMode: 'tech_match',
      enabled: true,
      builtIn: true,
      description: 'Microsoft Security Response Center advisories for Windows Server, ASP.NET, and SQL Server.',
      lastCheckedAt: null,
      lastStatus: 'never',
      lastError: '',
      lastItemCount: 0,
      lastMatchedCount: 0
    },
    {
      id: 'src-bleeping',
      name: 'BleepingComputer Security News',
      type: 'rss',
      url: 'https://www.bleepingcomputer.com/feed/',
      query: '',
      matchMode: 'tech_match',
      enabled: true,
      builtIn: true,
      description: 'Breaking cybersecurity news, zero-day exploits, and patch warnings.',
      lastCheckedAt: null,
      lastStatus: 'never',
      lastError: '',
      lastItemCount: 0,
      lastMatchedCount: 0
    },
    {
      id: 'src-thn',
      name: 'The Hacker News',
      type: 'rss',
      url: 'https://feeds.feedburner.com/TheHackersNews',
      query: '',
      matchMode: 'tech_match',
      enabled: true,
      builtIn: true,
      description: 'Daily vulnerability disclosures and enterprise security alerts.',
      lastCheckedAt: null,
      lastStatus: 'never',
      lastError: '',
      lastItemCount: 0,
      lastMatchedCount: 0
    },
    {
      id: 'src-zdi',
      name: 'Zero Day Initiative Advisories',
      type: 'rss',
      url: 'https://www.zerodayinitiative.com/rss/published/',
      query: '',
      matchMode: 'tech_match',
      enabled: true,
      builtIn: true,
      description: 'Trend Micro Zero Day Initiative newly published vulnerability advisories.',
      lastCheckedAt: null,
      lastStatus: 'never',
      lastError: '',
      lastItemCount: 0,
      lastMatchedCount: 0
    }
  ];

  const settings = {
    schedule: {
      enabled: true,
      time: '08:00',
      weekdaysOnly: false,
      lastScheduledRunDate: null
    },
    scanner: {
      lookbackDays: 7,
      includeAllKev: false,
      nvdApiKey: '',
      requestTimeoutMs: 15000
    },
    email: {
      enabled: false,
      host: '',
      port: 587,
      security: 'starttls',
      username: '',
      password: '',
      fromName: 'VulnWatch Alerts',
      fromEmail: '',
      recipients: '',
      minSeverity: 'MEDIUM',
      sendWhenEmpty: false,
      dashboardUrl: 'http://localhost:3456'
    }
  };

  return {
    version: 1,
    technologies,
    sources,
    findings: [],
    scanLogs: [],
    settings
  };
}

function ensureStoreShape(data) {
  const defaults = createDefaultData();
  const safe = data && typeof data === 'object' ? data : {};
  return {
    version: safe.version || 1,
    technologies: Array.isArray(safe.technologies) ? safe.technologies : defaults.technologies,
    sources: Array.isArray(safe.sources) ? safe.sources : defaults.sources,
    findings: Array.isArray(safe.findings) ? safe.findings : [],
    scanLogs: Array.isArray(safe.scanLogs) ? safe.scanLogs : [],
    settings: {
      schedule: { ...defaults.settings.schedule, ...(safe.settings && safe.settings.schedule) },
      scanner: { ...defaults.settings.scanner, ...(safe.settings && safe.settings.scanner) },
      email: { ...defaults.settings.email, ...(safe.settings && safe.settings.email) }
    }
  };
}

let cachedDb = null;

function readDb() {
  if (cachedDb) return cachedDb;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DB_PATH)) {
    cachedDb = createDefaultData();
    writeDb(cachedDb);
    return cachedDb;
  }
  try {
    const raw = fs.readFileSync(DB_PATH, 'utf8');
    cachedDb = ensureStoreShape(JSON.parse(raw));
  } catch (err) {
    const backupPath = `${DB_PATH}.corrupt-${Date.now()}.bak`;
    try {
      fs.copyFileSync(DB_PATH, backupPath);
    } catch {
      // ignore backup error
    }
    cachedDb = createDefaultData();
    writeDb(cachedDb);
  }
  return cachedDb;
}

function writeDb(db) {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const normalized = ensureStoreShape(db);
  cachedDb = normalized;
  const payload = JSON.stringify(normalized, null, 2);
  const tmpPath = `${DB_PATH}.tmp`;
  fs.writeFileSync(tmpPath, payload, 'utf8');
  try {
    fs.renameSync(tmpPath, DB_PATH);
  } catch {
    // Fallback for Windows file-locking edge cases
    fs.writeFileSync(DB_PATH, payload, 'utf8');
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
  }
  return cachedDb;
}

function getMaskedSettings() {
  const db = readDb();
  const { settings } = db;
  return {
    schedule: { ...settings.schedule },
    scanner: {
      ...settings.scanner,
      nvdApiKey: '',
      hasNvdApiKey: Boolean(settings.scanner.nvdApiKey)
    },
    email: {
      ...settings.email,
      password: '',
      hasPassword: Boolean(settings.email.password || process.env.SMTP_PASSWORD)
    }
  };
}

function updateSettings(patch) {
  const db = readDb();
  if (patch.schedule && typeof patch.schedule === 'object') {
    const nextSchedule = { ...db.settings.schedule };
    if (typeof patch.schedule.enabled === 'boolean') nextSchedule.enabled = patch.schedule.enabled;
    if (typeof patch.schedule.time === 'string' && /^\d{2}:\d{2}$/.test(patch.schedule.time)) {
      nextSchedule.time = patch.schedule.time;
    }
    if (typeof patch.schedule.weekdaysOnly === 'boolean') {
      nextSchedule.weekdaysOnly = patch.schedule.weekdaysOnly;
    }
    if (patch.schedule.lastScheduledRunDate !== undefined) {
      nextSchedule.lastScheduledRunDate = patch.schedule.lastScheduledRunDate;
    }
    db.settings.schedule = nextSchedule;
  }

  if (patch.scanner && typeof patch.scanner === 'object') {
    const nextScanner = { ...db.settings.scanner };
    if (patch.scanner.lookbackDays !== undefined) {
      const days = Number(patch.scanner.lookbackDays);
      if (!Number.isNaN(days) && days >= 1 && days <= 90) {
        nextScanner.lookbackDays = Math.round(days);
      }
    }
    if (typeof patch.scanner.includeAllKev === 'boolean') {
      nextScanner.includeAllKev = patch.scanner.includeAllKev;
    }
    if (typeof patch.scanner.nvdApiKey === 'string' && patch.scanner.nvdApiKey.trim() !== '') {
      nextScanner.nvdApiKey = patch.scanner.nvdApiKey.trim();
    } else if (patch.scanner.clearNvdApiKey === true) {
      nextScanner.nvdApiKey = '';
    }
    if (patch.scanner.requestTimeoutMs !== undefined) {
      const ms = Number(patch.scanner.requestTimeoutMs);
      if (!Number.isNaN(ms) && ms >= 3000 && ms <= 60000) {
        nextScanner.requestTimeoutMs = Math.round(ms);
      }
    }
    db.settings.scanner = nextScanner;
  }

  if (patch.email && typeof patch.email === 'object') {
    const nextEmail = { ...db.settings.email };
    if (typeof patch.email.enabled === 'boolean') nextEmail.enabled = patch.email.enabled;
    if (typeof patch.email.host === 'string') nextEmail.host = patch.email.host.trim();
    if (patch.email.port !== undefined) {
      const p = Number(patch.email.port);
      if (!Number.isNaN(p) && p >= 1 && p <= 65535) nextEmail.port = Math.round(p);
    }
    if (['starttls', 'tls', 'none'].includes(patch.email.security)) {
      nextEmail.security = patch.email.security;
    }
    if (typeof patch.email.username === 'string') nextEmail.username = patch.email.username.trim();
    if (typeof patch.email.password === 'string' && patch.email.password !== '') {
      nextEmail.password = patch.email.password;
    } else if (patch.email.clearPassword === true) {
      nextEmail.password = '';
    }
    if (typeof patch.email.fromName === 'string') nextEmail.fromName = patch.email.fromName.trim();
    if (typeof patch.email.fromEmail === 'string') nextEmail.fromEmail = patch.email.fromEmail.trim();
    if (typeof patch.email.recipients === 'string') nextEmail.recipients = patch.email.recipients.trim();
    if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(patch.email.minSeverity)) {
      nextEmail.minSeverity = patch.email.minSeverity;
    }
    if (typeof patch.email.sendWhenEmpty === 'boolean') nextEmail.sendWhenEmpty = patch.email.sendWhenEmpty;
    if (typeof patch.email.dashboardUrl === 'string') nextEmail.dashboardUrl = patch.email.dashboardUrl.trim();
    db.settings.email = nextEmail;
  }

  writeDb(db);
  return getMaskedSettings();
}

function addTechnology(input) {
  const db = readDb();
  const name = String(input.name || '').trim();
  if (!name) throw new Error('Technology name is required');

  const existing = db.technologies.find((t) => t.name.toLowerCase() === name.toLowerCase());
  if (existing) {
    throw new Error(`Technology "${name}" is already in your watchlist`);
  }

  let keywords = Array.isArray(input.keywords)
    ? input.keywords
    : String(input.keywords || '')
        .split(',')
        .map((k) => k.trim())
        .filter(Boolean);

  if (keywords.length === 0) {
    keywords = [name.toLowerCase()];
  } else if (!keywords.some((k) => k.toLowerCase() === name.toLowerCase())) {
    keywords.unshift(name.toLowerCase());
  }

  const tech = {
    id: createId('tech'),
    name,
    category: String(input.category || 'Software / Service').trim() || 'Software / Service',
    keywords: Array.from(new Set(keywords.map((k) => k.toLowerCase()))),
    searchQuery: String(input.searchQuery || '').trim() || buildDefaultSearchQuery(name, keywords),
    enabled: input.enabled !== false,
    notes: String(input.notes || '').trim(),
    createdAt: new Date().toISOString()
  };

  db.technologies.push(tech);
  writeDb(db);
  return tech;
}

function bulkAddTechnologies(rawNames, defaultCategory = 'Software / Service') {
  const db = readDb();
  const entries = String(rawNames || '')
    .split(/[\r\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const added = [];
  const skipped = [];

  for (const rawName of entries) {
    const exists = db.technologies.some((t) => t.name.toLowerCase() === rawName.toLowerCase());
    if (exists) {
      skipped.push(rawName);
      continue;
    }
    const keywords = [rawName.toLowerCase()];
    const tech = {
      id: createId('tech'),
      name: rawName,
      category: defaultCategory,
      keywords,
      searchQuery: buildDefaultSearchQuery(rawName, keywords),
      enabled: true,
      notes: '',
      createdAt: new Date().toISOString()
    };
    db.technologies.push(tech);
    added.push(tech);
  }

  if (added.length > 0) {
    writeDb(db);
  }
  return { added, skipped };
}

function updateTechnology(id, patch) {
  const db = readDb();
  const tech = db.technologies.find((t) => t.id === id);
  if (!tech) return null;

  if (typeof patch.name === 'string' && patch.name.trim()) {
    tech.name = patch.name.trim();
  }
  if (typeof patch.category === 'string') {
    tech.category = patch.category.trim() || 'Software / Service';
  }
  if (patch.keywords !== undefined) {
    const kws = Array.isArray(patch.keywords)
      ? patch.keywords
      : String(patch.keywords)
          .split(',')
          .map((k) => k.trim().toLowerCase())
          .filter(Boolean);
    tech.keywords = kws.length > 0 ? Array.from(new Set(kws)) : [tech.name.toLowerCase()];
  }
  if (typeof patch.searchQuery === 'string') {
    tech.searchQuery = patch.searchQuery.trim() || buildDefaultSearchQuery(tech.name, tech.keywords);
  }
  if (typeof patch.enabled === 'boolean') {
    tech.enabled = patch.enabled;
  }
  if (typeof patch.notes === 'string') {
    tech.notes = patch.notes.trim();
  }

  writeDb(db);
  return tech;
}

function deleteTechnology(id) {
  const db = readDb();
  const before = db.technologies.length;
  db.technologies = db.technologies.filter((t) => t.id !== id);
  if (db.technologies.length === before) return false;
  writeDb(db);
  return true;
}

function addSource(input) {
  const db = readDb();
  const name = String(input.name || '').trim();
  const type = String(input.type || 'rss').trim();
  const validTypes = ['rss', 'internet_search', 'webpage', 'cisa_kev', 'nvd_api'];
  if (!name) throw new Error('Source name is required');
  if (!validTypes.includes(type)) throw new Error('Invalid source type');

  let url = String(input.url || '').trim();
  const query = String(input.query || '').trim();

  if (type === 'internet_search') {
    if (!url) url = 'https://news.google.com/rss/search';
  } else if (type === 'cisa_kev' && !url) {
    url = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
  } else if (type === 'nvd_api' && !url) {
    url = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
  } else if (!/^https?:\/\//i.test(url)) {
    throw new Error('Source URL must start with http:// or https://');
  }

  const source = {
    id: createId('src'),
    name,
    type,
    url,
    query,
    matchMode: input.matchMode === 'all_items' ? 'all_items' : 'tech_match',
    enabled: input.enabled !== false,
    builtIn: false,
    description: String(input.description || '').trim(),
    lastCheckedAt: null,
    lastStatus: 'never',
    lastError: '',
    lastItemCount: 0,
    lastMatchedCount: 0
  };

  db.sources.push(source);
  writeDb(db);
  return source;
}

function updateSource(id, patch) {
  const db = readDb();
  const source = db.sources.find((s) => s.id === id);
  if (!source) return null;

  if (typeof patch.name === 'string' && patch.name.trim()) source.name = patch.name.trim();
  if (typeof patch.type === 'string' && ['rss', 'internet_search', 'webpage', 'cisa_kev', 'nvd_api'].includes(patch.type)) {
    source.type = patch.type;
  }
  if (typeof patch.url === 'string' && patch.url.trim()) {
    if (!/^https?:\/\//i.test(patch.url.trim())) {
      throw new Error('Source URL must start with http:// or https://');
    }
    source.url = patch.url.trim();
  }
  if (typeof patch.query === 'string') source.query = patch.query.trim();
  if (patch.matchMode === 'all_items' || patch.matchMode === 'tech_match') {
    source.matchMode = patch.matchMode;
  }
  if (typeof patch.enabled === 'boolean') source.enabled = patch.enabled;
  if (typeof patch.description === 'string') source.description = patch.description.trim();

  writeDb(db);
  return source;
}

function deleteSource(id) {
  const db = readDb();
  const before = db.sources.length;
  db.sources = db.sources.filter((s) => s.id !== id);
  if (db.sources.length === before) return false;
  writeDb(db);
  return true;
}

function updateFinding(id, patch) {
  const db = readDb();
  const finding = db.findings.find((f) => f.id === id);
  if (!finding) return null;

  if (['new', 'investigating', 'acknowledged', 'dismissed'].includes(patch.status)) {
    finding.status = patch.status;
  }
  if (typeof patch.notes === 'string') {
    finding.notes = patch.notes;
  }
  finding.updatedAt = new Date().toISOString();
  writeDb(db);
  return finding;
}

function bulkUpdateFindingsStatus(ids, status) {
  if (!['new', 'investigating', 'acknowledged', 'dismissed'].includes(status)) {
    throw new Error('Invalid status');
  }
  const db = readDb();
  const idSet = Array.isArray(ids) && ids.length > 0 ? new Set(ids) : null;
  let updated = 0;
  const now = new Date().toISOString();

  for (const f of db.findings) {
    if (idSet ? idSet.has(f.id) : f.status === 'new') {
      f.status = status;
      f.updatedAt = now;
      updated += 1;
    }
  }

  if (updated > 0) writeDb(db);
  return updated;
}

function deleteFinding(id) {
  const db = readDb();
  const before = db.findings.length;
  db.findings = db.findings.filter((f) => f.id !== id);
  if (db.findings.length === before) return false;
  writeDb(db);
  return true;
}

module.exports = {
  DB_PATH,
  createId,
  buildDefaultSearchQuery,
  readDb,
  writeDb,
  getMaskedSettings,
  updateSettings,
  addTechnology,
  bulkAddTechnologies,
  updateTechnology,
  deleteTechnology,
  addSource,
  updateSource,
  deleteSource,
  updateFinding,
  bulkUpdateFindingsStatus,
  deleteFinding
};

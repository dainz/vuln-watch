'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const {
  readDb,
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
} = require('./lib/store');
const { runScan, testSource, getScanState, SEVERITY_RANK } = require('./lib/scanner');
const { buildDigestEmail, sendMorningDigest, sendTestEmail } = require('./lib/mailer');
const { startScheduler, getNextRunInfo } = require('./lib/scheduler');

const PORT = Number(process.env.PORT || 3456);
const HOST = process.env.HOST || '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function sendJson(res, statusCode, data) {
  const payload = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(payload);
}

function readRequestBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON request body'));
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(req, res, pathname) {
  const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, relPath);
  if (!resolved.startsWith(PUBLIC_DIR)) {
    sendJson(res, 403, { error: 'Forbidden' });
    return;
  }

  fs.readFile(resolved, (err, content) => {
    if (err) {
      if (err.code === 'ENOENT') {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not Found');
        return;
      }
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Internal Server Error');
      return;
    }

    const ext = path.extname(resolved).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache'
    });
    res.end(content);
  });
}

function filterFindings(findings, searchParams) {
  const status = searchParams.get('status') || 'active';
  const severity = searchParams.get('severity') || 'all';
  const tech = searchParams.get('tech') || 'all';
  const sourceId = searchParams.get('sourceId') || 'all';
  const q = (searchParams.get('q') || '').trim().toLowerCase();

  return findings
    .filter((f) => {
      if (status === 'active') {
        if (f.status === 'acknowledged' || f.status === 'dismissed') return false;
      } else if (status !== 'all' && f.status !== status) {
        return false;
      }

      if (severity !== 'all' && f.severity !== severity) return false;
      if (tech !== 'all' && !(f.matchedTechnologies || []).includes(tech)) return false;
      if (sourceId !== 'all' && f.sourceId !== sourceId) return false;

      if (q) {
        const hay = `${f.title} ${f.summary} ${(f.cves || []).join(' ')} ${(f.matchedTechnologies || []).join(' ')} ${f.sourceName}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    })
    .sort((a, b) => {
      const timeDiff = new Date(b.discoveredAt).getTime() - new Date(a.discoveredAt).getTime();
      if (Math.abs(timeDiff) > 60 * 60 * 1000) return timeDiff;
      const sevDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
      return sevDiff !== 0 ? sevDiff : timeDiff;
    });
}

async function handleApi(req, res, urlObj) {
  const pathname = urlObj.pathname;
  const method = req.method.toUpperCase();

  // Dashboard summary
  if (method === 'GET' && pathname === '/api/dashboard') {
    const db = readDb();
    const activeFindings = db.findings.filter(
      (f) => f.status === 'new' || f.status === 'investigating'
    );
    const newCount = db.findings.filter((f) => f.status === 'new').length;
    const criticalOrKevCount = activeFindings.filter(
      (f) => f.severity === 'CRITICAL' || f.isKev
    ).length;

    return sendJson(res, 200, {
      stats: {
        newCount,
        activeCount: activeFindings.length,
        criticalOrKevCount,
        totalFindings: db.findings.length,
        enabledTechnologies: db.technologies.filter((t) => t.enabled).length,
        totalTechnologies: db.technologies.length,
        enabledSources: db.sources.filter((s) => s.enabled).length,
        totalSources: db.sources.length
      },
      scanState: getScanState(),
      lastScan: db.scanLogs[0] || null,
      scheduleInfo: getNextRunInfo(db.settings.schedule),
      emailEnabled: Boolean(db.settings.email && db.settings.email.enabled)
    });
  }

  // Findings
  if (method === 'GET' && pathname === '/api/findings') {
    const db = readDb();
    const filtered = filterFindings(db.findings, urlObj.searchParams);
    return sendJson(res, 200, { findings: filtered, total: db.findings.length });
  }

  if (method === 'POST' && pathname === '/api/findings/bulk-status') {
    const body = await readRequestBody(req);
    const updated = bulkUpdateFindingsStatus(body.ids, body.status || 'acknowledged');
    return sendJson(res, 200, { updated });
  }

  const findingMatch = pathname.match(/^\/api\/findings\/([^/]+)$/);
  if (findingMatch) {
    const id = decodeURIComponent(findingMatch[1]);
    if (method === 'PATCH') {
      const body = await readRequestBody(req);
      const updated = updateFinding(id, body);
      if (!updated) return sendJson(res, 404, { error: 'Finding not found' });
      return sendJson(res, 200, { finding: updated });
    }
    if (method === 'DELETE') {
      const ok = deleteFinding(id);
      if (!ok) return sendJson(res, 404, { error: 'Finding not found' });
      return sendJson(res, 200, { deleted: true });
    }
  }

  // Technologies
  if (method === 'GET' && pathname === '/api/technologies') {
    const db = readDb();
    return sendJson(res, 200, { technologies: db.technologies });
  }

  if (method === 'POST' && pathname === '/api/technologies') {
    const body = await readRequestBody(req);
    const tech = addTechnology(body);
    return sendJson(res, 201, { technology: tech });
  }

  if (method === 'POST' && pathname === '/api/technologies/bulk') {
    const body = await readRequestBody(req);
    const result = bulkAddTechnologies(body.names, body.category);
    return sendJson(res, 201, result);
  }

  const techMatch = pathname.match(/^\/api\/technologies\/([^/]+)$/);
  if (techMatch) {
    const id = decodeURIComponent(techMatch[1]);
    if (method === 'PUT') {
      const body = await readRequestBody(req);
      const updated = updateTechnology(id, body);
      if (!updated) return sendJson(res, 404, { error: 'Technology not found' });
      return sendJson(res, 200, { technology: updated });
    }
    if (method === 'DELETE') {
      const ok = deleteTechnology(id);
      if (!ok) return sendJson(res, 404, { error: 'Technology not found' });
      return sendJson(res, 200, { deleted: true });
    }
  }

  // Sources
  if (method === 'GET' && pathname === '/api/sources') {
    const db = readDb();
    return sendJson(res, 200, { sources: db.sources });
  }

  if (method === 'POST' && pathname === '/api/sources') {
    const body = await readRequestBody(req);
    const source = addSource(body);
    return sendJson(res, 201, { source });
  }

  const sourceTestMatch = pathname.match(/^\/api\/sources\/([^/]+)\/test$/);
  if (method === 'POST' && sourceTestMatch) {
    const id = decodeURIComponent(sourceTestMatch[1]);
    const result = await testSource(id);
    return sendJson(res, 200, result);
  }

  const sourceMatch = pathname.match(/^\/api\/sources\/([^/]+)$/);
  if (sourceMatch) {
    const id = decodeURIComponent(sourceMatch[1]);
    if (method === 'PUT') {
      const body = await readRequestBody(req);
      const updated = updateSource(id, body);
      if (!updated) return sendJson(res, 404, { error: 'Source not found' });
      return sendJson(res, 200, { source: updated });
    }
    if (method === 'DELETE') {
      const ok = deleteSource(id);
      if (!ok) return sendJson(res, 404, { error: 'Source not found' });
      return sendJson(res, 200, { deleted: true });
    }
  }

  // Scanner
  if (method === 'GET' && pathname === '/api/scan/status') {
    return sendJson(res, 200, { scanState: getScanState() });
  }

  if (method === 'GET' && pathname === '/api/scan/logs') {
    const db = readDb();
    return sendJson(res, 200, { logs: db.scanLogs });
  }

  if (method === 'POST' && pathname === '/api/scan') {
    const current = getScanState();
    if (current.running) {
      return sendJson(res, 202, { started: false, alreadyRunning: true, scanState: current });
    }

    // Start scan asynchronously so UI can poll live source-by-source progress
    runScan({
      trigger: 'manual',
      onComplete: async (newFindings) => {
        const latest = readDb();
        return sendMorningDigest(newFindings, latest.settings);
      }
    }).catch((err) => {
      console.error('[Scanner] Manual scan error:', err);
    });

    return sendJson(res, 202, { started: true, scanState: getScanState() });
  }

  // Settings
  if (method === 'GET' && pathname === '/api/settings') {
    const settings = getMaskedSettings();
    return sendJson(res, 200, {
      settings,
      scheduleInfo: getNextRunInfo(settings.schedule)
    });
  }

  if (method === 'PUT' && pathname === '/api/settings') {
    const body = await readRequestBody(req);
    const settings = updateSettings(body);
    return sendJson(res, 200, {
      settings,
      scheduleInfo: getNextRunInfo(settings.schedule)
    });
  }

  // Email preview & test
  if (method === 'POST' && pathname === '/api/email/preview') {
    const db = readDb();
    const active = db.findings
      .filter((f) => f.status === 'new' || f.status === 'investigating')
      .slice(0, 20);
    const sample = active.length > 0 ? active : db.findings.slice(0, 10);
    const preview = buildDigestEmail(sample, db.settings, { isPreview: true, isTest: false });
    return sendJson(res, 200, preview);
  }

  if (method === 'POST' && pathname === '/api/email/test') {
    const db = readDb();
    const sample = db.findings.slice(0, 5);
    const result = await sendTestEmail(sample, db.settings);
    return sendJson(res, 200, result);
  }

  return sendJson(res, 404, { error: 'API endpoint not found' });
}

const server = http.createServer(async (req, res) => {
  try {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (urlObj.pathname.startsWith('/api/')) {
      await handleApi(req, res, urlObj);
      return;
    }
    serveStatic(req, res, urlObj.pathname);
  } catch (err) {
    console.error('[HTTP] Error:', err);
    if (!res.headersSent) {
      sendJson(res, 400, { error: err.message || 'Request failed' });
    }
  }
});

server.listen(PORT, HOST, () => {
  const db = readDb();
  const nextRun = getNextRunInfo(db.settings.schedule);
  startScheduler();

  console.log('====================================================');
  console.log('  VulnWatch - Team Vulnerability Morning Monitor');
  console.log('====================================================');
  console.log(`  Web UI:     http://localhost:${PORT}`);
  console.log(`  Tech Stack: ${db.technologies.filter((t) => t.enabled).length} enabled technologies`);
  console.log(`  Sources:    ${db.sources.filter((s) => s.enabled).length} enabled sources`);
  console.log(`  Schedule:   ${nextRun.enabled ? `Daily at ${nextRun.time} (Next: ${nextRun.nextRunLabel})` : 'Paused'}`);
  console.log(`  Email Push: ${db.settings.email.enabled ? 'ENABLED' : 'OFF (built & ready in Settings)'}`);
  console.log('====================================================');
});

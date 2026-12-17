'use strict';

const { readDb, updateSettings } = require('./store');
const { runScan } = require('./scanner');
const { sendMorningDigest } = require('./mailer');

let intervalHandle = null;

function formatLocalDate(date) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function formatLocalHm(date) {
  const h = String(date.getHours()).padStart(2, '0');
  const m = String(date.getMinutes()).padStart(2, '0');
  return `${h}:${m}`;
}

function getNextRunInfo(schedule) {
  const cfg = schedule || { enabled: true, time: '08:00', weekdaysOnly: false, lastScheduledRunDate: null };
  if (!cfg.enabled) {
    return {
      enabled: false,
      time: cfg.time || '08:00',
      weekdaysOnly: Boolean(cfg.weekdaysOnly),
      nextRunIso: null,
      nextRunLabel: 'Paused'
    };
  }

  const [targetHourStr, targetMinStr] = String(cfg.time || '08:00').split(':');
  const targetHour = Number(targetHourStr) || 8;
  const targetMin = Number(targetMinStr) || 0;
  const now = new Date();
  const todayStr = formatLocalDate(now);

  for (let offset = 0; offset <= 7; offset += 1) {
    const candidate = new Date(
      now.getFullYear(),
      now.getMonth(),
      now.getDate() + offset,
      targetHour,
      targetMin,
      0,
      0
    );
    const dayOfWeek = candidate.getDay();
    if (cfg.weekdaysOnly && (dayOfWeek === 0 || dayOfWeek === 6)) {
      continue;
    }
    const candidateDateStr = formatLocalDate(candidate);
    if (offset === 0 && (candidate.getTime() <= now.getTime() || cfg.lastScheduledRunDate === todayStr)) {
      continue;
    }
    if (candidateDateStr === cfg.lastScheduledRunDate) {
      continue;
    }

    const label = candidate.toLocaleString('en-US', {
      weekday: 'short',
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit'
    });
    return {
      enabled: true,
      time: cfg.time || '08:00',
      weekdaysOnly: Boolean(cfg.weekdaysOnly),
      nextRunIso: candidate.toISOString(),
      nextRunLabel: label
    };
  }

  return {
    enabled: true,
    time: cfg.time || '08:00',
    weekdaysOnly: Boolean(cfg.weekdaysOnly),
    nextRunIso: null,
    nextRunLabel: `Daily at ${cfg.time || '08:00'}`
  };
}

async function checkScheduleTick() {
  const db = readDb();
  const schedule = db.settings.schedule || {};
  if (!schedule.enabled) return;

  const now = new Date();
  const dayOfWeek = now.getDay();
  if (schedule.weekdaysOnly && (dayOfWeek === 0 || dayOfWeek === 6)) {
    return;
  }

  const todayStr = formatLocalDate(now);
  if (schedule.lastScheduledRunDate === todayStr) {
    return;
  }

  const targetTime = schedule.time || '08:00';
  const currentHm = formatLocalHm(now);
  if (currentHm < targetTime) {
    return;
  }

  // Mark today's scheduled run immediately so concurrent ticks cannot trigger twice
  updateSettings({
    schedule: {
      lastScheduledRunDate: todayStr
    }
  });

  console.log(`[Scheduler] Running scheduled ${targetTime} daily vulnerability scan (${todayStr})...`);
  try {
    const result = await runScan({
      trigger: 'scheduled',
      onComplete: async (newFindings) => {
        const latest = readDb();
        return sendMorningDigest(newFindings, latest.settings);
      }
    });
    if (result && result.log) {
      console.log(
        `[Scheduler] Scan finished: ${result.log.newFindingsCount} new finding(s), email=${JSON.stringify(
          result.log.emailStatus
        )}`
      );
    }
  } catch (err) {
    console.error('[Scheduler] Scheduled scan error:', err.message);
  }
}

function startScheduler() {
  if (intervalHandle) return;
  intervalHandle = setInterval(() => {
    checkScheduleTick().catch((err) => {
      console.error('[Scheduler] Tick failed:', err);
    });
  }, 30 * 1000);
  if (typeof intervalHandle.unref === 'function') {
    intervalHandle.unref();
  }
}

function stopScheduler() {
  if (intervalHandle) {
    clearInterval(intervalHandle);
    intervalHandle = null;
  }
}

module.exports = {
  startScheduler,
  stopScheduler,
  getNextRunInfo,
  checkScheduleTick
};

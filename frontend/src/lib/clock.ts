/**
 * Single source of truth for GDPR Article 33 72-hour countdown calculations.
 * Ensures consistent, deterministic clock display across Dashboard, Incidents List,
 * Incident Header, and Compliance assessment views.
 */

export function normalizeUtcTimestamp(timeStr?: string): string | null {
  if (!timeStr) return null;
  // If string already has a UTC indicator (Z) or timezone offset (+XX:XX or -XX:XX), keep it
  if (timeStr.endsWith('Z') || timeStr.includes('+') || (timeStr.length > 10 && timeStr.lastIndexOf('-') > 10)) {
    return timeStr;
  }
  // Otherwise, explicitly append Z to enforce UTC parsing in browser
  return `${timeStr}Z`;
}

export function formatIncidentClock(awarenessTime?: string, status?: string): string {
  // If incident is closed, the statutory GDPR countdown is permanently STOPPED
  if (status === 'CLOSED') {
    return 'STOPPED (CLOSED)';
  }

  if (!awarenessTime) {
    return '72h 00m';
  }

  const normalized = normalizeUtcTimestamp(awarenessTime);
  if (!normalized) return '72h 00m';

  const awarenessMs = new Date(normalized).getTime();
  if (isNaN(awarenessMs)) return '72h 00m';

  const deadlineMs = awarenessMs + 72 * 3600 * 1000;
  const nowMs = Date.now();
  const diffMs = deadlineMs - nowMs;

  if (diffMs <= 0) {
    return '0h 00m (EXPIRED)';
  }

  const totalMinutes = Math.round(diffMs / 60000);
  const h = Math.floor(totalMinutes / 60);
  const m = totalMinutes % 60;
  return `${h}h ${m.toString().padStart(2, '0')}m`;
}

export function getClockStatusText(status?: string, awarenessTime?: string): string {
  if (status === 'CLOSED') {
    return 'CONCLUDED';
  }
  if (!awarenessTime) return 'ACTION REQUIRED';

  const normalized = normalizeUtcTimestamp(awarenessTime);
  if (!normalized) return 'ACTION REQUIRED';

  const awarenessMs = new Date(normalized).getTime();
  const deadlineMs = awarenessMs + 72 * 3600 * 1000;
  const diffMs = deadlineMs - Date.now();

  if (diffMs <= 0) return 'DEADLINE PASSED';
  if (diffMs <= 24 * 3600 * 1000) return 'DEADLINE APPROACHING';
  return 'ACTION REQUIRED';
}

export function getClockBadgeClass(status?: string, awarenessTime?: string): string {
  if (status === 'CLOSED') {
    return 'bg-emerald-950/40 text-emerald-300 border-emerald-500/30';
  }

  const clockText = formatIncidentClock(awarenessTime, status);
  if (clockText.includes('EXPIRED')) {
    return 'bg-red-950/80 text-red-300 border-red-500/50 animate-pulse';
  }

  const stat = getClockStatusText(status, awarenessTime);
  if (stat === 'DEADLINE APPROACHING') {
    return 'bg-amber-950/80 text-amber-300 border-amber-500/50 animate-pulse';
  }

  return 'bg-amber-950/60 text-amber-300 border-amber-500/40';
}

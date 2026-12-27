/**
 * Client-side validation mirroring every constraint in http-monitor.yaml.
 */

const USERNAME_PATTERN = /^[a-zA-Z0-9_]+$/;
const DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;
const INTEGER_PATTERN = /^-?\d+$/;

export function validateUsername(value) {
  const raw = typeof value === 'string' ? value.trim() : '';
  if (!raw) return 'Username is required.';
  if (raw.length < 3 || raw.length > 32) {
    return 'Username must be between 3 and 32 characters.';
  }
  if (!USERNAME_PATTERN.test(raw)) {
    return 'Username may only contain letters, numbers, and underscores (_).';
  }
  return null;
}

export function validatePassword(value) {
  const raw = typeof value === 'string' ? value : '';
  if (!raw) return 'Password is required.';
  if (raw.length < 8 || raw.length > 64) {
    return 'Password must be between 8 and 64 characters.';
  }
  return null;
}

export function validateEndpointUrl(value) {
  const raw = typeof value === 'string' ? value.trim() : '';
  if (!raw) return 'Endpoint URL is required.';
  if (raw.length > 2048) return 'URL cannot exceed 2048 characters.';
  if (!/^https?:\/\//.test(raw)) {
    return 'URL must start with http:// or https://.';
  }
  try {
    const parsed = new URL(raw);
    if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname) {
      return 'Please enter a valid HTTP or HTTPS URL.';
    }
    return null;
  } catch {
    return 'Please enter a valid HTTP or HTTPS URL.';
  }
}

export function validateIntervalSeconds(rawValue) {
  const str = String(rawValue ?? '').trim();
  if (!str) return { error: 'Interval is required.' };
  if (!INTEGER_PATTERN.test(str)) return { error: 'Interval must be a whole number.' };
  const num = Number(str);
  if (!Number.isInteger(num) || num < 30 || num > 300) {
    return { error: 'Interval must be an integer between 30 and 300 seconds.' };
  }
  return { value: num, error: null };
}

export function validateFailureThreshold(rawValue) {
  const str = String(rawValue ?? '').trim();
  if (!str) return { error: 'Failure threshold is required.' };
  if (!INTEGER_PATTERN.test(str)) return { error: 'Threshold must be a whole number.' };
  const num = Number(str);
  if (!Number.isInteger(num) || num < 0 || num > 100) {
    return { error: 'Threshold must be an integer between 0 and 100.' };
  }
  return { value: num, error: null };
}

export function validateUtcDate(value) {
  const str = typeof value === 'string' ? value.trim() : '';
  const match = DATE_PATTERN.exec(str);
  if (!match) return 'Date must follow the YYYY-MM-DD format.';
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const dateObj = new Date(Date.UTC(year, month - 1, day));
  const valid =
    dateObj.getUTCFullYear() === year &&
    dateObj.getUTCMonth() === month - 1 &&
    dateObj.getUTCDate() === day;
  return valid ? null : 'Please choose a valid calendar date.';
}

/**
 * Verifies a dynamic URL string is safe to use in an <a href> element.
 */
export function isSafeHttpHref(rawUrl) {
  if (typeof rawUrl !== 'string') return false;
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

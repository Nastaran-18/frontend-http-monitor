/**
 * Server configuration module for HTTP Monitor Dashboard.
 * Keeps the API base URL configurable so the same frontend works seamlessly
 * with the built-in mock server (/api/mock), Prism (http://localhost:4010),
 * or the Go backend (http://localhost:8080).
 */

const STORAGE_KEY = 'http_monitor_api_base_url';

export const DEFAULT_BASE_URL = '/api/mock';

export const SERVER_PRESETS = [
  { label: 'Built-in Mock', url: '/api/mock' },
  { label: 'Prism :4010', url: 'http://localhost:4010' },
  { label: 'Go Backend :8080', url: 'http://localhost:8080' },
];

/**
 * Normalizes and validates an API base URL.
 * Accepts either a relative path starting with "/" (not "//") or an http(s) URL.
 */
export function normalizeBaseUrl(rawValue) {
  if (typeof rawValue !== 'string') return { valid: false, error: 'Please enter a server URL.' };
  const trimmed = rawValue.trim().replace(/\/+$/, '');
  if (!trimmed) return { valid: false, error: 'Server URL cannot be empty.' };

  if (trimmed.startsWith('/')) {
    if (trimmed.startsWith('//')) {
      return { valid: false, error: 'Relative server paths must start with a single "/".' };
    }
    return { valid: true, value: trimmed };
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, error: 'Server URL must start with http:// or https://.' };
    }
    if (!parsed.hostname) {
      return { valid: false, error: 'Please provide a valid hostname.' };
    }
    return { valid: true, value: trimmed };
  } catch {
    return { valid: false, error: 'Enter a valid URL (e.g. /api/mock or http://localhost:4010).' };
  }
}

export function loadBaseUrl() {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (!saved) return DEFAULT_BASE_URL;
    const check = normalizeBaseUrl(saved);
    return check.valid ? check.value : DEFAULT_BASE_URL;
  } catch {
    return DEFAULT_BASE_URL;
  }
}

export function saveBaseUrl(url) {
  const check = normalizeBaseUrl(url);
  if (!check.valid) return check;
  try {
    window.localStorage.setItem(STORAGE_KEY, check.value);
  } catch {
    // Ignore storage errors in restricted browsing contexts.
  }
  return check;
}

/**
 * HTTP Monitor Dashboard — Pure Vanilla JavaScript Application Controller.
 *
 * Security discipline: All API-returned strings (URLs, usernames, error
 * messages, timestamps) are rendered exclusively via textContent / DOM nodes,
 * never interpolated into innerHTML.
 */

import {
  clearAccessToken,
  createURL,
  getDailyStatistics,
  listAlerts,
  listURLs,
  loginUser,
  onRequestObserved,
  onUnauthorized,
  registerUser,
  setAccessToken,
  updateURL,
} from './api.js';
import { loadBaseUrl, normalizeBaseUrl, saveBaseUrl } from './config.js';
import {
  isSafeHttpHref,
  validateEndpointUrl,
  validateFailureThreshold,
  validateIntervalSeconds,
  validatePassword,
  validateUsername,
  validateUtcDate,
} from './validation.js';

// ---------------------------------------------------------------------------
// Application State
// ---------------------------------------------------------------------------

const URL_QUOTA_MAX = 20;

const state = {
  baseUrl: loadBaseUrl(),
  username: null,
  activeView: 'endpoints',
  urls: [],
  urlsLoaded: false,
  statusFilter: 'all',
  searchQuery: '',
  selectedStatsUrlId: null,
  selectedStatsDate: getUtcDateKey(0),
  selectedAlertsUrlId: null,
  editingUrlRecord: null,
  lastRequest: null,
};

// ---------------------------------------------------------------------------
// DOM Helpers
// ---------------------------------------------------------------------------

function $(id) {
  return document.getElementById(id);
}

function getUtcDateKey(offsetDays = 0) {
  const date = new Date();
  date.setUTCDate(date.getUTCDate() + offsetDays);
  return date.toISOString().slice(0, 10);
}

function formatUtcTimestamp(isoString) {
  if (!isoString) return null;
  const parsed = Date.parse(isoString);
  if (Number.isNaN(parsed)) return isoString;
  const d = new Date(parsed);
  return `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

function setBanner(el, message, variant = 'neutral') {
  if (!el) return;
  if (!message) {
    el.hidden = true;
    el.textContent = '';
    el.className = 'notice';
    return;
  }
  el.textContent = message;
  el.className = `notice notice-${variant}`;
  el.hidden = false;
}

function setFieldError(el, message) {
  if (!el) return;
  if (!message) {
    el.hidden = true;
    el.textContent = '';
  } else {
    el.hidden = false;
    el.textContent = message;
  }
}

function showToast(message, variant = 'neutral') {
  const region = $('toast-region');
  if (!region) return;
  const item = document.createElement('div');
  item.className = `toast-item toast-${variant}`;
  item.setAttribute('role', 'status');
  item.textContent = message;
  region.appendChild(item);

  window.setTimeout(() => {
    item.remove();
  }, 4000);
}

function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

// ---------------------------------------------------------------------------
// Server Configuration UI
// ---------------------------------------------------------------------------

function syncServerUi() {
  const label = $('auth-server-label');
  const authInput = $('auth-server-input');
  const dashInput = $('dash-server-input');
  const sidebarHint = $('sidebar-server-hint');

  if (label) label.textContent = state.baseUrl;
  if (authInput) authInput.value = state.baseUrl;
  if (dashInput) dashInput.value = state.baseUrl;
  if (sidebarHint) sidebarHint.textContent = state.baseUrl;

  document.querySelectorAll('.preset-btn').forEach((btn) => {
    const presetUrl = btn.getAttribute('data-preset-url');
    btn.classList.toggle('active', presetUrl === state.baseUrl);
  });
}

function applyServerBaseUrl(rawUrl, { forceLogout = false } = {}) {
  const check = normalizeBaseUrl(rawUrl);
  if (!check.valid) return check;

  const changed = check.value !== state.baseUrl;
  saveBaseUrl(check.value);
  state.baseUrl = check.value;
  syncServerUi();

  if (forceLogout && changed && state.username) {
    performLogout(`Switched server to ${check.value}. Please sign in.`, 'neutral');
  } else if (changed) {
    showToast(`API server set to ${check.value}`, 'success');
  }

  return check;
}

function renderLastRequest() {
  const info = state.lastRequest;
  $('last-req-method').textContent = info ? info.method : '—';
  $('last-req-url').textContent = info ? info.url : '—';
  $('last-req-status').textContent = info ? info.status : '—';
  $('last-req-time').textContent = info ? formatUtcTimestamp(info.timestamp) : '—';
}

// ---------------------------------------------------------------------------
// Authentication View & Session Lifecycle
// ---------------------------------------------------------------------------

function switchAuthTab(mode) {
  const isLogin = mode === 'login';
  $('tab-login').classList.toggle('active', isLogin);
  $('tab-login').setAttribute('aria-selected', String(isLogin));
  $('tab-register').classList.toggle('active', !isLogin);
  $('tab-register').setAttribute('aria-selected', String(!isLogin));
  $('panel-login').hidden = !isLogin;
  $('panel-register').hidden = isLogin;

  setFieldError($('login-username-error'), null);
  setFieldError($('login-password-error'), null);
  setFieldError($('register-username-error'), null);
  setFieldError($('register-password-error'), null);
}

function showAuthView(noticeMessage = '', noticeVariant = 'neutral') {
  $('auth-view').hidden = false;
  $('dashboard-view').hidden = true;
  closeAllModals();
  closeMobileSidebar();
  syncServerUi();
  setBanner($('auth-banner'), noticeMessage, noticeVariant);
}

function showDashboardView() {
  $('auth-view').hidden = true;
  $('dashboard-view').hidden = false;
  $('sidebar-username').textContent = state.username || '—';
  setBanner($('dashboard-banner'), null);
  syncServerUi();
  switchDashboardView('endpoints');
  fetchAndRenderUrls();
}

function performLogout(message = '', variant = 'neutral') {
  clearAccessToken();
  state.username = null;
  state.urls = [];
  state.urlsLoaded = false;
  state.selectedStatsUrlId = null;
  state.selectedAlertsUrlId = null;
  state.editingUrlRecord = null;
  state.searchQuery = '';
  state.statusFilter = 'all';
  $('url-search-input').value = '';
  updateFilterButtons();
  switchAuthTab('login');
  showAuthView(message, variant);
}

async function handleLoginSubmit(event) {
  event.preventDefault();
  setBanner($('auth-banner'), null);

  const username = $('login-username').value.trim();
  const password = $('login-password').value;

  const uErr = validateUsername(username);
  const pErr = validatePassword(password);
  setFieldError($('login-username-error'), uErr);
  setFieldError($('login-password-error'), pErr);
  if (uErr || pErr) return;

  const btn = $('login-submit');
  btn.disabled = true;
  btn.textContent = 'Signing in...';

  try {
    const result = await loginUser(state.baseUrl, { username, password });
    if (!result || typeof result.access_token !== 'string' || !result.access_token) {
      setBanner($('auth-banner'), 'Server did not return a valid access token.', 'error');
      return;
    }
    setAccessToken(result.access_token);
    state.username = username;
    $('login-password').value = '';
    showDashboardView();
  } catch (err) {
    setBanner($('auth-banner'), err.message || 'Unable to sign in.', 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Sign In';
  }
}

async function handleRegisterSubmit(event) {
  event.preventDefault();
  setBanner($('auth-banner'), null);

  const username = $('register-username').value.trim();
  const password = $('register-password').value;

  const uErr = validateUsername(username);
  const pErr = validatePassword(password);
  setFieldError($('register-username-error'), uErr);
  setFieldError($('register-password-error'), pErr);
  if (uErr || pErr) return;

  const btn = $('register-submit');
  btn.disabled = true;
  btn.textContent = 'Creating account...';

  try {
    const user = await registerUser(state.baseUrl, { username, password });
    const createdName = user && user.username ? user.username : username;
    const createdId = user && user.id ? ` (ID #${user.id})` : '';
    $('register-password').value = '';
    $('login-username').value = createdName;
    switchAuthTab('login');
    setBanner(
      $('auth-banner'),
      `Account "${createdName}"${createdId} registered successfully. Sign in to continue.`,
      'success'
    );
  } catch (err) {
    setBanner($('auth-banner'), err.message || 'Registration failed.', 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Create Account';
  }
}

// ---------------------------------------------------------------------------
// Dashboard Navigation & Mobile Sidebar
// ---------------------------------------------------------------------------

const VIEW_TITLES = {
  endpoints: 'Endpoints',
  statistics: 'Daily Statistics',
  alerts: 'Alerts',
  server: 'Server Config',
};

function openMobileSidebar() {
  $('app-sidebar').classList.add('open');
  $('sidebar-backdrop').hidden = false;
}

function closeMobileSidebar() {
  $('app-sidebar').classList.remove('open');
  $('sidebar-backdrop').hidden = true;
}

function switchDashboardView(viewName) {
  if (!VIEW_TITLES[viewName]) return;
  state.activeView = viewName;
  $('page-title').textContent = VIEW_TITLES[viewName];

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-view') === viewName);
  });

  ['endpoints', 'statistics', 'alerts', 'server'].forEach((key) => {
    $(`view-${key}`).hidden = key !== viewName;
  });

  // Contextual topbar action buttons
  $('topbar-refresh-btn').hidden = viewName === 'server';
  $('topbar-add-btn').hidden = viewName === 'server';

  closeMobileSidebar();

  if (viewName === 'statistics') {
    populateUrlSelects();
    if (state.urls.length > 0) {
      $('stats-no-urls').hidden = true;
      $('stats-content').hidden = false;
      loadStatisticsView();
    } else {
      $('stats-no-urls').hidden = false;
      $('stats-content').hidden = true;
    }
  } else if (viewName === 'alerts') {
    populateUrlSelects();
    if (state.urls.length > 0) {
      $('alerts-no-urls').hidden = true;
      $('alerts-content').hidden = false;
      loadAlertsView();
    } else {
      $('alerts-no-urls').hidden = false;
      $('alerts-content').hidden = true;
    }
  } else if (viewName === 'server') {
    syncServerUi();
    renderLastRequest();
  }
}

// ---------------------------------------------------------------------------
// Endpoints View (GET /urls)
// ---------------------------------------------------------------------------

function updateFilterButtons() {
  document.querySelectorAll('.filter-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-filter') === state.statusFilter);
  });
}

function updateSummaryAndQuota() {
  const total = state.urls.length;
  let up = 0;
  let down = 0;
  let pending = 0;

  for (const item of state.urls) {
    if (item.status === 'up') up++;
    else if (item.status === 'down') down++;
    else pending++;
  }

  $('kpi-total').textContent = String(total);
  $('kpi-up').textContent = String(up);
  $('kpi-down').textContent = String(down);
  $('kpi-pending').textContent = String(pending);

  $('sidebar-quota-text').textContent = `${total} / ${URL_QUOTA_MAX}`;
  const pct = Math.min(100, Math.round((total / URL_QUOTA_MAX) * 100));
  const fill = $('sidebar-quota-fill');
  fill.style.width = `${pct}%`;
  fill.classList.toggle('near-limit', total >= 16 && total < URL_QUOTA_MAX);
  fill.classList.toggle('at-limit', total >= URL_QUOTA_MAX);
}

function buildStatusIndicator(status) {
  const wrapper = createEl('span', 'status-indicator');
  const marker = createEl('span', 'status-marker');
  marker.setAttribute('aria-hidden', 'true');

  if (status === 'up') {
    wrapper.classList.add('status-up');
    wrapper.append(marker, document.createTextNode('Up'));
  } else if (status === 'down') {
    wrapper.classList.add('status-down');
    wrapper.append(marker, document.createTextNode('Down'));
  } else {
    wrapper.classList.add('status-pending');
    wrapper.append(marker, document.createTextNode('Pending'));
  }
  return wrapper;
}

function renderUrlsTable() {
  const tbody = $('urls-table-body');
  tbody.replaceChildren();

  updateSummaryAndQuota();

  const totalCount = state.urls.length;
  if (totalCount === 0) {
    $('urls-empty-state').hidden = false;
    $('urls-filter-empty').hidden = true;
    return;
  }

  $('urls-empty-state').hidden = true;

  const query = state.searchQuery.trim().toLowerCase();
  const filtered = state.urls.filter((item) => {
    if (state.statusFilter !== 'all' && item.status !== state.statusFilter) return false;
    if (!query) return true;
    return (
      String(item.url).toLowerCase().includes(query) ||
      String(item.id).includes(query)
    );
  });

  if (filtered.length === 0) {
    $('urls-filter-empty').hidden = false;
    return;
  }

  $('urls-filter-empty').hidden = true;

  const fragment = document.createDocumentFragment();

  for (const item of filtered) {
    const tr = document.createElement('tr');

    // ID
    tr.appendChild(createEl('td', 'mono-num', String(item.id)));

    // URL (safely validated href, textContent only)
    const urlTd = document.createElement('td');
    if (isSafeHttpHref(item.url)) {
      const link = createEl('a', 'url-link', item.url);
      link.href = item.url;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      urlTd.appendChild(link);
    } else {
      urlTd.appendChild(createEl('span', 'mono-meta', String(item.url)));
    }
    tr.appendChild(urlTd);

    // Status
    const statusTd = document.createElement('td');
    statusTd.appendChild(buildStatusIndicator(item.status));
    tr.appendChild(statusTd);

    // Interval
    tr.appendChild(createEl('td', 'num-col mono-num', `${item.interval_seconds}s`));

    // Threshold
    tr.appendChild(createEl('td', 'num-col mono-num', String(item.failure_threshold)));

    // Last HTTP status code
    const codeTd = createEl('td', 'num-col mono-num');
    if (item.last_status_code === null || item.last_status_code === undefined) {
      codeTd.appendChild(createEl('span', 'not-checked-text', 'Not checked yet'));
    } else {
      const codeNum = Number(item.last_status_code);
      const cls = codeNum >= 200 && codeNum < 400 ? 'code-ok' : 'code-err';
      codeTd.appendChild(createEl('span', cls, String(codeNum)));
    }
    tr.appendChild(codeTd);

    // Last checked timestamp
    const checkedTd = document.createElement('td');
    if (!item.last_checked_at) {
      checkedTd.appendChild(createEl('span', 'not-checked-text', 'Not checked yet'));
    } else {
      checkedTd.appendChild(createEl('span', 'mono-meta', formatUtcTimestamp(item.last_checked_at)));
    }
    tr.appendChild(checkedTd);

    // Consecutive failures
    const failTd = createEl(
      'td',
      'num-col mono-num',
      String(item.consecutive_failures)
    );
    if (Number(item.consecutive_failures) > 0 && Number(item.consecutive_failures) >= Number(item.failure_threshold)) {
      failTd.classList.add('text-down');
    }
    tr.appendChild(failTd);

    // Row actions
    const actionsTd = createEl('td', 'actions-col');
    const group = createEl('div', 'actions-group');

    const editBtn = createEl('button', 'table-action-btn', 'Edit');
    editBtn.type = 'button';
    editBtn.addEventListener('click', () => openEditModal(item));

    const statsBtn = createEl('button', 'table-action-btn', 'Stats');
    statsBtn.type = 'button';
    statsBtn.addEventListener('click', () => {
      state.selectedStatsUrlId = item.id;
      switchDashboardView('statistics');
    });

    const alertsBtn = createEl('button', 'table-action-btn', 'Alerts');
    alertsBtn.type = 'button';
    alertsBtn.addEventListener('click', () => {
      state.selectedAlertsUrlId = item.id;
      switchDashboardView('alerts');
    });

    group.append(editBtn, statsBtn, alertsBtn);
    actionsTd.appendChild(group);
    tr.appendChild(actionsTd);

    fragment.appendChild(tr);
  }

  tbody.appendChild(fragment);
}

async function fetchAndRenderUrls({ silent = false } = {}) {
  const tbody = $('urls-table-body');
  if (!silent) {
    tbody.replaceChildren();
    $('urls-loading-state').hidden = false;
    $('urls-error-state').hidden = true;
    $('urls-empty-state').hidden = true;
    $('urls-filter-empty').hidden = true;
  }

  try {
    const data = await listURLs(state.baseUrl);
    state.urls = Array.isArray(data) ? data : [];
    state.urlsLoaded = true;

    // Ensure selected IDs still exist
    if (state.urls.length > 0) {
      if (!state.urls.some((u) => u.id === state.selectedStatsUrlId)) {
        state.selectedStatsUrlId = state.urls[0].id;
      }
      if (!state.urls.some((u) => u.id === state.selectedAlertsUrlId)) {
        state.selectedAlertsUrlId = state.urls[0].id;
      }
    } else {
      state.selectedStatsUrlId = null;
      state.selectedAlertsUrlId = null;
    }

    $('urls-loading-state').hidden = true;
    $('urls-error-state').hidden = true;
    renderUrlsTable();
    populateUrlSelects();
  } catch (err) {
    $('urls-loading-state').hidden = true;
    if (err.status === 401) return; // Handled by unauthorized interceptor
    $('urls-error-text').textContent = err.message || 'Could not load endpoints.';
    $('urls-error-state').hidden = false;
  }
}

function populateUrlSelects() {
  const statsSelect = $('stats-url-select');
  const alertsSelect = $('alerts-url-select');

  const buildOptions = (selectEl, selectedId) => {
    selectEl.replaceChildren();
    for (const item of state.urls) {
      const opt = document.createElement('option');
      opt.value = String(item.id);
      opt.textContent = `#${item.id} — ${item.url}`;
      if (item.id === selectedId) opt.selected = true;
      selectEl.appendChild(opt);
    }
  };

  buildOptions(statsSelect, state.selectedStatsUrlId);
  buildOptions(alertsSelect, state.selectedAlertsUrlId);
  $('stats-date-input').value = state.selectedStatsDate;
}

// ---------------------------------------------------------------------------
// Daily Statistics View (GET /urls/{id}/statistics?date=YYYY-MM-DD)
// ---------------------------------------------------------------------------

async function loadStatisticsView() {
  setFieldError($('stats-form-error'), null);

  if (state.urls.length === 0) {
    $('stats-no-urls').hidden = false;
    $('stats-content').hidden = true;
    return;
  }

  $('stats-no-urls').hidden = true;
  $('stats-content').hidden = false;

  const urlId = Number($('stats-url-select').value || state.selectedStatsUrlId);
  const dateStr = $('stats-date-input').value || state.selectedStatsDate;

  const dateErr = validateUtcDate(dateStr);
  if (dateErr) {
    setFieldError($('stats-form-error'), dateErr);
    return;
  }

  state.selectedStatsUrlId = urlId;
  state.selectedStatsDate = dateStr;

  $('stats-loading').hidden = false;
  $('stats-error').hidden = true;
  $('stats-data').hidden = true;

  try {
    const stats = await getDailyStatistics(state.baseUrl, urlId, dateStr);
    const total = Number(stats.total_checks || 0);
    const success = Number(stats.successful_checks || 0);
    const failed = Number(stats.failed_checks || 0);

    const matchedUrl = state.urls.find((u) => u.id === urlId);
    $('stats-meta-url').textContent = matchedUrl ? matchedUrl.url : `Endpoint #${urlId}`;
    $('stats-meta-date').textContent = stats.date || dateStr;

    $('stats-total').textContent = String(total);
    $('stats-success').textContent = String(success);
    $('stats-failed').textContent = String(failed);

    const successPct = total > 0 ? (success / total) * 100 : 0;
    const failedPct = total > 0 ? (failed / total) * 100 : 0;
    $('stats-success-pct').textContent = total > 0 ? `${successPct.toFixed(1)}%` : '0.0%';
    $('stats-failed-pct').textContent = total > 0 ? `${failedPct.toFixed(1)}%` : '0.0%';

    if (total === 0) {
      $('stats-zero-state').hidden = false;
      $('stats-chart-visuals').hidden = true;
    } else {
      $('stats-zero-state').hidden = true;
      $('stats-chart-visuals').hidden = false;

      // Horizontal stacked proportional bar (pure CSS widths)
      $('bar-stacked-success').style.width = `${successPct}%`;
      $('bar-stacked-failed').style.width = `${failedPct}%`;
      $('stats-stacked-label').setAttribute(
        'aria-label',
        `${success} successful (${successPct.toFixed(1)}%) and ${failed} failed (${failedPct.toFixed(1)}%) out of ${total} checks`
      );
      $('caption-success').textContent = `${success} successful (${successPct.toFixed(1)}%)`;
      $('caption-failed').textContent = `${failed} failed (${failedPct.toFixed(1)}%)`;

      // Side-by-side vertical comparison bars relative to max(success, failed)
      const peak = Math.max(success, failed, 1);
      $('vbar-success-val').textContent = String(success);
      $('vbar-failed-val').textContent = String(failed);
      $('vbar-success-fill').style.height = `${Math.round((success / peak) * 100)}%`;
      $('vbar-failed-fill').style.height = `${Math.round((failed / peak) * 100)}%`;
    }

    $('stats-loading').hidden = true;
    $('stats-data').hidden = false;
  } catch (err) {
    $('stats-loading').hidden = true;
    if (err.status === 401) return;
    $('stats-error-text').textContent = err.message || 'Could not load daily statistics.';
    $('stats-error').hidden = false;
  }
}

// ---------------------------------------------------------------------------
// Alerts View (GET /urls/{id}/alerts)
// ---------------------------------------------------------------------------

async function loadAlertsView() {
  if (state.urls.length === 0) {
    $('alerts-no-urls').hidden = false;
    $('alerts-content').hidden = true;
    return;
  }

  $('alerts-no-urls').hidden = true;
  $('alerts-content').hidden = false;

  const urlId = Number($('alerts-url-select').value || state.selectedAlertsUrlId);
  state.selectedAlertsUrlId = urlId;

  const tbody = $('alerts-table-body');
  tbody.replaceChildren();
  $('alerts-loading').hidden = false;
  $('alerts-error').hidden = true;
  $('alerts-empty').hidden = true;

  try {
    const alerts = await listAlerts(state.baseUrl, urlId);
    const list = Array.isArray(alerts) ? alerts : [];
    $('alerts-loading').hidden = true;

    if (list.length === 0) {
      $('alerts-empty').hidden = false;
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const alert of list) {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', 'mono-num', `#${alert.id}`));
      tr.appendChild(createEl('td', 'mono-meta', formatUtcTimestamp(alert.created_at) || '—'));
      tr.appendChild(createEl('td', 'num-col mono-num text-down', String(alert.failure_count)));
      tr.appendChild(createEl('td', 'num-col mono-num', String(alert.failure_threshold)));
      tr.appendChild(
        createEl(
          'td',
          '',
          `${alert.failure_count} consecutive failures exceeded threshold of ${alert.failure_threshold}`
        )
      );
      fragment.appendChild(tr);
    }
    tbody.appendChild(fragment);
  } catch (err) {
    $('alerts-loading').hidden = true;
    if (err.status === 401) return;
    $('alerts-error-text').textContent = err.message || 'Could not load alerts.';
    $('alerts-error').hidden = false;
  }
}

// ---------------------------------------------------------------------------
// Modals: Add URL (POST /urls) & Edit Settings (PATCH /urls/{id})
// ---------------------------------------------------------------------------

function openModal(modalId) {
  const modal = $(modalId);
  if (!modal) return;
  modal.hidden = false;
  const firstInput = modal.querySelector('input:not([readonly])');
  if (firstInput) firstInput.focus();
}

function closeModal(modalId) {
  const modal = $(modalId);
  if (modal) modal.hidden = true;
}

function closeAllModals() {
  closeModal('modal-add-url');
  closeModal('modal-edit-url');
}

function openAddModal() {
  setBanner($('add-url-banner'), null);
  setFieldError($('add-url-error'), null);
  setFieldError($('add-interval-error'), null);
  setFieldError($('add-threshold-error'), null);
  $('add-url-input').value = '';
  $('add-interval-input').value = '60';
  $('add-threshold-input').value = '3';
  openModal('modal-add-url');
}

async function handleAddUrlSubmit(event) {
  event.preventDefault();
  setBanner($('add-url-banner'), null);

  const url = $('add-url-input').value.trim();
  const urlErr = validateEndpointUrl(url);
  const intervalRes = validateIntervalSeconds($('add-interval-input').value);
  const thresholdRes = validateFailureThreshold($('add-threshold-input').value);

  setFieldError($('add-url-error'), urlErr);
  setFieldError($('add-interval-error'), intervalRes.error);
  setFieldError($('add-threshold-error'), thresholdRes.error);

  if (urlErr || intervalRes.error || thresholdRes.error) return;

  const btn = $('add-url-submit');
  btn.disabled = true;
  btn.textContent = 'Registering...';

  try {
    const created = await createURL(state.baseUrl, {
      url,
      interval_seconds: intervalRes.value,
      failure_threshold: thresholdRes.value,
    });
    closeModal('modal-add-url');
    const summary = `Registered #${created.id}: ${created.url} (status: ${created.status}, interval: ${created.interval_seconds}s, threshold: ${created.failure_threshold}).`;
    setBanner($('dashboard-banner'), summary, 'success');
    showToast(`Endpoint #${created.id} registered`, 'success');
    await fetchAndRenderUrls({ silent: true });
    if (state.activeView === 'statistics') loadStatisticsView();
    if (state.activeView === 'alerts') loadAlertsView();
  } catch (err) {
    if (err.status === 401) return;
    setBanner($('add-url-banner'), err.message || 'Could not register URL.', 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Register URL';
  }
}

function openEditModal(record) {
  state.editingUrlRecord = record;
  setBanner($('edit-url-banner'), null);
  setFieldError($('edit-interval-error'), null);
  setFieldError($('edit-threshold-error'), null);
  $('edit-url-readonly').value = record.url;
  $('edit-interval-input').value = String(record.interval_seconds);
  $('edit-threshold-input').value = String(record.failure_threshold);
  openModal('modal-edit-url');
}

async function handleEditUrlSubmit(event) {
  event.preventDefault();
  if (!state.editingUrlRecord) return;
  setBanner($('edit-url-banner'), null);

  const intervalRes = validateIntervalSeconds($('edit-interval-input').value);
  const thresholdRes = validateFailureThreshold($('edit-threshold-input').value);

  setFieldError($('edit-interval-error'), intervalRes.error);
  setFieldError($('edit-threshold-error'), thresholdRes.error);

  if (intervalRes.error || thresholdRes.error) return;

  // Send only changed fields when possible; otherwise send both (satisfies minProperties: 1)
  const patchBody = {};
  if (intervalRes.value !== state.editingUrlRecord.interval_seconds) {
    patchBody.interval_seconds = intervalRes.value;
  }
  if (thresholdRes.value !== state.editingUrlRecord.failure_threshold) {
    patchBody.failure_threshold = thresholdRes.value;
  }
  if (Object.keys(patchBody).length === 0) {
    patchBody.interval_seconds = intervalRes.value;
    patchBody.failure_threshold = thresholdRes.value;
  }

  const btn = $('edit-url-submit');
  btn.disabled = true;
  btn.textContent = 'Saving...';

  try {
    const updated = await updateURL(state.baseUrl, state.editingUrlRecord.id, patchBody);
    closeModal('modal-edit-url');
    const summary = `Updated #${updated.id}: interval ${updated.interval_seconds}s, failure threshold ${updated.failure_threshold}.`;
    setBanner($('dashboard-banner'), summary, 'success');
    showToast(`Settings saved for #${updated.id}`, 'success');
    await fetchAndRenderUrls({ silent: true });
  } catch (err) {
    if (err.status === 401) return;
    setBanner($('edit-url-banner'), err.message || 'Could not update monitoring settings.', 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Save Changes';
  }
}

// ---------------------------------------------------------------------------
// Event Wiring & Bootstrapping
// ---------------------------------------------------------------------------

function bindEvents() {
  // Unauthorized interceptor (401 -> clear token & redirect to login)
  onUnauthorized((message) => {
    performLogout(message, 'warning');
  });

  // Track last HTTP request for the Server Config panel
  onRequestObserved((info) => {
    state.lastRequest = info;
    renderLastRequest();
  });

  // Auth tabs
  $('tab-login').addEventListener('click', () => switchAuthTab('login'));
  $('tab-register').addEventListener('click', () => switchAuthTab('register'));

  // Auth forms
  $('panel-login').addEventListener('submit', handleLoginSubmit);
  $('panel-register').addEventListener('submit', handleRegisterSubmit);

  // Sample credentials filler (for convenient mock testing)
  $('fill-demo-btn').addEventListener('click', () => {
    switchAuthTab('login');
    $('login-username').value = 'demo_user';
    $('login-password').value = 'example-password';
    setFieldError($('login-username-error'), null);
    setFieldError($('login-password-error'), null);
    setBanner($('auth-banner'), 'Filled sample account credentials from http-monitor.yaml.', 'neutral');
  });

  // Server preset buttons (both Auth view and Dashboard Server Config view)
  document.querySelectorAll('.preset-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = btn.getAttribute('data-preset-url');
      if (!preset) return;
      const inDashboard = !$('dashboard-view').hidden;
      applyServerBaseUrl(preset, { forceLogout: inDashboard });
      setFieldError($('auth-server-error'), null);
      setFieldError($('dash-server-error'), null);
    });
  });

  // Auth custom server URL form
  $('auth-server-form').addEventListener('submit', (event) => {
    event.preventDefault();
    const res = applyServerBaseUrl($('auth-server-input').value, { forceLogout: false });
    setFieldError($('auth-server-error'), res.valid ? null : res.error);
  });

  // Dashboard custom server URL form
  $('dash-server-form').addEventListener('submit', (event) => {
    event.preventDefault();
    const res = applyServerBaseUrl($('dash-server-input').value, { forceLogout: true });
    setFieldError($('dash-server-error'), res.valid ? null : res.error);
  });

  // Sidebar navigation
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-view');
      if (target) switchDashboardView(target);
    });
  });

  // Mobile sidebar toggles
  $('sidebar-open-btn').addEventListener('click', openMobileSidebar);
  $('sidebar-close-btn').addEventListener('click', closeMobileSidebar);
  $('sidebar-backdrop').addEventListener('click', closeMobileSidebar);

  // Logout
  $('logout-btn').addEventListener('click', () => {
    performLogout('You have signed out.', 'neutral');
  });

  // Topbar actions
  $('topbar-refresh-btn').addEventListener('click', () => {
    setBanner($('dashboard-banner'), null);
    if (state.activeView === 'endpoints') fetchAndRenderUrls();
    else if (state.activeView === 'statistics') loadStatisticsView();
    else if (state.activeView === 'alerts') loadAlertsView();
  });

  $('topbar-add-btn').addEventListener('click', openAddModal);
  $('empty-add-btn').addEventListener('click', openAddModal);
  $('urls-retry-btn').addEventListener('click', () => fetchAndRenderUrls());

  document.querySelectorAll('[data-open-add]').forEach((btn) => {
    btn.addEventListener('click', openAddModal);
  });

  // Search & status filters
  $('url-search-input').addEventListener('input', (event) => {
    state.searchQuery = event.target.value;
    renderUrlsTable();
  });

  document.querySelectorAll('.filter-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.statusFilter = btn.getAttribute('data-filter') || 'all';
      updateFilterButtons();
      renderUrlsTable();
    });
  });

  $('clear-filter-btn').addEventListener('click', () => {
    state.statusFilter = 'all';
    state.searchQuery = '';
    $('url-search-input').value = '';
    updateFilterButtons();
    renderUrlsTable();
  });

  // Statistics controls
  $('stats-form').addEventListener('submit', (event) => {
    event.preventDefault();
    loadStatisticsView();
  });

  $('stats-url-select').addEventListener('change', () => {
    loadStatisticsView();
  });

  document.querySelectorAll('[data-date-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = btn.getAttribute('data-date-preset');
      if (preset === 'today') $('stats-date-input').value = getUtcDateKey(0);
      else if (preset === 'yesterday') $('stats-date-input').value = getUtcDateKey(-1);
      else $('stats-date-input').value = preset;
      loadStatisticsView();
    });
  });

  // Alerts controls
  $('alerts-url-select').addEventListener('change', () => {
    loadAlertsView();
  });
  $('alerts-refresh-btn').addEventListener('click', () => {
    loadAlertsView();
  });

  // Modal forms
  $('add-url-form').addEventListener('submit', handleAddUrlSubmit);
  $('edit-url-form').addEventListener('submit', handleEditUrlSubmit);

  document.querySelectorAll('[data-close-modal]').forEach((btn) => {
    btn.addEventListener('click', () => {
      closeModal(btn.getAttribute('data-close-modal'));
    });
  });

  document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
    backdrop.addEventListener('click', (event) => {
      if (event.target === backdrop) {
        backdrop.hidden = true;
      }
    });
  });

  window.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      closeAllModals();
      closeMobileSidebar();
    }
  });
}

function init() {
  bindEvents();
  syncServerUi();
  renderLastRequest();
  showAuthView();
}

init();

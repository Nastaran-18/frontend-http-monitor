/**
 * Pure Fetch API client strictly implementing http-monitor.yaml (OpenAPI 3.0.3).
 *
 * Security note: The Bearer access token is stored strictly in module memory
 * (never in localStorage or sessionStorage) and cleared on logout or any 401
 * response from a protected endpoint.
 */

export class ApiError extends Error {
  constructor(message, { status = 0, code = 'network_error', endpoint = '' } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.endpoint = endpoint;
  }
}

let accessToken = null;
let unauthorizedHandler = null;
let requestObserver = null;

export function setAccessToken(token) {
  accessToken = typeof token === 'string' && token.length > 0 ? token : null;
}

export function getAccessToken() {
  return accessToken;
}

export function clearAccessToken() {
  accessToken = null;
}

export function onUnauthorized(callback) {
  unauthorizedHandler = typeof callback === 'function' ? callback : null;
}

export function onRequestObserved(callback) {
  requestObserver = typeof callback === 'function' ? callback : null;
}

function formatFriendlyMessage(status, code, serverMessage, isProtected) {
  if (status === 401) {
    return isProtected
      ? 'Your session has expired or is invalid. Please sign in again.'
      : 'Invalid username or password.';
  }
  if (status === 409) {
    if (code === 'url_limit_reached') {
      return 'URL limit reached (maximum 20 endpoints per user).';
    }
    if (code === 'conflict') {
      return 'This username is already taken. Choose a different username.';
    }
    return serverMessage || 'Request conflicted with existing data.';
  }
  if (status === 404) {
    return serverMessage || 'The requested endpoint URL was not found.';
  }
  if (status === 415) {
    return 'Server expected JSON content (application/json).';
  }
  if (status === 400) {
    return serverMessage || 'The request payload did not match the API contract.';
  }
  if (status >= 500) {
    return serverMessage || 'The server encountered an unexpected error. Please try again.';
  }
  return serverMessage || `Request failed with status ${status}.`;
}

async function request(baseUrl, path, { method = 'GET', body = undefined, requiresAuth = true } = {}) {
  const fullUrl = `${baseUrl}${path}`;
  const headers = { Accept: 'application/json' };

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  if (requiresAuth && accessToken) {
    headers.Authorization = `Bearer ${accessToken}`;
  }

  let response;
  try {
    response = await fetch(fullUrl, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    if (requestObserver) {
      requestObserver({
        method,
        url: fullUrl,
        status: 'Network error',
        timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      });
    }
    throw new ApiError(
      `Could not reach ${baseUrl}. Confirm the server is running and accessible.`,
      { status: 0, code: 'network_error', endpoint: fullUrl }
    );
  }

  if (requestObserver) {
    requestObserver({
      method,
      url: fullUrl,
      status: `${response.status} ${response.statusText || ''}`.trim(),
      timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    });
  }

  let payload = null;
  const text = await response.text();
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }

  if (!response.ok) {
    const code = payload && typeof payload.code === 'string' ? payload.code : 'http_error';
    const rawMsg = payload && typeof payload.message === 'string' ? payload.message : '';
    const message = formatFriendlyMessage(response.status, code, rawMsg, requiresAuth);

    if (response.status === 401 && requiresAuth) {
      clearAccessToken();
      if (unauthorizedHandler) {
        unauthorizedHandler(message);
      }
    }

    throw new ApiError(message, { status: response.status, code, endpoint: fullUrl });
  }

  return payload;
}

// ---------------------------------------------------------------------------
// OpenAPI Operations (http-monitor.yaml)
// ---------------------------------------------------------------------------

/** POST /users */
export function registerUser(baseUrl, { username, password }) {
  return request(baseUrl, '/users', {
    method: 'POST',
    body: { username, password },
    requiresAuth: false,
  });
}

/** POST /login */
export function loginUser(baseUrl, { username, password }) {
  return request(baseUrl, '/login', {
    method: 'POST',
    body: { username, password },
    requiresAuth: false,
  });
}

/** GET /urls */
export function listURLs(baseUrl) {
  return request(baseUrl, '/urls', {
    method: 'GET',
    requiresAuth: true,
  });
}

/** POST /urls */
export function createURL(baseUrl, { url, interval_seconds, failure_threshold }) {
  return request(baseUrl, '/urls', {
    method: 'POST',
    body: { url, interval_seconds, failure_threshold },
    requiresAuth: true,
  });
}

/** PATCH /urls/{id} */
export function updateURL(baseUrl, id, patchBody) {
  return request(baseUrl, `/urls/${encodeURIComponent(String(id))}`, {
    method: 'PATCH',
    body: patchBody,
    requiresAuth: true,
  });
}

/** GET /urls/{id}/statistics?date=YYYY-MM-DD */
export function getDailyStatistics(baseUrl, id, date) {
  const query = new URLSearchParams({ date }).toString();
  return request(baseUrl, `/urls/${encodeURIComponent(String(id))}/statistics?${query}`, {
    method: 'GET',
    requiresAuth: true,
  });
}

/** GET /urls/{id}/alerts */
export function listAlerts(baseUrl, id) {
  return request(baseUrl, `/urls/${encodeURIComponent(String(id))}/alerts`, {
    method: 'GET',
    requiresAuth: true,
  });
}

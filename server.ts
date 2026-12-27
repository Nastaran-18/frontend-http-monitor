import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// ---------------------------------------------------------------------------
// OpenAPI 3.0.3 Types (matching http-monitor.yaml)
// ---------------------------------------------------------------------------

type URLStatus = 'pending' | 'up' | 'down';

interface StoredUser {
  id: number;
  username: string;
  passwordSalt: string;
  passwordHash: string;
}

interface SessionRecord {
  userId: number;
  username: string;
  expiresAt: number;
}

interface StoredURL {
  id: number;
  ownerId: number;
  url: string;
  interval_seconds: number;
  failure_threshold: number;
  status: URLStatus;
  last_checked_at: string | null;
  last_status_code: number | null;
  consecutive_failures: number;
  created_at: string;
}

interface AlertRecord {
  id: number;
  url_id: number;
  failure_count: number;
  failure_threshold: number;
  created_at: string;
}

interface DailyStatsRecord {
  total_checks: number;
  successful_checks: number;
  failed_checks: number;
}

// ---------------------------------------------------------------------------
// Password Hashing & Validation Helpers
// ---------------------------------------------------------------------------

const USERNAME_REGEX = /^[a-zA-Z0-9_]+$/;
const DATE_REGEX = /^(\d{4})-(\d{2})-(\d{2})$/;
const POSITIVE_INT_REGEX = /^[1-9]\d*$/;
const URL_LIMIT_PER_USER = 20;
const TOKEN_TTL_SECONDS = 3600;

function hashPassword(password: string, salt?: string): { salt: string; hash: string } {
  const actualSalt = salt ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, actualSalt, 64).toString('hex');
  return { salt: actualSalt, hash: derived };
}

function verifyPassword(password: string, salt: string, expectedHashHex: string): boolean {
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasOnlyKeys(obj: Record<string, unknown>, allowed: readonly string[]): boolean {
  const allowedSet = new Set(allowed);
  return Object.keys(obj).every((key) => allowedSet.has(key));
}

function isValidHttpUrl(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) {
    return false;
  }
  if (!/^https?:\/\//.test(value)) {
    return false;
  }
  try {
    const parsed = new URL(value);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.hostname.length > 0;
  } catch {
    return false;
  }
}

function isValidCalendarDate(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const match = DATE_REGEX.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const dateObj = new Date(Date.UTC(year, month - 1, day));
  return (
    dateObj.getUTCFullYear() === year &&
    dateObj.getUTCMonth() === month - 1 &&
    dateObj.getUTCDate() === day
  );
}

function parsePositiveIntId(raw: string): number | null {
  if (!POSITIVE_INT_REGEX.test(raw)) return null;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) return null;
  return parsed;
}

function toUtcDateKey(offsetDays = 0): string {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + offsetDays);
  return d.toISOString().slice(0, 10);
}

function toUtcTimestamp(offsetMinutes = 0): string {
  const d = new Date(Date.now() + offsetMinutes * 60_000);
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function sendError(res: Response, status: number, code: string, message: string): void {
  if (status === 401) {
    res.setHeader('WWW-Authenticate', 'Bearer');
  }
  res.status(status).json({ code, message });
}

function serializeURL(record: StoredURL) {
  return {
    id: record.id,
    url: record.url,
    interval_seconds: record.interval_seconds,
    failure_threshold: record.failure_threshold,
    status: record.status,
    last_checked_at: record.last_checked_at,
    last_status_code: record.last_status_code,
    consecutive_failures: record.consecutive_failures,
    created_at: record.created_at,
  };
}

// ---------------------------------------------------------------------------
// In-Memory State (Seeded with http-monitor.yaml example user & endpoints)
// ---------------------------------------------------------------------------

let nextUserId = 1;
let nextUrlId = 1;
let nextAlertId = 1;

const usersByUsername = new Map<string, StoredUser>();
const sessions = new Map<string, SessionRecord>();
const urlsById = new Map<number, StoredURL>();
const alertsByUrlId = new Map<number, AlertRecord[]>();
const statsByUrlDate = new Map<string, DailyStatsRecord>();

function seedInitialData(): void {
  const demoCreds = hashPassword('example-password');
  const demoUser: StoredUser = {
    id: nextUserId++,
    username: 'demo_user',
    passwordSalt: demoCreds.salt,
    passwordHash: demoCreds.hash,
  };
  usersByUsername.set(demoUser.username, demoUser);

  const today = toUtcDateKey(0);
  const yesterday = toUtcDateKey(-1);
  const twoDaysAgo = toUtcDateKey(-2);

  // URL 1: mirrors the OpenAPI contract example (down state with alerts)
  const u1: StoredURL = {
    id: nextUrlId++,
    ownerId: demoUser.id,
    url: 'https://example.com',
    interval_seconds: 30,
    failure_threshold: 3,
    status: 'down',
    last_checked_at: toUtcTimestamp(-2),
    last_status_code: 503,
    consecutive_failures: 4,
    created_at: toUtcTimestamp(-1440 * 5),
  };
  urlsById.set(u1.id, u1);
  alertsByUrlId.set(u1.id, [
    {
      id: nextAlertId++,
      url_id: u1.id,
      failure_count: 4,
      failure_threshold: 3,
      created_at: toUtcTimestamp(-2),
    },
    {
      id: nextAlertId++,
      url_id: u1.id,
      failure_count: 5,
      failure_threshold: 3,
      created_at: toUtcTimestamp(-185),
    },
  ]);
  statsByUrlDate.set(`${u1.id}:${today}`, { total_checks: 120, successful_checks: 108, failed_checks: 12 });
  statsByUrlDate.set(`${u1.id}:${yesterday}`, { total_checks: 2880, successful_checks: 2852, failed_checks: 28 });
  statsByUrlDate.set(`${u1.id}:${twoDaysAgo}`, { total_checks: 2880, successful_checks: 2880, failed_checks: 0 });
  statsByUrlDate.set(`${u1.id}:2026-12-05`, { total_checks: 100, successful_checks: 96, failed_checks: 4 });

  // URL 2: healthy API endpoint
  const u2: StoredURL = {
    id: nextUrlId++,
    ownerId: demoUser.id,
    url: 'https://api.service-status.example/health',
    interval_seconds: 60,
    failure_threshold: 2,
    status: 'up',
    last_checked_at: toUtcTimestamp(-1),
    last_status_code: 200,
    consecutive_failures: 0,
    created_at: toUtcTimestamp(-1440 * 12),
  };
  urlsById.set(u2.id, u2);
  alertsByUrlId.set(u2.id, []);
  statsByUrlDate.set(`${u2.id}:${today}`, { total_checks: 64, successful_checks: 64, failed_checks: 0 });
  statsByUrlDate.set(`${u2.id}:${yesterday}`, { total_checks: 1440, successful_checks: 1437, failed_checks: 3 });
  statsByUrlDate.set(`${u2.id}:2026-12-05`, { total_checks: 1440, successful_checks: 1440, failed_checks: 0 });

  // URL 3: healthy CDN endpoint with 1 historical alert
  const u3: StoredURL = {
    id: nextUrlId++,
    ownerId: demoUser.id,
    url: 'https://cdn.media-assets.example/ping',
    interval_seconds: 120,
    failure_threshold: 5,
    status: 'up',
    last_checked_at: toUtcTimestamp(-3),
    last_status_code: 200,
    consecutive_failures: 1,
    created_at: toUtcTimestamp(-1440 * 8),
  };
  urlsById.set(u3.id, u3);
  alertsByUrlId.set(u3.id, [
    {
      id: nextAlertId++,
      url_id: u3.id,
      failure_count: 6,
      failure_threshold: 5,
      created_at: toUtcTimestamp(-1440 * 2 + 40),
    },
  ]);
  statsByUrlDate.set(`${u3.id}:${today}`, { total_checks: 32, successful_checks: 30, failed_checks: 2 });
  statsByUrlDate.set(`${u3.id}:${yesterday}`, { total_checks: 720, successful_checks: 711, failed_checks: 9 });
  statsByUrlDate.set(`${u3.id}:${twoDaysAgo}`, { total_checks: 720, successful_checks: 702, failed_checks: 18 });

  // URL 4: newly added pending endpoint (tests null last_checked_at / null last_status_code / zero stats)
  const u4: StoredURL = {
    id: nextUrlId++,
    ownerId: demoUser.id,
    url: 'https://staging-webhook.example/callback',
    interval_seconds: 300,
    failure_threshold: 3,
    status: 'pending',
    last_checked_at: null,
    last_status_code: null,
    consecutive_failures: 0,
    created_at: toUtcTimestamp(-20),
  };
  urlsById.set(u4.id, u4);
  alertsByUrlId.set(u4.id, []);
}

seedInitialData();

// ---------------------------------------------------------------------------
// Express Application & Mock API Router (/api/mock)
// ---------------------------------------------------------------------------

const app = express();
app.disable('x-powered-by');

// Enforce application/json on POST/PATCH for the mock API BEFORE body parsing
const mockRouter = express.Router();

function requireJsonContentType(req: Request, res: Response, next: NextFunction): void {
  const ct = req.headers['content-type'] ?? '';
  if (!/^application\/json(\s*;.*)?$/i.test(ct)) {
    sendError(res, 415, 'unsupported_media_type', 'Expected application/json');
    return;
  }
  next();
}

function requireBearerAuth(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (typeof authHeader !== 'string') {
    sendError(res, 401, 'unauthorized', 'Authentication required or invalid credentials');
    return;
  }
  const match = /^Bearer\s+(\S+)$/.exec(authHeader);
  if (!match) {
    sendError(res, 401, 'unauthorized', 'Authentication required or invalid credentials');
    return;
  }
  const token = match[1];
  const session = sessions.get(token);
  if (!session || Date.now() >= session.expiresAt) {
    if (session) sessions.delete(token);
    sendError(res, 401, 'unauthorized', 'Authentication required or invalid credentials');
    return;
  }
  res.locals.session = session;
  next();
}

mockRouter.use(express.json({ limit: '64kb' }));

// Malformed JSON error handler matching OpenAPI schema
mockRouter.use((err: Error & { status?: number; type?: string }, _req: Request, res: Response, next: NextFunction) => {
  if (err && (err.status === 400 || err.type === 'entity.parse.failed')) {
    sendError(res, 400, 'invalid_request', 'Invalid request');
    return;
  }
  next(err);
});

// POST /api/mock/users
mockRouter.post('/users', requireJsonContentType, (req: Request, res: Response) => {
  const body: unknown = req.body;
  if (!isPlainObject(body) || !hasOnlyKeys(body, ['username', 'password'])) {
    sendError(res, 400, 'invalid_request', 'Invalid request');
    return;
  }
  const { username, password } = body;
  if (
    typeof username !== 'string' ||
    username.length < 3 ||
    username.length > 32 ||
    !USERNAME_REGEX.test(username)
  ) {
    sendError(res, 400, 'invalid_request', 'Username must be 3-32 characters matching letters, digits, or underscore.');
    return;
  }
  if (typeof password !== 'string' || password.length < 8 || password.length > 64) {
    sendError(res, 400, 'invalid_request', 'Password must be between 8 and 64 characters.');
    return;
  }
  if (usersByUsername.has(username)) {
    sendError(res, 409, 'conflict', 'Username already exists');
    return;
  }

  const creds = hashPassword(password);
  const newUser: StoredUser = {
    id: nextUserId++,
    username,
    passwordSalt: creds.salt,
    passwordHash: creds.hash,
  };
  usersByUsername.set(username, newUser);
  res.status(201).json({ id: newUser.id, username: newUser.username });
});

// POST /api/mock/login
mockRouter.post('/login', requireJsonContentType, (req: Request, res: Response) => {
  const body: unknown = req.body;
  if (!isPlainObject(body) || !hasOnlyKeys(body, ['username', 'password'])) {
    sendError(res, 400, 'invalid_request', 'Invalid request');
    return;
  }
  const { username, password } = body;
  if (
    typeof username !== 'string' ||
    username.length < 3 ||
    username.length > 32 ||
    !USERNAME_REGEX.test(username) ||
    typeof password !== 'string' ||
    password.length < 8 ||
    password.length > 64
  ) {
    sendError(res, 400, 'invalid_request', 'Invalid request');
    return;
  }

  const user = usersByUsername.get(username);
  if (!user || !verifyPassword(password, user.passwordSalt, user.passwordHash)) {
    sendError(res, 401, 'unauthorized', 'Authentication required or invalid credentials');
    return;
  }

  const token = crypto.randomBytes(32).toString('base64url');
  sessions.set(token, {
    userId: user.id,
    username: user.username,
    expiresAt: Date.now() + TOKEN_TTL_SECONDS * 1000,
  });

  res.status(200).json({
    access_token: token,
    token_type: 'Bearer',
    expires_in: TOKEN_TTL_SECONDS,
  });
});

// GET /api/mock/urls
mockRouter.get('/urls', requireBearerAuth, (_req: Request, res: Response) => {
  const session = res.locals.session as SessionRecord;
  const owned = Array.from(urlsById.values())
    .filter((entry) => entry.ownerId === session.userId)
    .sort((a, b) => a.id - b.id)
    .map(serializeURL);
  res.status(200).json(owned);
});

// POST /api/mock/urls
mockRouter.post('/urls', requireBearerAuth, requireJsonContentType, (req: Request, res: Response) => {
  const session = res.locals.session as SessionRecord;
  const body: unknown = req.body;
  if (!isPlainObject(body) || !hasOnlyKeys(body, ['url', 'interval_seconds', 'failure_threshold'])) {
    sendError(res, 400, 'invalid_request', 'Invalid request');
    return;
  }

  const { url, interval_seconds, failure_threshold } = body;
  if (!isValidHttpUrl(url)) {
    sendError(res, 400, 'invalid_request', 'URL must start with http:// or https:// and be valid.');
    return;
  }
  if (typeof interval_seconds !== 'number' || !Number.isInteger(interval_seconds) || interval_seconds < 30 || interval_seconds > 300) {
    sendError(res, 400, 'invalid_request', 'interval_seconds must be an integer between 30 and 300.');
    return;
  }
  if (typeof failure_threshold !== 'number' || !Number.isInteger(failure_threshold) || failure_threshold < 0 || failure_threshold > 100) {
    sendError(res, 400, 'invalid_request', 'failure_threshold must be an integer between 0 and 100.');
    return;
  }

  const ownedCount = Array.from(urlsById.values()).filter((entry) => entry.ownerId === session.userId).length;
  if (ownedCount >= URL_LIMIT_PER_USER) {
    sendError(res, 409, 'url_limit_reached', 'At most 20 URLs per user');
    return;
  }

  const newRecord: StoredURL = {
    id: nextUrlId++,
    ownerId: session.userId,
    url,
    interval_seconds,
    failure_threshold,
    status: 'pending',
    last_checked_at: null,
    last_status_code: null,
    consecutive_failures: 0,
    created_at: toUtcTimestamp(0),
  };
  urlsById.set(newRecord.id, newRecord);
  alertsByUrlId.set(newRecord.id, []);

  res.status(201).json(serializeURL(newRecord));
});

// PATCH /api/mock/urls/:id
mockRouter.patch('/urls/:id', requireBearerAuth, requireJsonContentType, (req: Request, res: Response) => {
  const session = res.locals.session as SessionRecord;
  const urlId = parsePositiveIntId(String(req.params.id ?? ''));
  if (urlId === null) {
    sendError(res, 400, 'invalid_request', 'Invalid request');
    return;
  }

  const body: unknown = req.body;
  if (!isPlainObject(body) || !hasOnlyKeys(body, ['interval_seconds', 'failure_threshold'])) {
    sendError(res, 400, 'invalid_request', 'Only interval_seconds and failure_threshold may be updated.');
    return;
  }

  const keys = Object.keys(body);
  if (keys.length === 0) {
    sendError(res, 400, 'invalid_request', 'Provide at least one setting to update.');
    return;
  }

  let nextInterval: number | undefined;
  let nextThreshold: number | undefined;

  if ('interval_seconds' in body) {
    const val = body.interval_seconds;
    if (typeof val !== 'number' || !Number.isInteger(val) || val < 30 || val > 300) {
      sendError(res, 400, 'invalid_request', 'interval_seconds must be an integer between 30 and 300.');
      return;
    }
    nextInterval = val;
  }

  if ('failure_threshold' in body) {
    const val = body.failure_threshold;
    if (typeof val !== 'number' || !Number.isInteger(val) || val < 0 || val > 100) {
      sendError(res, 400, 'invalid_request', 'failure_threshold must be an integer between 0 and 100.');
      return;
    }
    nextThreshold = val;
  }

  const existing = urlsById.get(urlId);
  if (!existing || existing.ownerId !== session.userId) {
    sendError(res, 404, 'not_found', 'URL not found');
    return;
  }

  if (nextInterval !== undefined) existing.interval_seconds = nextInterval;
  if (nextThreshold !== undefined) existing.failure_threshold = nextThreshold;

  res.status(200).json(serializeURL(existing));
});

// GET /api/mock/urls/:id/statistics?date=YYYY-MM-DD
mockRouter.get('/urls/:id/statistics', requireBearerAuth, (req: Request, res: Response) => {
  const session = res.locals.session as SessionRecord;
  const urlId = parsePositiveIntId(String(req.params.id ?? ''));
  if (urlId === null) {
    sendError(res, 400, 'invalid_request', 'Invalid request');
    return;
  }

  const dateParam = req.query.date;
  if (!isValidCalendarDate(dateParam)) {
    sendError(res, 400, 'invalid_request', 'Query parameter date must be a valid YYYY-MM-DD UTC date.');
    return;
  }

  const existing = urlsById.get(urlId);
  if (!existing || existing.ownerId !== session.userId) {
    sendError(res, 404, 'not_found', 'URL not found');
    return;
  }

  const record = statsByUrlDate.get(`${urlId}:${dateParam}`) ?? {
    total_checks: 0,
    successful_checks: 0,
    failed_checks: 0,
  };

  res.status(200).json({
    url_id: urlId,
    date: dateParam,
    total_checks: record.total_checks,
    successful_checks: record.successful_checks,
    failed_checks: record.failed_checks,
  });
});

// GET /api/mock/urls/:id/alerts
mockRouter.get('/urls/:id/alerts', requireBearerAuth, (req: Request, res: Response) => {
  const session = res.locals.session as SessionRecord;
  const urlId = parsePositiveIntId(String(req.params.id ?? ''));
  if (urlId === null) {
    sendError(res, 400, 'invalid_request', 'Invalid request');
    return;
  }

  const existing = urlsById.get(urlId);
  if (!existing || existing.ownerId !== session.userId) {
    sendError(res, 404, 'not_found', 'URL not found');
    return;
  }

  const alerts = (alertsByUrlId.get(urlId) ?? []).slice().sort((a, b) => {
    const timeDiff = Date.parse(b.created_at) - Date.parse(a.created_at);
    if (timeDiff !== 0) return timeDiff;
    return b.id - a.id;
  });

  res.status(200).json(alerts);
});

// Fallback for unknown mock API endpoints
mockRouter.use((_req: Request, res: Response) => {
  sendError(res, 404, 'not_found', 'Endpoint not found');
});

app.use('/api/mock', mockRouter);

// Error handler for unexpected errors
app.use((err: Error, req: Request, res: Response, next: NextFunction) => {
  if (req.path.startsWith('/api/mock')) {
    console.error('Mock API error:', err);
    sendError(res, 500, 'internal_error', 'Unexpected server error');
    return;
  }
  next(err);
});

// ---------------------------------------------------------------------------
// Static Frontend / Vite Dev Middleware
// ---------------------------------------------------------------------------

async function startServer(): Promise<void> {
  if (IS_PROD) {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    // Pure vanilla HTML/CSS/JS frontend: serve static assets from explicit
    // safe directories and send index.html directly so Vite never injects the
    // @vite/client HMR WebSocket runner (which fails behind disabled-HMR proxies).
    app.use('/src/js', express.static(path.resolve(__dirname, 'src/js')));
    app.use('/assets', express.static(path.resolve(__dirname, 'public/assets')));
    app.get('/src/styles.css', (_req, res) => {
      res.sendFile(path.resolve(__dirname, 'src/styles.css'));
    });
    app.get('/', (_req, res) => {
      res.sendFile(path.resolve(__dirname, 'index.html'));
    });
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/mock')) {
        next();
        return;
      }
      res.sendFile(path.resolve(__dirname, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`HTTP Monitor server listening on http://localhost:${PORT}`);
    console.log(`OpenAPI mock endpoints mounted at http://localhost:${PORT}/api/mock`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

// server.ts
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { createServer as createViteServer } from "vite";
var __filename = fileURLToPath(import.meta.url);
var __dirname = path.dirname(__filename);
var PORT = Number(process.env.PORT) || 3e3;
var IS_PROD = process.env.NODE_ENV === "production";
var USERNAME_REGEX = /^[a-zA-Z0-9_]+$/;
var DATE_REGEX = /^(\d{4})-(\d{2})-(\d{2})$/;
var POSITIVE_INT_REGEX = /^[1-9]\d*$/;
var URL_LIMIT_PER_USER = 20;
var TOKEN_TTL_SECONDS = 3600;
function hashPassword(password, salt) {
  const actualSalt = salt ?? crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, actualSalt, 64).toString("hex");
  return { salt: actualSalt, hash: derived };
}
function verifyPassword(password, salt, expectedHashHex) {
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHashHex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}
function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function hasOnlyKeys(obj, allowed) {
  const allowedSet = new Set(allowed);
  return Object.keys(obj).every((key) => allowedSet.has(key));
}
function isValidHttpUrl(value) {
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) {
    return false;
  }
  if (!/^https?:\/\//.test(value)) {
    return false;
  }
  try {
    const parsed = new URL(value);
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && parsed.hostname.length > 0;
  } catch {
    return false;
  }
}
function isValidCalendarDate(value) {
  if (typeof value !== "string") return false;
  const match = DATE_REGEX.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const dateObj = new Date(Date.UTC(year, month - 1, day));
  return dateObj.getUTCFullYear() === year && dateObj.getUTCMonth() === month - 1 && dateObj.getUTCDate() === day;
}
function parsePositiveIntId(raw) {
  if (!POSITIVE_INT_REGEX.test(raw)) return null;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) return null;
  return parsed;
}
function toUtcDateKey(offsetDays = 0) {
  const d = /* @__PURE__ */ new Date();
  d.setUTCDate(d.getUTCDate() + offsetDays);
  return d.toISOString().slice(0, 10);
}
function toUtcTimestamp(offsetMinutes = 0) {
  const d = new Date(Date.now() + offsetMinutes * 6e4);
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}
function sendError(res, status, code, message) {
  if (status === 401) {
    res.setHeader("WWW-Authenticate", "Bearer");
  }
  res.status(status).json({ code, message });
}
function serializeURL(record) {
  return {
    id: record.id,
    url: record.url,
    interval_seconds: record.interval_seconds,
    failure_threshold: record.failure_threshold,
    status: record.status,
    last_checked_at: record.last_checked_at,
    last_status_code: record.last_status_code,
    consecutive_failures: record.consecutive_failures,
    created_at: record.created_at
  };
}
var nextUserId = 1;
var nextUrlId = 1;
var nextAlertId = 1;
var usersByUsername = /* @__PURE__ */ new Map();
var sessions = /* @__PURE__ */ new Map();
var urlsById = /* @__PURE__ */ new Map();
var alertsByUrlId = /* @__PURE__ */ new Map();
var statsByUrlDate = /* @__PURE__ */ new Map();
function seedInitialData() {
  const demoCreds = hashPassword("example-password");
  const demoUser = {
    id: nextUserId++,
    username: "demo_user",
    passwordSalt: demoCreds.salt,
    passwordHash: demoCreds.hash
  };
  usersByUsername.set(demoUser.username, demoUser);
  const today = toUtcDateKey(0);
  const yesterday = toUtcDateKey(-1);
  const twoDaysAgo = toUtcDateKey(-2);
  const u1 = {
    id: nextUrlId++,
    ownerId: demoUser.id,
    url: "https://example.com",
    interval_seconds: 30,
    failure_threshold: 3,
    status: "down",
    last_checked_at: toUtcTimestamp(-2),
    last_status_code: 503,
    consecutive_failures: 4,
    created_at: toUtcTimestamp(-1440 * 5)
  };
  urlsById.set(u1.id, u1);
  alertsByUrlId.set(u1.id, [
    {
      id: nextAlertId++,
      url_id: u1.id,
      failure_count: 4,
      failure_threshold: 3,
      created_at: toUtcTimestamp(-2)
    },
    {
      id: nextAlertId++,
      url_id: u1.id,
      failure_count: 5,
      failure_threshold: 3,
      created_at: toUtcTimestamp(-185)
    }
  ]);
  statsByUrlDate.set(`${u1.id}:${today}`, { total_checks: 120, successful_checks: 108, failed_checks: 12 });
  statsByUrlDate.set(`${u1.id}:${yesterday}`, { total_checks: 2880, successful_checks: 2852, failed_checks: 28 });
  statsByUrlDate.set(`${u1.id}:${twoDaysAgo}`, { total_checks: 2880, successful_checks: 2880, failed_checks: 0 });
  statsByUrlDate.set(`${u1.id}:2026-12-05`, { total_checks: 100, successful_checks: 96, failed_checks: 4 });
  const u2 = {
    id: nextUrlId++,
    ownerId: demoUser.id,
    url: "https://api.service-status.example/health",
    interval_seconds: 60,
    failure_threshold: 2,
    status: "up",
    last_checked_at: toUtcTimestamp(-1),
    last_status_code: 200,
    consecutive_failures: 0,
    created_at: toUtcTimestamp(-1440 * 12)
  };
  urlsById.set(u2.id, u2);
  alertsByUrlId.set(u2.id, []);
  statsByUrlDate.set(`${u2.id}:${today}`, { total_checks: 64, successful_checks: 64, failed_checks: 0 });
  statsByUrlDate.set(`${u2.id}:${yesterday}`, { total_checks: 1440, successful_checks: 1437, failed_checks: 3 });
  statsByUrlDate.set(`${u2.id}:2026-12-05`, { total_checks: 1440, successful_checks: 1440, failed_checks: 0 });
  const u3 = {
    id: nextUrlId++,
    ownerId: demoUser.id,
    url: "https://cdn.media-assets.example/ping",
    interval_seconds: 120,
    failure_threshold: 5,
    status: "up",
    last_checked_at: toUtcTimestamp(-3),
    last_status_code: 200,
    consecutive_failures: 1,
    created_at: toUtcTimestamp(-1440 * 8)
  };
  urlsById.set(u3.id, u3);
  alertsByUrlId.set(u3.id, [
    {
      id: nextAlertId++,
      url_id: u3.id,
      failure_count: 6,
      failure_threshold: 5,
      created_at: toUtcTimestamp(-1440 * 2 + 40)
    }
  ]);
  statsByUrlDate.set(`${u3.id}:${today}`, { total_checks: 32, successful_checks: 30, failed_checks: 2 });
  statsByUrlDate.set(`${u3.id}:${yesterday}`, { total_checks: 720, successful_checks: 711, failed_checks: 9 });
  statsByUrlDate.set(`${u3.id}:${twoDaysAgo}`, { total_checks: 720, successful_checks: 702, failed_checks: 18 });
  const u4 = {
    id: nextUrlId++,
    ownerId: demoUser.id,
    url: "https://staging-webhook.example/callback",
    interval_seconds: 300,
    failure_threshold: 3,
    status: "pending",
    last_checked_at: null,
    last_status_code: null,
    consecutive_failures: 0,
    created_at: toUtcTimestamp(-20)
  };
  urlsById.set(u4.id, u4);
  alertsByUrlId.set(u4.id, []);
}
seedInitialData();
var app = express();
app.disable("x-powered-by");
var mockRouter = express.Router();
function requireJsonContentType(req, res, next) {
  const ct = req.headers["content-type"] ?? "";
  if (!/^application\/json(\s*;.*)?$/i.test(ct)) {
    sendError(res, 415, "unsupported_media_type", "Expected application/json");
    return;
  }
  next();
}
function requireBearerAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (typeof authHeader !== "string") {
    sendError(res, 401, "unauthorized", "Authentication required or invalid credentials");
    return;
  }
  const match = /^Bearer\s+(\S+)$/.exec(authHeader);
  if (!match) {
    sendError(res, 401, "unauthorized", "Authentication required or invalid credentials");
    return;
  }
  const token = match[1];
  const session = sessions.get(token);
  if (!session || Date.now() >= session.expiresAt) {
    if (session) sessions.delete(token);
    sendError(res, 401, "unauthorized", "Authentication required or invalid credentials");
    return;
  }
  res.locals.session = session;
  next();
}
mockRouter.use(express.json({ limit: "64kb" }));
mockRouter.use((err, _req, res, next) => {
  if (err && (err.status === 400 || err.type === "entity.parse.failed")) {
    sendError(res, 400, "invalid_request", "Invalid request");
    return;
  }
  next(err);
});
mockRouter.post("/users", requireJsonContentType, (req, res) => {
  const body = req.body;
  if (!isPlainObject(body) || !hasOnlyKeys(body, ["username", "password"])) {
    sendError(res, 400, "invalid_request", "Invalid request");
    return;
  }
  const { username, password } = body;
  if (typeof username !== "string" || username.length < 3 || username.length > 32 || !USERNAME_REGEX.test(username)) {
    sendError(res, 400, "invalid_request", "Username must be 3-32 characters matching letters, digits, or underscore.");
    return;
  }
  if (typeof password !== "string" || password.length < 8 || password.length > 64) {
    sendError(res, 400, "invalid_request", "Password must be between 8 and 64 characters.");
    return;
  }
  if (usersByUsername.has(username)) {
    sendError(res, 409, "conflict", "Username already exists");
    return;
  }
  const creds = hashPassword(password);
  const newUser = {
    id: nextUserId++,
    username,
    passwordSalt: creds.salt,
    passwordHash: creds.hash
  };
  usersByUsername.set(username, newUser);
  res.status(201).json({ id: newUser.id, username: newUser.username });
});
mockRouter.post("/login", requireJsonContentType, (req, res) => {
  const body = req.body;
  if (!isPlainObject(body) || !hasOnlyKeys(body, ["username", "password"])) {
    sendError(res, 400, "invalid_request", "Invalid request");
    return;
  }
  const { username, password } = body;
  if (typeof username !== "string" || username.length < 3 || username.length > 32 || !USERNAME_REGEX.test(username) || typeof password !== "string" || password.length < 8 || password.length > 64) {
    sendError(res, 400, "invalid_request", "Invalid request");
    return;
  }
  const user = usersByUsername.get(username);
  if (!user || !verifyPassword(password, user.passwordSalt, user.passwordHash)) {
    sendError(res, 401, "unauthorized", "Authentication required or invalid credentials");
    return;
  }
  const token = crypto.randomBytes(32).toString("base64url");
  sessions.set(token, {
    userId: user.id,
    username: user.username,
    expiresAt: Date.now() + TOKEN_TTL_SECONDS * 1e3
  });
  res.status(200).json({
    access_token: token,
    token_type: "Bearer",
    expires_in: TOKEN_TTL_SECONDS
  });
});
mockRouter.get("/urls", requireBearerAuth, (_req, res) => {
  const session = res.locals.session;
  const owned = Array.from(urlsById.values()).filter((entry) => entry.ownerId === session.userId).sort((a, b) => a.id - b.id).map(serializeURL);
  res.status(200).json(owned);
});
mockRouter.post("/urls", requireBearerAuth, requireJsonContentType, (req, res) => {
  const session = res.locals.session;
  const body = req.body;
  if (!isPlainObject(body) || !hasOnlyKeys(body, ["url", "interval_seconds", "failure_threshold"])) {
    sendError(res, 400, "invalid_request", "Invalid request");
    return;
  }
  const { url, interval_seconds, failure_threshold } = body;
  if (!isValidHttpUrl(url)) {
    sendError(res, 400, "invalid_request", "URL must start with http:// or https:// and be valid.");
    return;
  }
  if (typeof interval_seconds !== "number" || !Number.isInteger(interval_seconds) || interval_seconds < 30 || interval_seconds > 300) {
    sendError(res, 400, "invalid_request", "interval_seconds must be an integer between 30 and 300.");
    return;
  }
  if (typeof failure_threshold !== "number" || !Number.isInteger(failure_threshold) || failure_threshold < 0 || failure_threshold > 100) {
    sendError(res, 400, "invalid_request", "failure_threshold must be an integer between 0 and 100.");
    return;
  }
  const ownedCount = Array.from(urlsById.values()).filter((entry) => entry.ownerId === session.userId).length;
  if (ownedCount >= URL_LIMIT_PER_USER) {
    sendError(res, 409, "url_limit_reached", "At most 20 URLs per user");
    return;
  }
  const newRecord = {
    id: nextUrlId++,
    ownerId: session.userId,
    url,
    interval_seconds,
    failure_threshold,
    status: "pending",
    last_checked_at: null,
    last_status_code: null,
    consecutive_failures: 0,
    created_at: toUtcTimestamp(0)
  };
  urlsById.set(newRecord.id, newRecord);
  alertsByUrlId.set(newRecord.id, []);
  res.status(201).json(serializeURL(newRecord));
});
mockRouter.patch("/urls/:id", requireBearerAuth, requireJsonContentType, (req, res) => {
  const session = res.locals.session;
  const urlId = parsePositiveIntId(String(req.params.id ?? ""));
  if (urlId === null) {
    sendError(res, 400, "invalid_request", "Invalid request");
    return;
  }
  const body = req.body;
  if (!isPlainObject(body) || !hasOnlyKeys(body, ["interval_seconds", "failure_threshold"])) {
    sendError(res, 400, "invalid_request", "Only interval_seconds and failure_threshold may be updated.");
    return;
  }
  const keys = Object.keys(body);
  if (keys.length === 0) {
    sendError(res, 400, "invalid_request", "Provide at least one setting to update.");
    return;
  }
  let nextInterval;
  let nextThreshold;
  if ("interval_seconds" in body) {
    const val = body.interval_seconds;
    if (typeof val !== "number" || !Number.isInteger(val) || val < 30 || val > 300) {
      sendError(res, 400, "invalid_request", "interval_seconds must be an integer between 30 and 300.");
      return;
    }
    nextInterval = val;
  }
  if ("failure_threshold" in body) {
    const val = body.failure_threshold;
    if (typeof val !== "number" || !Number.isInteger(val) || val < 0 || val > 100) {
      sendError(res, 400, "invalid_request", "failure_threshold must be an integer between 0 and 100.");
      return;
    }
    nextThreshold = val;
  }
  const existing = urlsById.get(urlId);
  if (!existing || existing.ownerId !== session.userId) {
    sendError(res, 404, "not_found", "URL not found");
    return;
  }
  if (nextInterval !== void 0) existing.interval_seconds = nextInterval;
  if (nextThreshold !== void 0) existing.failure_threshold = nextThreshold;
  res.status(200).json(serializeURL(existing));
});
mockRouter.get("/urls/:id/statistics", requireBearerAuth, (req, res) => {
  const session = res.locals.session;
  const urlId = parsePositiveIntId(String(req.params.id ?? ""));
  if (urlId === null) {
    sendError(res, 400, "invalid_request", "Invalid request");
    return;
  }
  const dateParam = req.query.date;
  if (!isValidCalendarDate(dateParam)) {
    sendError(res, 400, "invalid_request", "Query parameter date must be a valid YYYY-MM-DD UTC date.");
    return;
  }
  const existing = urlsById.get(urlId);
  if (!existing || existing.ownerId !== session.userId) {
    sendError(res, 404, "not_found", "URL not found");
    return;
  }
  const record = statsByUrlDate.get(`${urlId}:${dateParam}`) ?? {
    total_checks: 0,
    successful_checks: 0,
    failed_checks: 0
  };
  res.status(200).json({
    url_id: urlId,
    date: dateParam,
    total_checks: record.total_checks,
    successful_checks: record.successful_checks,
    failed_checks: record.failed_checks
  });
});
mockRouter.get("/urls/:id/alerts", requireBearerAuth, (req, res) => {
  const session = res.locals.session;
  const urlId = parsePositiveIntId(String(req.params.id ?? ""));
  if (urlId === null) {
    sendError(res, 400, "invalid_request", "Invalid request");
    return;
  }
  const existing = urlsById.get(urlId);
  if (!existing || existing.ownerId !== session.userId) {
    sendError(res, 404, "not_found", "URL not found");
    return;
  }
  const alerts = (alertsByUrlId.get(urlId) ?? []).slice().sort((a, b) => {
    const timeDiff = Date.parse(b.created_at) - Date.parse(a.created_at);
    if (timeDiff !== 0) return timeDiff;
    return b.id - a.id;
  });
  res.status(200).json(alerts);
});
mockRouter.use((_req, res) => {
  sendError(res, 404, "not_found", "Endpoint not found");
});
app.use("/api/mock", mockRouter);
app.use((err, req, res, next) => {
  if (req.path.startsWith("/api/mock")) {
    console.error("Mock API error:", err);
    sendError(res, 500, "internal_error", "Unexpected server error");
    return;
  }
  next(err);
});
async function startServer() {
  if (IS_PROD) {
    const distDir = path.resolve(__dirname, "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  }
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`HTTP Monitor server listening on http://localhost:${PORT}`);
    console.log(`OpenAPI mock endpoints mounted at http://localhost:${PORT}/api/mock`);
  });
}
startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});

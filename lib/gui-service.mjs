/**
 * Magpie GPTFree GUI backend.
 *
 * Page CSP forbids fetch(); the entry page navigates its own sandboxed
 * frame to this plugin-owned loopback service.  The service serves its
 * own UI and only accepts API calls bearing a one-page random capability.
 *
 * Magpie web tunnels this service under its per-page URL token. Desktop
 * Magpie uses 127.0.0.1; neither path uses plugins.json for secrets.
 */
import { createServer } from "node:http";
import { createHmac, randomBytes } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { basename, join, dirname } from "node:path";
import {
  parseAccounts, safeAccountName, validateProxyUrl, MAX_BYTES,
} from "./credentials.mjs";
import { runBatch } from "./importer.mjs";
import {
  CODEX_BASE,
  getPoolRuntimeSnapshot,
  invalidateRotationCache as resetRotationCache,
  isWebOnlyToken,
  poolFetch,
  probeAccountImageQuota,
  refreshPoolAccount,
} from "./codex-pool.mjs";
import { getWebTextRuntimeSnapshot, reapIdleTextWorkers } from "./chatgpt-web-text.mjs";
import { reapIdleImageWorkers } from "./chatgpt-web-image.mjs";
import {
  createInMemoryStatsStore,
  defaultStatsFile,
  readPoolStats,
  removeAccountStats,
  sanitizeStatsMessage,
  summarizePoolStats,
} from "./pool-stats.mjs";
import { listPool, poolDir, removeManyPool, removePool, upsertPool } from "./pool-vault.mjs";
import { buildCpaZip } from "./cpa-export.mjs";
import { writeAutoRefreshSettings } from "./auto-refresh.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { createWebOAuthFlow, openExternalUrl } from "./web-oauth.mjs";
import {
  ROTATION_STRATEGIES,
  defaultSettingsFile,
  mergeSettings,
  normalizeSettings,
  readSettings,
  togglePrioritySlot,
  writeSettings,
} from "./pool-settings.mjs";
import { startQuotaSweep, recordEvent } from "./quota-sweep.mjs";

const STRATEGY_LABELS = {
  preferred: {
    name: "保缓存优先（默认 · 80% 换号）",
    detail: "黏住当前活跃账号以最大化命中上下文与热连接缓存，单号消耗达 80% 额度后自动平滑切到下一个健康账号。",
  },
  cacheFirst: {
    name: "粘性保缓存（80% 阈值）",
    detail: "严格缓存优先模式：连续复用同一热会话直到消耗 80% 额度再切换，兼顾首字延迟与防限流。",
  },
  roundRobin: {
    name: "均匀轮转",
    detail: "每次请求从不同账号开始，把并发和额度消耗摊到整个号池。",
  },
  quotaFirst: {
    name: "额度优先",
    detail: "剩余生图额度多的账号优先使用，额度耗尽的自动排到最后。",
  },
};

const REFRESH_CONCURRENCY = 3;

function createCoalescedCaller(fn) {
  let inFlight = null;
  let dirty = false;
  let lastResult = undefined;
  const pump = async () => {
    while (dirty) {
      dirty = false;
      try {
        lastResult = await fn();
      } catch {
        // Keep coalescer alive across transient sync errors.
      }
    }
    inFlight = null;
    return lastResult;
  };
  return {
    trigger() {
      if (typeof fn !== "function") return Promise.resolve();
      dirty = true;
      if (!inFlight) inFlight = pump();
      return inFlight;
    },
    wait() {
      return inFlight || Promise.resolve(lastResult);
    },
  };
}

async function runBoundedOrdered(items, concurrency, worker, signal = null) {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) return [];
  const results = new Array(list.length);
  let cursor = 0;
  const limit = Math.max(1, Math.min(concurrency, list.length));
  const runners = Array.from({ length: limit }, async () => {
    while (cursor < list.length) {
      if (signal?.aborted) break;
      const idx = cursor++;
      results[idx] = await worker(list[idx], idx);
    }
  });
  await Promise.all(runners);
  return results.filter((item) => item !== undefined);
}

const LOG_LINE_LIMIT = 500;
function clampLogLimit(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return 100;
  return Math.min(Math.trunc(n), LOG_LINE_LIMIT);
}

export const GUI_PORT = 37986;
/**
 * The page capability used to live for one hour, in memory only, so every
 * Magpie plugin-host restart (Magpie reloads community plugins roughly hourly)
 * and every long-lived page turned into "GUI session expired". It now lives for
 * a day and is persisted 0600 next to the encrypted vault, so an open page keeps
 * working across a host restart. The token is only a CSRF capability: requests
 * must still come from Magpie's sandboxed frame (Origin: null) to this exact
 * loopback port, and losing the file merely costs one page reload.
 */
const SESSION_LIFETIME = 24 * 60 * 60 * 1000;
const SESSION_FILE = "gui-sessions.json";
const MAX_SESSIONS = 200;
const DRAFT_LIFETIME = 15 * 60 * 1000;
const MAX_POST_BYTES = MAX_BYTES + 8192;
const root = join(dirname(fileURLToPath(import.meta.url)), "../gui");

const now = () => Date.now();
function json(response, status, obj) {
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(obj));
}
function deny(response, status = 403, reason = "Access denied") {
  json(response, status, { error: reason });
}
function setHeaders(response, origin) {
  response.setHeader("Cache-Control", "no-store");
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
  if (origin === "null") {
    response.setHeader("Access-Control-Allow-Origin", "null");
    response.setHeader("Access-Control-Allow-Headers", "Content-Type, X-GPTFree-Session");
    response.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    response.setHeader("Access-Control-Allow-Private-Network", "true");
    response.setHeader("Vary", "Origin");
  }
}
async function bodyJSON(request) {
  if (Number(request.headers["content-length"] || 0) > MAX_POST_BYTES)
    throw Object.assign(new Error("TXT 文件超过 1 MiB"), { status: 413 });
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_POST_BYTES)
      throw Object.assign(new Error("TXT 文件超过 1 MiB"), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw Object.assign(new Error("请求 JSON 无效"), { status: 400 });
  }
}
function publicAccount(a, id, idx) {
  return {
    id, line: a.line ?? idx + 1,
    email: safeAccountName(a.email),
    format: a.kind || "standard",
    has2FA: !!a.totp,
    tokenState: a.kind === "access_token" ? a.tokenState : null,
  };
}
function previewOf(parsed) {
  return {
    count: parsed.accounts.length,
    duplicates: parsed.duplicates,
    errors: parsed.errors.slice(0, 100),
    rows: parsed.accounts.map((a, i) => publicAccount(a, "row-" + i, i)),
  };
}

export function createGuiService({
  parse = parseAccounts, batch = runBatch,
  poolRead = listPool, poolWrite = upsertPool, poolRemove = removePool, poolRemoveMany = null,
  refreshAccount = refreshPoolAccount,
  onPoolChange = null,
  statsFile, statsStore, runWorker, webTextRunner, fetcher,
  clock = now, port = GUI_PORT, bind = "127.0.0.1",
  sessionFile = undefined,
  exportDir = undefined,
  settingsFile = undefined,
  eventsFile = undefined,
  startSweep = startQuotaSweep,
  probeQuota = probeAccountImageQuota,
  recordPoolEvent = recordEvent,
  invalidateRotationCache = resetRotationCache,
  oauthStart = createWebOAuthFlow,
  openUrl = openExternalUrl,
} = {}) {
  const sessions = new Map();
  // Persisting the capability keeps this page usable after Magpie restarts the
  // plugin host. Tests and embedders that inject their own stores stay
  // in-memory, so no file is written for them.
  const resolvedSessionFile = sessionFile === false ? null :
    sessionFile !== undefined ? sessionFile :
    (poolRead === listPool ? join(poolDir(), SESSION_FILE) : null);
  const resolvedExportDir = exportDir !== undefined ? exportDir : join(poolDir(), "exports");
  let sessionsLoaded = false;
  let savingSessions = Promise.resolve();
  let poolChange = onPoolChange;
  const accountIds = new Map();
  const idKey = randomBytes(32);
  let activeJob = null;
  let recentJob = null;
  let pendingDraft = null;
  const resolvedStatsTarget = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (poolRead === listPool
      ? { statsFile: defaultStatsFile() }
      : { statsStore: createInMemoryStatsStore() });
  async function buildAccountsSnapshot() {
    const nowMs = clock();
    const rows = await poolRead();
    const stats = await readPoolStats(resolvedStatsTarget);
    const settings = await readSettingsForGui();
    const softCapPercent = Number(settings.rotation.softCapPercent ?? 80);
    const softCapRatio = softCapPercent / 100;
    const prioritySet = new Set(settings.rotation.prioritySlots || []);
    const poolRuntime = getPoolRuntimeSnapshot(nowMs);
    const textRuntime = getWebTextRuntimeSnapshot({ now: nowMs });
    const rowByTag = new Map();
    accountIds.clear();
    for (const a of rows) {
      if (typeof a?.email === "string") {
        accountIds.set(who(a.email), a.email);
        rowByTag.set(accountSlotTag(a.email), a);
      }
    }
    const { accounts: rawAccounts, quotaStats } = summarizePoolStats(rows, stats, {
      nowMs,
      resolveId: who,
    });
    const mapped = rawAccounts.map((a) => {
      const raw = rowByTag.get(a.slotTag);
      const authType = raw?.authType || (raw?.refreshToken && !raw?.password ? "oauth" : "http");
      const hasToken = typeof raw?.accessToken === "string" && raw.accessToken.length > 0;
      const channel = hasToken
        ? (isWebOnlyToken(raw.accessToken) ? "web" : "codex")
        : (authType === "oauth" ? "codex" : "web");
      const codexRec = poolRuntime.codexSlots?.[a.slotTag] || null;
      const textRec = textRuntime.slots?.[a.slotTag] || null;

      let imageUsedPercent = null;
      if (typeof a.imageQuota === "number" && typeof a.imageQuotaMax === "number" && a.imageQuotaMax > 0) {
        const used = Math.max(0, a.imageQuotaMax - a.imageQuota);
        imageUsedPercent = Math.min(100, Math.round((used / a.imageQuotaMax) * 100));
      }
      const codexUsedPercent = typeof codexRec?.usedPercent === "number" ? codexRec.usedPercent : null;
      const textWindowCalls = textRec?.windowCalls || 0;
      const textWindowMaxCalls = textRec?.windowMaxCalls || textRuntime.windowMaxCalls || 10;
      const textUsedPercent = typeof textRec?.windowUsedPercent === "number" ? textRec.windowUsedPercent : 0;

      const stickyRoles = [];
      if (poolRuntime.stickyCodexSlot === a.slotTag) stickyRoles.push("codex");
      if (textRuntime.stickyTextSlot === a.slotTag) stickyRoles.push("text");
      if (poolRuntime.stickyImageSlot === a.slotTag) stickyRoles.push("image");

      const softCapped = Boolean(
        softCapRatio > 0 && softCapRatio < 1 && (
          (imageUsedPercent !== null && imageUsedPercent >= softCapPercent) ||
          (codexUsedPercent !== null && codexUsedPercent >= softCapPercent) ||
          (textUsedPercent >= softCapPercent)
        ),
      );

      return {
        ...a,
        priority: prioritySet.has(a.slotTag),
        authType,
        channel,
        cpaReady: channel === "codex" && a.tokenState === "unexpired_unverified",
        stickyActive: stickyRoles.length > 0,
        stickyRoles,
        softCapped,
        imageUsedPercent,
        codexUsedPercent,
        codexRateLimited: Boolean(codexRec?.rateLimited),
        textWindowCalls,
        textWindowMaxCalls,
        textUsedPercent,
        textCooldownUntil: textRec?.cooldownUntil || null,
      };
    });
    // Priority accounts automatically sort to the top of the pool list,
    // preserving relative order within priority and non-priority groups.
    const accounts = [
      ...mapped.filter((a) => a.priority),
      ...mapped.filter((a) => !a.priority),
    ];
    let valid = 0;
    let needsRenew = 0;
    let priorityCount = 0;
    let codexTotal = 0;
    let codexActive = 0;
    let webTotal = 0;
    let webActive = 0;
    let cpaReadyCount = 0;
    let softCappedCount = 0;
    for (const a of accounts) {
      const isOk = a.tokenState === "unexpired_unverified";
      if (isOk) valid++;
      else needsRenew++;
      if (a.priority) priorityCount++;
      if (a.channel === "codex") {
        codexTotal++;
        if (isOk && !a.codexRateLimited) codexActive++;
      } else {
        webTotal++;
        if (isOk && !a.textCooldownUntil) webActive++;
      }
      if (a.cpaReady) cpaReadyCount++;
      if (a.softCapped) softCappedCount++;
    }
    return {
      total: accounts.length,
      priorityCount,
      softCapPercent,
      sweepRunning: Boolean(sweepController?.isRunning?.()),
      stickySlots: {
        codex: poolRuntime.stickyCodexSlot || null,
        text: textRuntime.stickyTextSlot || null,
        image: poolRuntime.stickyImageSlot || null,
      },
      channelStats: {
        codexTotal,
        codexActive,
        webTotal,
        webActive,
        cpaReady: cpaReadyCount,
        softCapped: softCappedCount,
      },
      summary: { total: accounts.length, valid, needsRenew },
      quotaStats,
      accounts,
    };
  }
  /**
   * Reload the page capabilities written by a previous host process. Only the
   * opaque token and its expiry are stored: no draft, job, account or secret.
   * A missing/corrupt file is not an error; the page just opens a new session.
   */
  async function loadSessions() {
    if (sessionsLoaded || !resolvedSessionFile) {
      sessionsLoaded = true;
      return;
    }
    sessionsLoaded = true;
    let parsed;
    try { parsed = JSON.parse(await readFile(resolvedSessionFile, "utf8")); }
    catch { return; }
    const entries = Array.isArray(parsed?.sessions) ? parsed.sessions : [];
    const t = clock();
    for (const entry of entries) {
      const id = typeof entry?.id === "string" && /^[0-9a-f]{64}$/.test(entry.id) ? entry.id : "";
      const expires = Number(entry?.expires);
      if (!id || !Number.isFinite(expires) || expires <= t || sessions.has(id)) continue;
      sessions.set(id, { expires, draft: null, job: null });
    }
  }
  function persistSessions() {
    if (!resolvedSessionFile) return Promise.resolve();
    // Serialize writes: several requests may open or refresh a session at once.
    const snapshot = JSON.stringify({
      version: 1,
      sessions: [...sessions.entries()]
        .map(([id, s]) => ({ id, expires: s.expires }))
        .sort((a, b) => b.expires - a.expires)
        .slice(0, MAX_SESSIONS),
    }, null, 2);
    const write = async () => {
      const tmp = `${resolvedSessionFile}.${randomBytes(6).toString("hex")}.tmp`;
      try {
        await mkdir(join(resolvedSessionFile, ".."), { recursive: true, mode: 0o700 });
        await writeFile(tmp, snapshot, { mode: 0o600, flag: "wx" });
        await rename(tmp, resolvedSessionFile);
      } catch {
        // An unwritable home only loses cross-restart continuity, never access.
      } finally {
        await rm(tmp, { force: true }).catch(() => {});
      }
    };
    savingSessions = savingSessions.then(write, write);
    return savingSessions;
  }
  function prune() {
    const t = clock();
    if (pendingDraft && pendingDraft.expires <= t) pendingDraft = null;
    let dropped = false;
    for (const [id, s] of sessions) {
      if (s.expires < t) {
        s.job?.controller?.abort();
        sessions.delete(id);
        dropped = true;
      } else if (s.draft && s.draft.expires < t) {
        s.draft = null;
      }
    }
    if (dropped) void persistSessions();
  }
  function stagePendingDraft(source, { filename = "accounts.txt", parsed = null } = {}) {
    let summary = parsed;
    if (!summary) {
      try { summary = parse(source); } catch { summary = { accounts: [], errors: [] }; }
    }
    pendingDraft = {
      source,
      filename: String(filename || "accounts.txt").slice(0, 120),
      validCount: summary?.accounts?.length || 0,
      errorCount: summary?.errors?.length || 0,
      expires: clock() + DRAFT_LIFETIME,
    };
    return pendingDraft;
  }
  function who(email) {
    return createHmac("sha256", idKey).update(email).digest("hex").slice(0, 32);
  }

  // --- settings / sweep / logs -------------------------------------------
  const resolvedSettingsFile = settingsFile === false ? null :
    settingsFile !== undefined ? settingsFile :
    (poolRead === listPool ? defaultSettingsFile() : false);
  const resolvedEventsFile = eventsFile === false ? null :
    eventsFile !== undefined ? eventsFile :
    (poolRead === listPool ? join(poolDir(), "pool-events.jsonl") : false);

  async function readSettingsForGui() {
    return normalizeSettings(await readSettings({ file: resolvedSettingsFile }));
  }
  async function writeSettingsForGui(next) {
    return writeSettings(next, { file: resolvedSettingsFile });
  }

  let sweepController = null;
  let activeOAuth = null;
  function cancelActiveOAuth() {
    if (!activeOAuth) return;
    try { activeOAuth.cancel(); } catch {}
    activeOAuth = null;
  }
  function sweepStatus() {
    return {
      running: Boolean(sweepController?.isRunning?.()),
      scheduled: Boolean(sweepController),
    };
  }

  /** Tail of the JSONL event log, newest last. Never throws. */
  async function readEventLog(limit) {
    if (!resolvedEventsFile) return [];
    let raw;
    try { raw = await readFile(resolvedEventsFile, "utf8"); }
    catch { return []; }
    return raw.split("\n")
      .filter((line) => line.trim())
      .slice(-limit)
      .map((line) => {
        try { return JSON.parse(line); } catch { return null; }
      })
      .filter(Boolean);
  }

  function startSweeper() {
    if (!startSweep) return;
    sweepController = startQuotaSweep({
      readSettings: readSettingsForGui,
      poolRead,
      probe: probeQuota,
      record: (entry) => recordPoolEvent(entry, { file: resolvedEventsFile }),
      statsTarget: resolvedStatsTarget,
      isBusy: () => activeJob?.state === "running",
      onSweepComplete: () => reapIdleImageWorkers(),
    });
  }
  function stopSweeper() {
    sweepController?.stop?.();
    sweepController = null;
  }

  function openSession() {
    prune();
    const id = randomBytes(32).toString("hex");
    const s = { expires: clock() + SESSION_LIFETIME, draft: null, job: null };
    sessions.set(id, s);
    void persistSessions();
    return id;
  }
  function session(request) {
    const id = request.headers["x-gptfree-session"];
    if (typeof id !== "string" || id.length !== 64) return null;
    const s = sessions.get(id);
    if (!s || s.expires <= clock()) return null;
    s.expires = clock() + SESSION_LIFETIME;
    return s;
  }
  const server = createServer(async (req, res) => {
    const origin = req.headers.origin;
    setHeaders(res, origin);
    // The import GUI only lives in Magpie's sandboxed plugin frame.
    // Its requests have Origin: null; never trust a regular website.
    const local = "http://127.0.0.1:" + server.address()?.port;
    const allowedOrigin = !origin || origin === "null";
    if (req.headers.host !== new URL(local).host) return deny(res, 403, "Invalid local service host");
    const uri = new URL(req.url || "/", local);
    const route = uri.pathname;
    if (req.method === "OPTIONS") {
      if (!allowedOrigin) return deny(res);
      res.writeHead(204); res.end(); return;
    }
    if (!allowedOrigin) return deny(res);
    if (route === "/ui" && req.method === "GET") {
      // Never expose a provider-login ticket URL: native Providers uses
      // the OS file picker instead of navigating to a browser.
      if (uri.searchParams.has("ticket"))
        return deny(res, 410, "浏览器导入入口已废弃，请在 Magpie 内选择文件");
      const id = openSession();
      const source = await readFile(join(root, "dashboard.html"), "utf8");
      const html = source.replace("__GPTFREE_SESSION__", id)
        .replace("__GPTFREE_ENTRY_MODE__", "sidebar");
      // A sandboxed page has an opaque origin. Safari/WebKit does not
      // reliably resolve 'self' from one, so explicitly name the loopback
      // server as well. Magpie web expands 'self' to its protected page
      // service proxy URL in its own response policy.
      const local = "http://127.0.0.1:" + server.address().port;
      res.setHeader("Content-Security-Policy",
        "default-src 'none'; script-src 'self' " + local + "; " +
        "style-src 'self' " + local + " 'unsafe-inline'; " +
        "connect-src 'self' " + local + "; img-src 'self' " + local + " data:; " +
        "font-src 'self' " + local + "; base-uri 'none'; object-src 'none'; form-action 'none'");
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
      return;
    }
    if (route === "/assets/app.js" || route === "/assets/style.css") {
      if (req.method !== "GET") return deny(res, 405, "Method not allowed");
      const file = route === "/assets/app.js" ? "app.js" : "style.css";
      res.writeHead(200, {
        "Content-Type": file.endsWith(".js") ?
          "text/javascript; charset=utf-8" : "text/css; charset=utf-8",
      });
      res.end(await readFile(join(root, file)));
      return;
    }
    if (!route.startsWith("/api/")) return deny(res, 404, "Not found");
    await loadSessions();
    const s = session(req);
    // A page open across a plugin-host restart resumes with a fresh session
    // instead of dead-ending on an error banner for the rest of the hour.
    if (!s) return deny(res, 403, "GUI session expired; reopen the plugin page");
    if (req.method === "POST" &&
        (!req.headers["content-type"]?.startsWith("application/json") ||
         origin !== "null"))
      return deny(res, 403, "Secure GUI request required");
    try {
      if (route === "/api/draft" && req.method === "GET") {
        prune();
        if (!pendingDraft || pendingDraft.expires <= clock()) {
          pendingDraft = null;
          return json(res, 200, { hasDraft: false });
        }
        const draft = pendingDraft;
        pendingDraft = null;
        return json(res, 200, {
          hasDraft: true,
          filename: draft.filename,
          text: draft.source,
          validCount: draft.validCount,
          errorCount: draft.errorCount,
        });
      }
      if (route === "/api/sync" && req.method === "POST") {
        if (!poolChange) return json(res, 200, { synced: false, connected: false, count: 0 });
        const updated = await poolChange();
        return json(res, 200, {
          synced: true,
          connected: updated?.connected === true,
          count: Number(updated?.count || 0),
        });
      }
      if (route === "/api/preview" && req.method === "POST") {
        if (activeJob?.state === "running") return deny(res, 409, "An import is in progress");
        const data = await bodyJSON(req);
        if (typeof data?.text !== "string") return deny(res, 400, "Choose a TXT file");
        const parsed = parse(data.text);
        const summary = previewOf(parsed);
        s.draft = {
          source: data.text,
          expires: clock() + DRAFT_LIFETIME,
          count: parsed.accounts.length,
          invalid: parsed.errors.length,
        };
        s.job = null;
        return json(res, 200, { ...summary, expiresIn: DRAFT_LIFETIME / 1000 });
      }
      if (route === "/api/start" && req.method === "POST") {
        const data = await bodyJSON(req);
        if (!s.draft || s.draft.expires <= clock())
          return deny(res, 410, "Preview expired: select TXT again");
        const skipInvalid = data?.skipInvalid === true;
        if (!s.draft.count || (s.draft.invalid > 0 && !skipInvalid))
          return deny(res, 422, "Fix TXT validation errors before importing");
        if (data?.consent !== true) return deny(res, 403, "Account ownership confirmation required");
        if ((data?.mode ?? "pool") !== "pool")
          return deny(res, 400, "已移除 Codex CLI 导入模式，请使用 GPT号池");
        const proxyCheck = validateProxyUrl(data?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        if (activeJob?.state === "running") return deny(res, 409, "Another import is running");
        const draft = s.draft;
        s.draft = null;
        pendingDraft = null;
        const controller = new AbortController();
        const job = {
          id: randomBytes(16).toString("hex"),
          state: "running", mode: "pool", started: clock(),
          total: draft.count, done: 0, added: 0, reused: 0,
          failed: 0, events: [], eventSeq: 0, controller, result: null,
          providerConnected: null, providerCount: null,
        };
        activeJob = job;
        recentJob = job;
        s.job = job;
        // Respond immediately. Account OAuth and browser work asynchronously.
        queueMicrotask(async () => {
          const coalescedSync = createCoalescedCaller(() => poolChange?.());
          try {
            const answer = await batch({
              file: "gui-upload",
              read: async () => draft.source,
              mode: job.mode,
              consent: true,
              skipInvalid,
              proxy: proxyCheck.proxy,
              signal: controller.signal,
              ...(statsStore !== undefined ? { statsStore: resolvedStatsTarget.statsStore } : {}),
              ...(statsFile !== undefined ? { statsFile: resolvedStatsTarget.statsFile } : {}),
              onProgress: (event) => {
                if (job.state !== "running" || controller.signal.aborted) return;
                if (["added", "token_reused", "failed"].includes(event.state)) job.done++;
                if (event.state === "added" || event.state === "token_reused") {
                  job.added++;
                  if (draft.count > 1 && job.added > 1 && poolChange) {
                    void coalescedSync.trigger();
                  }
                }
                if (event.state === "token_reused") job.reused++;
                if (event.state === "failed") job.failed++;
                job.events.push({ ...event, seq: ++job.eventSeq, at: clock() });
                if (job.events.length > 250) job.events.shift();
              },
            });
            await coalescedSync.wait();
            job.result = {
              total: answer.total,
              added: answer.added, reused: answer.reused,
              failed: answer.failed?.length || 0,
              duplicates: answer.duplicates || 0,
              invalid: answer.invalid?.length || 0,
            };
            job.added = answer.added;
            job.reused = answer.reused;
            job.failed = answer.failed?.length || 0;
            // Successful pool imports must automatically connect all pooled
            // accounts in Magpie Providers.
            if (job.mode === "pool" && answer.added > 0 && poolChange) {
              try {
                const updated = await poolChange();
                job.providerConnected = updated?.connected === true;
                job.providerCount = Number(updated?.count ?? answer.added);
                if (!job.providerConnected)
                  job.message = "账号已导入，但 Magpie 本地号池暂未连接，请检查本地存储状态";
              } catch {
                job.providerConnected = false;
                job.message = "账号已入池，但 Magpie Provider 状态同步失败；请重新打开插件查看";
              }
            }
            job.state = controller.signal.aborted ? "canceled" : "completed";
          } catch {
            await coalescedSync.wait();
            if (job.added > 0 && poolChange) {
              try {
                const partial = await poolChange();
                job.providerConnected = partial?.connected === true;
                job.providerCount = Number(partial?.count ?? job.added);
              } catch {}
            }
            job.state = controller.signal.aborted ? "canceled" : "error";
            job.message = controller.signal.aborted ?
              "导入已取消" : "导入进程遇到错误；请检查本机 Magpie 与网络/代理配置";
          } finally {
            if (activeJob === job) activeJob = null;
          }
        });
        return json(res, 202, { jobId: job.id, state: "running" });
      }
      if (route === "/api/status" && req.method === "GET") {
        // A new Magpie page session can resume the currently running job.
        // No secrets are in progress events, and the endpoint still requires
        // the page's random capability.
        if (!s.job && activeJob?.state === "running") s.job = activeJob;
        else if (!s.job && recentJob && clock() - recentJob.started < 30 * 60 * 1000)
          s.job = recentJob;
        const job = s.job;
        if (!job) return json(res, 200, { state: "idle" });
        return json(res, 200, {
          id: job.id, state: job.state, mode: job.mode,
          total: job.total, done: job.done, added: job.added,
          reused: job.reused, failed: job.failed,
          result: job.result, message: job.message || "",
          providerConnected: job.providerConnected, providerCount: job.providerCount ?? null,
          events: job.events,
        });
      }
      if (route === "/api/cancel" && req.method === "POST") {
        if (s.job?.state !== "running") return deny(res, 409, "No import in progress");
        s.job.controller.abort();
        return json(res, 200, { cancelRequested: true });
      }
      if (route === "/api/accounts" && req.method === "GET") {
        return json(res, 200, await buildAccountsSnapshot());
      }
      if (route === "/api/export/cpa" && req.method === "POST") {
        // The archive holds plaintext access tokens: write it 0600 next to the
        // vault instead of streaming it through the sandboxed page, and never
        // put credentials in the response.
        const rows = await poolRead();
        const { zip, files, skipped, webOnly } = buildCpaZip(rows, { now: new Date(clock()) });
        const dir = resolvedExportDir;
        await mkdir(dir, { recursive: true, mode: 0o700 });
        const stamp = new Date(clock()).toISOString().replace(/[:.]/g, "-").slice(0, 19);
        const file = join(dir, `gptfree-cpa-${stamp}.zip`);
        await writeFile(file, zip, { mode: 0o600 });
        const accounts = files.length - 1;
        return json(res, 200, {
          ok: true, path: file, accounts, skipped, webOnly, bytes: zip.length,
          ...(accounts === 0 ? {
            warning: "号池里没有 CPA Codex 可用的账号：" +
              webOnly + " 个 Platform Web token 对 /codex/responses 返回 401，未导出",
          } : {}),
        });
      }
      if (route === "/api/stats" && req.method === "GET") {
        const snap = await buildAccountsSnapshot();
        return json(res, 200, {
          total: snap.total,
          softCapPercent: snap.softCapPercent,
          stickySlots: snap.stickySlots,
          channelStats: snap.channelStats,
          summary: snap.quotaStats,
          quotaStats: snap.quotaStats,
          accounts: snap.accounts,
        });
      }
      if (route === "/api/accounts/refresh" && req.method === "POST") {
        if (activeJob?.state === "running")
          return deny(res, 409, "批量导入正在运行，请等待完成后再检测刷新");
        const input = await bodyJSON(req);
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        // The background renewer reuses the last proxy picked here.
        await writeAutoRefreshSettings({ proxy: proxyCheck.proxy }).catch(() => {});
        const rows = await poolRead();
        const rowById = new Map();
        for (const r of rows) {
          const id = who(r.email);
          accountIds.set(id, r.email);
          rowById.set(id, r);
        }
        let targets;
        if (input?.abnormalOnly === true) {
          const preSnap = await buildAccountsSnapshot();
          const abnormalSlots = new Set(
            preSnap.accounts
              .filter((a) => a.tokenState !== "unexpired_unverified" || a.quotaStatus === "error" || a.quotaStatus === "unavailable" || a.quotaStatus === "needs_renew" || a.cooldownExpired)
              .map((a) => a.slotTag),
          );
          targets = rows.filter((r) => typeof r?.email === "string" && abnormalSlots.has(accountSlotTag(r.email)));
        } else if (input?.all === true) {
          targets = rows;
        } else if (Array.isArray(input?.ids) && input.ids.length > 0) {
          targets = input.ids.map((id) => rowById.get(String(id || ""))).filter(Boolean);
          if (!targets.length) return deny(res, 404, "Account not found; refresh list");
        } else if (typeof input?.id === "string" && input.id) {
          const target = rowById.get(input.id);
          if (!target) return deny(res, 404, "Account not found; refresh list");
          targets = [target];
        } else {
          return deny(res, 400, "请指定要检测刷新的账号");
        }
        const quotaOnly = input?.quotaOnly === true;
        const refreshAbort = new AbortController();
        const onResClose = () => {
          if (!res.writableEnded) refreshAbort.abort();
        };
        res.once("close", onResClose);
        let results;
        try {
          results = await runBoundedOrdered(targets, REFRESH_CONCURRENCY, async (row) => {
            const refreshOpts = {
              proxy: proxyCheck.proxy,
              forceRenew: input?.force === true,
              signal: refreshAbort.signal,
            };
            if (refreshAccount === refreshPoolAccount) {
              refreshOpts.includeQuota = true;
              refreshOpts.quotaOnly = quotaOnly;
              if (resolvedStatsTarget.statsStore) refreshOpts.statsStore = resolvedStatsTarget.statsStore;
              if (resolvedStatsTarget.statsFile !== undefined) refreshOpts.statsFile = resolvedStatsTarget.statsFile;
              if (runWorker) refreshOpts.runWorker = runWorker;
            }
            const outcome = await refreshAccount(row, refreshOpts);
            return {
              id: who(row.email),
              email: safeAccountName(row.email),
              ok: outcome?.ok === true,
              status: outcome?.status || "failed",
              renewed: outcome?.renewed === true,
              tokenState: outcome?.tokenState || null,
              reason: outcome?.reason ? String(outcome.reason).slice(0, 180) : "",
              ...(outcome?.quotaOk !== undefined ? { quotaOk: outcome.quotaOk === true } : {}),
              ...(outcome?.imageQuota !== undefined ? { imageQuota: outcome.imageQuota } : {}),
              ...(outcome?.quotaResetAt !== undefined ? { quotaResetAt: outcome.quotaResetAt } : {}),
              ...(outcome?.planType !== undefined ? { planType: outcome.planType } : {}),
              ...(outcome?.quotaError ? { quotaError: sanitizeStatsMessage(outcome.quotaError) } : {}),
            };
          }, refreshAbort.signal);
        } finally {
          res.off("close", onResClose);
        }
        let valid = 0, renewed = 0, failed = 0, quotaChecked = 0, quotaFailed = 0;
        for (const r of results) {
          if (r.status === "valid") valid++;
          else if (r.status === "renewed") renewed++;
          else failed++;
          if (r.quotaOk === true) quotaChecked++;
          else if (r.quotaOk === false) quotaFailed++;
        }
        let providerConnected = null;
        if ((renewed > 0 || (valid > 0 && !quotaOnly)) && poolChange) {
          try {
            const sync = await poolChange();
            providerConnected = sync?.connected === true;
          } catch {
            providerConnected = null;
          }
        }
        const snap = await buildAccountsSnapshot();
        return json(res, 200, {
          total: results.length,
          valid, renewed, failed,
          quotaChecked, quotaFailed,
          providerConnected,
          quotaStats: snap.quotaStats,
          accounts: snap.accounts,
          results,
        });
      }
      if (route === "/api/settings" && req.method === "GET") {
        const settings = await readSettingsForGui();
        return json(res, 200, {
          settings,
          strategies: ROTATION_STRATEGIES.map((id) => ({ id, ...STRATEGY_LABELS[id] })),
          sweep: sweepStatus(),
        });
      }
      if (route === "/api/settings" && req.method === "POST") {
        const input = await bodyJSON(req);
        const next = mergeSettings(await readSettingsForGui(), input);
        await writeSettingsForGui(next);
        // The rotation cache in codex-pool uses a short TTL; drop it so the
        // very next image request follows the new strategy.
        try { invalidateRotationCache?.(); } catch {}
        return json(res, 200, {
          saved: true,
          settings: next,
          strategies: ROTATION_STRATEGIES.map((id) => ({ id, ...STRATEGY_LABELS[id] })),
          sweep: sweepStatus(),
        });
      }
      if (route === "/api/sweep/run" && req.method === "POST") {
        if (!sweepController) return deny(res, 409, "定时巡检未启动");
        if (sweepController.isRunning()) return deny(res, 409, "巡检正在进行中");
        const summary = await sweepController.runNow();
        const snap = await buildAccountsSnapshot();
        return json(res, 200, { ...summary, quotaStats: snap.quotaStats, accounts: snap.accounts });
      }
      if (route === "/api/logs" && req.method === "GET") {
        const limit = clampLogLimit(uri.searchParams.get("limit"));
        const events = await readEventLog(limit);
        return json(res, 200, { events, limit });
      }
      if (route === "/api/priority" && req.method === "POST") {
        const input = await bodyJSON(req);
        const email = accountIds.get(input?.id);
        if (!email) return deny(res, 404, "Account not found; refresh list");
        if (typeof input?.priority !== "boolean") return deny(res, 400, "缺少 priority 布尔参数");
        const slotTag = accountSlotTag(email);
        const current = await readSettingsForGui();
        const next = togglePrioritySlot(current, slotTag, input.priority);
        await writeSettingsForGui(next);
        try { invalidateRotationCache?.(); } catch {}
        return json(res, 200, {
          ok: true,
          id: input.id,
          slotTag,
          priority: input.priority,
          prioritySlots: next.rotation.prioritySlots,
          priorityCount: next.rotation.prioritySlots.length,
        });
      }
      if (route === "/api/oauth/start" && req.method === "POST") {
        const input = await bodyJSON(req);
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        cancelActiveOAuth();
        const flow = await oauthStart({
          proxy: proxyCheck.proxy,
          save: poolWrite,
          onComplete: async ({ record, planType } = {}) => {
            if (poolChange) {
              try { await poolChange(); } catch {}
            }
            if (record && typeof probeQuota === "function") {
              try {
                const probe = await probeQuota(record, {
                  proxy: proxyCheck.proxy,
                  ...resolvedStatsTarget,
                  signal: AbortSignal.timeout(12_000),
                });
                if (probe?.ok) {
                  return {
                    imageQuota: typeof probe.imageQuota === "number" ? probe.imageQuota : (probe.rateLimited ? 0 : null),
                    planType: probe.planType || planType || null,
                    quotaChecked: true,
                  };
                }
              } catch {}
            }
            return {};
          },
        });
        activeOAuth = flow;
        return json(res, 200, { active: true, ...flow.status() });
      }
      if (route === "/api/oauth/status" && req.method === "GET") {
        if (!activeOAuth) return json(res, 200, { active: false, state: "idle" });
        const st = activeOAuth.status();
        return json(res, 200, { active: st.state === "waiting" || st.state === "exchanging", ...st });
      }
      if (route === "/api/oauth/open" && req.method === "POST") {
        if (!activeOAuth) return deny(res, 409, "当前没有进行中的网页授权会话，请先生成授权链接");
        const st = activeOAuth.status();
        if (st.state !== "waiting") return deny(res, 409, "当前网页授权会话已结束，请重新生成授权链接");
        try {
          openUrl(st.url);
          return json(res, 200, { opened: true });
        } catch (err) {
          return deny(res, 400, err?.message || "无法自动打开浏览器，请复制链接手动打开");
        }
      }
      if (route === "/api/oauth/callback" && req.method === "POST") {
        if (!activeOAuth) return deny(res, 409, "当前没有等待回调的网页授权会话，请先生成授权链接");
        const input = await bodyJSON(req);
        const raw = typeof input?.callbackUrl === "string" ? input.callbackUrl : "";
        const result = await activeOAuth.submitCallback(raw);
        return json(res, 200, { active: false, ...result });
      }
      if (route === "/api/oauth/cancel" && req.method === "POST") {
        cancelActiveOAuth();
        return json(res, 200, { active: false, state: "canceled" });
      }
      if (route === "/api/accounts/ping" && req.method === "POST") {
        const input = await bodyJSON(req);
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const rows = await poolRead();
        if (!rows.length) return deny(res, 409, "号池暂无账号，请先导入账号后再测速");
        let preferredSlot = "";
        let targetChannel = "auto";
        if (typeof input?.id === "string" && input.id) {
          const found = rows.find((r) => typeof r?.email === "string" && who(r.email) === input.id);
          if (!found) return deny(res, 404, "Account not found; refresh list");
          preferredSlot = accountSlotTag(found.email);
          targetChannel = isWebOnlyToken(found.accessToken) ? "web" : "codex";
        } else {
          const hasCodex = rows.some((r) => r?.accessToken && !isWebOnlyToken(r.accessToken));
          targetChannel = hasCodex ? "codex" : "web";
        }
        const model = targetChannel === "codex" ? "gpt-5.4" : "gpt-5.6-luna";
        const startedAt = Date.now();
        let ttftMs = null;
        let previewText = "";
        const pingAbort = AbortSignal.timeout(25_000);
        const pingRes = await poolFetch(`${CODEX_BASE}/responses`, {
          method: "POST",
          signal: pingAbort,
          body: JSON.stringify({
            model,
            input: "Reply with the single word Pong.",
            stream: true,
          }),
        }, {
          read: async () => rows,
          preferredSlot,
          proxy: proxyCheck.proxy,
          ...(fetcher ? { fetcher } : {}),
          ...(webTextRunner ? { webTextRunner } : {}),
          ...(statsStore !== undefined ? { statsStore: resolvedStatsTarget.statsStore } : {}),
          ...(statsFile !== undefined ? { statsFile: resolvedStatsTarget.statsFile } : {}),
        });
        if (!pingRes.ok) {
          let errMsg = `HTTP ${pingRes.status}`;
          try {
            const errJson = await pingRes.json();
            if (errJson?.error?.message) errMsg = sanitizeStatsMessage(errJson.error.message, 140);
          } catch {}
          return json(res, 200, {
            ok: false,
            status: pingRes.status,
            channel: targetChannel,
            model,
            totalMs: Date.now() - startedAt,
            error: errMsg,
          });
        }
        if (pingRes.body && typeof pingRes.body.getReader === "function") {
          const reader = pingRes.body.getReader();
          const decoder = new TextDecoder();
          let buf = "";
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            if (ttftMs === null && buf.includes("output_text.delta")) {
              ttftMs = Date.now() - startedAt;
            }
            const deltaMatches = buf.matchAll(/"delta":"([^"]*)"/g);
            let combined = "";
            for (const m of deltaMatches) combined += m[1];
            if (combined) previewText = combined.slice(0, 32);
            if (ttftMs !== null && (previewText.length >= 4 || buf.includes("response.completed"))) {
              try { await reader.cancel(); } catch {}
              break;
            }
          }
        }
        const totalMs = Date.now() - startedAt;
        if (ttftMs === null) ttftMs = totalMs;
        const snap = await buildAccountsSnapshot();
        return json(res, 200, {
          ok: true,
          channel: targetChannel,
          model,
          ttftMs,
          totalMs,
          reply: sanitizeStatsMessage(previewText || "Pong", 32),
          stickySlots: snap.stickySlots,
        });
      }
      if (route === "/api/remove-batch" && req.method === "POST") {
        const input = await bodyJSON(req);
        const snap = await buildAccountsSnapshot();
        const rows = await poolRead();
        const emailById = new Map();
        for (const r of rows) {
          if (typeof r?.email === "string") emailById.set(who(r.email), r.email);
        }
        const toRemoveEmails = [];
        if (input?.mode === "invalid") {
          for (const a of snap.accounts) {
            if (a.tokenState === "missing" || a.tokenState === "invalid" || a.quotaStatus === "unavailable") {
              const email = emailById.get(a.id);
              if (email) toRemoveEmails.push(email);
            }
          }
        } else if (Array.isArray(input?.ids)) {
          for (const rawId of input.ids) {
            const email = emailById.get(String(rawId || ""));
            if (email) toRemoveEmails.push(email);
          }
        } else {
          return deny(res, 400, "请指定要批量移除的账号或清理模式");
        }
        if (!toRemoveEmails.length) {
          return json(res, 200, { removed: 0, remaining: rows.length, providerConnected: rows.length > 0 });
        }
        if (typeof poolRemoveMany === "function") {
          await poolRemoveMany(toRemoveEmails);
        } else if (poolRemove === removePool && poolRead === listPool) {
          await removeManyPool(toRemoveEmails);
        } else {
          for (const email of toRemoveEmails) await poolRemove(email);
        }
        let curSettings = await readSettingsForGui();
        let priorityChanged = false;
        for (const email of toRemoveEmails) {
          const slotTag = accountSlotTag(email);
          await removeAccountStats(email, resolvedStatsTarget).catch(() => {});
          if (curSettings.rotation.prioritySlots.includes(slotTag)) {
            curSettings = togglePrioritySlot(curSettings, slotTag, false);
            priorityChanged = true;
          }
        }
        if (priorityChanged) {
          await writeSettingsForGui(curSettings).catch(() => {});
          try { invalidateRotationCache?.(); } catch {}
        }
        let providerConnected = null;
        let connectionError = false;
        if (poolChange) {
          try {
            const sync = await poolChange();
            providerConnected = sync?.connected === true;
          } catch {
            connectionError = true;
          }
        }
        const afterSnap = await buildAccountsSnapshot();
        return json(res, 200, {
          removed: toRemoveEmails.length,
          remaining: afterSnap.total,
          providerConnected,
          connectionError,
          accounts: afterSnap.accounts,
          channelStats: afterSnap.channelStats,
          quotaStats: afterSnap.quotaStats,
        });
      }
      if (route === "/api/remove" && req.method === "POST") {
        const input = await bodyJSON(req);
        const email = accountIds.get(input?.id);
        if (!email) return deny(res, 404, "Account not found; refresh list");
        const slotTag = accountSlotTag(email);
        await poolRemove(email);
        await removeAccountStats(email, resolvedStatsTarget).catch(() => {});
        const curSettings = await readSettingsForGui();
        if (curSettings.rotation.prioritySlots.includes(slotTag)) {
          await writeSettingsForGui(togglePrioritySlot(curSettings, slotTag, false)).catch(() => {});
          try { invalidateRotationCache?.(); } catch {}
        }
        accountIds.delete(input.id);
        // Removing the last account must sign out the linked provider too;
        // removing one of several must leave the pool connected.
        let providerConnected = null;
        let connectionError = false;
        if (poolChange) {
          try {
            const sync = await poolChange();
            providerConnected = sync?.connected === true;
          } catch {
            connectionError = true;
          }
        }
        return json(res, 200, { removed: true, providerConnected, connectionError });
      }
      return deny(res, 404, "Not found");
    } catch (err) {
      const status = Number.isInteger(err?.status) ? err.status : 422;
      // Never relay raw upstream/FS exceptions: they may expose credentials.
      const message = err?.status ? err.message :
        route === "/api/preview" ? "TXT 校验失败；请检查文件格式、大小和账号数量" :
        "操作失败；请检查账号池文件权限或本地服务";
      json(res, status, { error: message });
    }
  });
  return {
    server, sessions,
    setOnPoolChange(callback) { poolChange = callback; },
    async stageDraft(file) {
      let source;
      try { source = await readFile(file, "utf8"); }
      catch { throw new Error("无法读取选中的 TXT 文件"); }
      const parsed = parse(source);
      const filename = basename(file);
      stagePendingDraft(source, { filename, parsed });
      return {
        filename,
        count: parsed.accounts.length,
        errors: parsed.errors.length,
        firstError: parsed.errors[0] || null,
      };
    },
    /**
     * Providers -> GPTFree calls an OS-native file dialog, then imports in
     * the plugin host. No web page is opened. The progress is visible in
     * the SAME Magpie sidebar GUI, through /api/status.
     *
     * The sign-in returns on FIRST successful account; the rest can keep
     * importing in the background. The hook never returns a credential.
     */
    async startNativeImport(file, { signal, mode = "pool", skipInvalid = false, onFirstAccount = null } = {}) {
      if (mode !== "pool") throw new Error("Providers 入口仅支持独立 Token 号池");
      if (activeJob?.state === "running") throw new Error("已有批量导入任务正在运行，请在左侧菜单「GPT号池」页面查看进度");
      // Validate before launching any browser or calling upstream.
      let source;
      try { source = await readFile(file, "utf8"); }
      catch { throw new Error("无法读取选中的 TXT 文件"); }
      const parsed = parse(source);
      const filename = basename(file);
      if (parsed.accounts.length === 0 || (parsed.errors.length > 0 && !skipInvalid)) {
        stagePendingDraft(source, { filename, parsed });
        const firstErr = parsed.errors[0];
        const detail = firstErr ? `（第 ${firstErr.line} 行：${firstErr.reason}）` : "";
        throw new Error(
          parsed.errors.length > 0
            ? `账号 TXT 格式不正确，共 ${parsed.errors.length} 行错误${detail}；已自动暂存到左侧菜单「GPT号池」文本框，打开即可编辑或跳过错误行导入`
            : "账号 TXT 格式无效或为空，已预加载到左侧菜单「GPT号池」文本框检查"
        );
      }
      pendingDraft = null;
      const controller = new AbortController();
      const onAbort = () => controller.abort();
      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) controller.abort();
      const job = {
        id: randomBytes(16).toString("hex"),
        state: "running", mode: "pool", started: clock(),
        total: parsed.accounts.length, done: 0, added: 0,
        reused: 0, failed: 0, events: [], eventSeq: 0,
        controller, result: null, providerConnected: null, providerCount: null,
      };
      activeJob = job;
      recentJob = job;
      let resolveFirst;
      const first = new Promise(resolve => { resolveFirst = resolve; });
      let settled = false;
      const settleFirst = (result) => {
        if (settled) return;
        settled = true;
        resolveFirst(result);
      };
      queueMicrotask(async () => {
        const coalescedSync = createCoalescedCaller(() => poolChange?.());
        try {
          const answer = await batch({
            file, mode: "pool", consent: true, skipInvalid,
            signal: controller.signal, read: async () => source,
            ...(statsStore !== undefined ? { statsStore: resolvedStatsTarget.statsStore } : {}),
            ...(statsFile !== undefined ? { statsFile: resolvedStatsTarget.statsFile } : {}),
            onProgress: (event) => {
              if (job.state !== "running") return;
              if (["added", "token_reused", "failed"].includes(event.state)) job.done++;
              if (["added", "token_reused"].includes(event.state)) {
                job.added++;
                const slotTag = typeof event.slotTag === "string" ? event.slotTag : "";
                const label = typeof event.accountLabel === "string" ? event.accountLabel :
                  typeof event.email === "string" ? event.email : "";
                if (!settled) {
                  try { onFirstAccount?.({ slotTag, label }); } catch {}
                  // The provider can be signed in now; no second login step.
                  settleFirst({ ok: true, slotTag, label });
                } else if (parsed.accounts.length > 1 && poolChange) {
                  void coalescedSync.trigger();
                }
              }
              if (event.state === "token_reused") job.reused++;
              if (event.state === "failed") job.failed++;
              job.events.push({ ...event, seq: ++job.eventSeq, at: clock() });
              if (job.events.length > 250) job.events.shift();
            },
          });
          await coalescedSync.wait();
          job.result = {
            total: answer.total, added: answer.added, reused: answer.reused,
            failed: answer.failed?.length || 0, duplicates: answer.duplicates || 0,
            invalid: answer.invalid?.length || 0,
          };
          job.added = answer.added;
          job.reused = answer.reused;
          job.failed = answer.failed?.length || 0;
          if (answer.added > 0 && poolChange) {
            try {
              const linked = await poolChange();
              job.providerConnected = linked?.connected === true;
              job.providerCount = Number(linked?.count ?? answer.added);
            } catch { job.providerConnected = false; }
          }
          settleFirst(answer.added ? { ok: true } : {
            ok: false, error: "没有账号成功入池；请在左侧菜单「GPT号池」页面查看失败原因",
          });
          job.state = controller.signal.aborted ? "canceled" : "completed";
        } catch {
          await coalescedSync.wait();
          if (job.added > 0 && poolChange) {
            try {
              const linked = await poolChange();
              job.providerConnected = linked?.connected === true;
              job.providerCount = Number(linked?.count ?? job.added);
            } catch {}
          }
          settleFirst({ ok: false, error: controller.signal.aborted ?
            "批量导入已取消" : "导入失败，请在左侧菜单「GPT号池」页面查看详情" });
          job.state = controller.signal.aborted ? "canceled" : "error";
          job.message = controller.signal.aborted ? "已取消" : "账号导入任务失败";
        } finally {
          signal?.removeEventListener("abort", onAbort);
          source = "";
          if (activeJob === job) activeJob = null;
        }
      });
      return { jobId: job.id, first, cancel: () => controller.abort() };
    },
    async listen() {
      // A non-loopback bind would expose password/TOTP import to the LAN.
      if (bind !== "127.0.0.1") throw new Error("GUI service can only bind 127.0.0.1");
      await new Promise((resolve, reject) => {
        const onListening = () => { server.off("error", failed); resolve(); };
        const failed = (e) => { server.off("listening", onListening); reject(e); };
        server.once("error", failed);
        server.once("listening", onListening);
        server.listen(port, bind);
      });
      // The sweep only starts once the service is actually serving, so a host
      // restart that fails to bind does not leave a timer behind.
      startSweeper();
      return server.address();
    },
    async close() {
      stopSweeper();
      cancelActiveOAuth();
      for (const s of sessions.values()) s.job?.controller?.abort();
      reapIdleImageWorkers();
      reapIdleTextWorkers();
      if (server.listening) {
        await new Promise((resolve) => server.close(resolve));
      }
      await savingSessions.catch(() => {});
    },
    get listening() { return server.listening; },
  };
}

/**
 * A Magpie plugin-host restart starts the new host while the previous one is
 * still shutting down, so the GUI port is briefly held by the old host. A
 * single bind attempt lost that race and left the sidebar page answering
 * "connection refused" (502) until the next restart. Keep retrying a busy
 * port for a bounded window; every caller shares the one attempt in flight.
 */
export const GUI_BIND_RETRY_MS = 30_000;
const GUI_BIND_RETRY_EVERY_MS = 250;

let activeService;
let starting;
let startingPort = null;
export async function startGuiServer({
  port = GUI_PORT, onPoolChange = null,
  retryFor = GUI_BIND_RETRY_MS, retryEvery = GUI_BIND_RETRY_EVERY_MS,
} = {}) {
  if (activeService?.listening && activeService.server.address()?.port === port) {
    if (onPoolChange) activeService.setOnPoolChange(onPoolChange);
    return activeService;
  }
  if (starting && startingPort === port) {
    const service = await starting;
    if (onPoolChange) service.setOnPoolChange(onPoolChange);
    return service;
  }
  startingPort = port;
  const currentAttempt = (async () => {
    const service = createGuiService({ port, onPoolChange });
    const deadline = Date.now() + retryFor;
    for (;;) {
      try {
        await service.listen();
        activeService = service;
        return service;
      } catch (err) {
        if (err?.code === "EADDRINUSE" && Date.now() < deadline) {
          await new Promise((resolve) => setTimeout(resolve, retryEvery));
          continue;
        }
        throw new Error("GPT号池 GUI service could not bind to 127.0.0.1:" + port + " (" +
          (err?.code === "EADDRINUSE" ? "port already in use" : "startup failure") + ")");
      }
    }
  })();
  starting = currentAttempt;
  try { return await currentAttempt; }
  finally {
    if (starting === currentAttempt) {
      starting = undefined;
      startingPort = null;
    }
  }
}

/**
 * Start the GUI service, retrying in the background while the port is held.
 *
 * The port is usually held by the previous plugin host, which frees it
 * once it finishes shutting down; an older Magpie instance can also keep it
 * for hours. Retrying with backoff (capped at maxDelay) brings the page
 * back as soon as the port is free instead of leaving it dead until the
 * next restart. Never blocks or fails the caller.
 */
export function startGuiServerWithRetry({
  port = GUI_PORT, onPoolChange = null, onStarted = null, onWaiting = null,
  start = startGuiServer, initialDelay = 2000, maxDelay = 60_000,
} = {}) {
  let delay = initialDelay;
  let timer = null;
  let stopped = false;
  const attempt = async () => {
    timer = null;
    if (stopped) return;
    try {
      const service = await start({ port, onPoolChange });
      if (!stopped) onStarted?.(service);
    } catch (error) {
      if (stopped) return;
      onWaiting?.(error, delay);
      timer = setTimeout(attempt, delay);
      timer.unref?.();
      delay = Math.min(maxDelay, delay * 2);
    }
  };
  const first = attempt();
  return {
    first,
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      timer = null;
    },
  };
}

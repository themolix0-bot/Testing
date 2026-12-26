// Ultima Sync for Kino TV (apiVersion 14)
// Real-time cross-device sync provider using the user's own Firebase Realtime Database,
// modeled directly after CloudStream's Ultima Sync (phisher98/cloudstream-extensions-phisher).
//
// Database layout (matches Ultima Sync's exact security rules):
//   { "rules": { "sync": { "$syncKey": { ".read": true, ".write": true } } } }
//
//   /sync/<syncKey>/kino/blob.json           -> { blob, version, hash, updatedAt, deviceId, deviceName, sizeBytes }
//   /sync/<syncKey>/kino/meta.json           -> lightweight metadata checked by syncStatus (no 4 MiB download)
//   /sync/<syncKey>/kino/devices/<id>.json   -> registered devices + remote kick/sign-out flag
//
// Note on encryption & trust:
// Kino compresses and encrypts the full snapshot (AES-256-GCM) with a key derived (HKDF-SHA256)
// from `syncKey` (manifest: sync.keySecret). Because this plugin and Firebase can access `syncKey`,
// Kino's consent screen states this in red. Keep your Sync Key private and random.

const MIN_KEY_LEN = 16;
const MAX_KEY_LEN = 128;
const SYNC_KEY_RE = /^[A-Za-z0-9_-]+$/;
const STORAGE_DEVICE_ID = "ultima_device_id";
const STORAGE_LAST_REMOTE_VER = "ultima_last_remote_version";
const STORAGE_RESOLVED_URL = "ultima_resolved_firebase_url";
const TICK_MS = 10000;
const FIREBASE_RULES = '{ "rules": { "sync": { "$syncKey": { ".read": true, ".write": true } } } }';

const es = () => !String(kino.lang || "es").toLowerCase().startsWith("en");
const t = (esText, enText) => (es() ? esText : enText);
const isTv = () => String(kino.device || "").toLowerCase() === "tv";
const onlyCurrentOpen = (step) => (step.state === "current" ? step : { ...step, children: [] });

// --- Secret scrubbing & typed errors ---

function scrub(text) {
  let s = String(text == null ? "" : text);
  const key = String(kino.config.get("syncKey") || "").trim();
  if (key && key.length >= 6) s = s.split(key).join("…");
  return s.replace(/\/sync\/[^/\s?#"']+/g, "/sync/…");
}

function fail(code, detail, say) {
  const d = scrub(detail).slice(0, 200);
  const e = say ? kino.error(code, d, { userMessage: scrub(say) }) : kino.error(code, d);
  try { e.say = say ? scrub(say) : null; } catch (_) { /* frozen error */ }
  return e;
}

// --- Lightweight helpers (no Buffer / setTimeout / Node APIs) ---

function readStorage(key) {
  try {
    const v = kino.storage.get(key);
    return v == null ? null : String(v);
  } catch (_) {
    return null;
  }
}

function writeStorage(key, value) {
  try {
    if (value == null) kino.storage.remove(key);
    else kino.storage.set(key, String(value));
  } catch (_) { /* ignore storage quota errors */ }
}

/** Fast non-cryptographic fingerprint (FNV-1a 64-bit hex) to skip identical blobs quickly. */
function fingerprint(str) {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  const s = String(str || "");
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= (c + i) & 0xff;
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0") + "-" + s.length.toString(16);
}

/** Generates a 32-byte (64-hex) key using Kino crypto when available, else pseudo-random fallback. */
function generateSyncKey() {
  try {
    if (kino.crypto && typeof kino.crypto.randomBytes === "function") {
      const b = kino.crypto.randomBytes(32);
      if (b && b.length) {
        let out = "";
        for (let i = 0; i < b.length; i++) out += (b[i] & 0xff).toString(16).padStart(2, "0");
        return out;
      }
    }
  } catch (_) { /* fallback below */ }
  const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
  let out = "";
  for (let i = 0; i < 48; i++) out += chars[Math.floor(Math.random() * chars.length)];
  return out;
}

function getDeviceId() {
  let id = readStorage(STORAGE_DEVICE_ID);
  if (id && /^[a-zA-Z0-9_-]{8,40}$/.test(id)) return id;
  id = (isTv() ? "tv_" : "ph_") + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2, 10);
  writeStorage(STORAGE_DEVICE_ID, id);
  return id;
}

function getDeviceName() {
  const configured = String(kino.config.get("deviceName") || "").trim();
  if (configured) return configured.slice(0, 64);
  return isTv() ? t("TV Kino", "Kino TV") : t("Teléfono Kino", "Kino Phone");
}

function sanitizeKeySegment(raw) {
  const key = String(raw == null ? "" : raw).trim();
  if (!key) throw fail("auth_required", "syncKey missing", t("Falta la Sync Key.", "Sync Key is missing."));
  if (key.length < MIN_KEY_LEN) {
    throw fail(
      "auth_required",
      "syncKey too short",
      t(`La Sync Key es muy corta (mínimo ${MIN_KEY_LEN} caracteres).`, `Sync Key is too short (minimum ${MIN_KEY_LEN} characters).`)
    );
  }
  if (key.length > MAX_KEY_LEN || !SYNC_KEY_RE.test(key)) {
    throw fail(
      "auth_required",
      "syncKey invalid chars",
      t("La Sync Key solo puede contener letras, números, guiones (-) y guiones bajos (_).", "Sync Key can only contain letters, numbers, hyphens (-), and underscores (_).")
    );
  }
  return key;
}

// --- Firebase Realtime Database URL validation & regional auto-switch ---

export function normalizeFirebaseUrl(raw) {
  const text = String(raw == null ? "" : raw).trim();
  if (!text) return null;
  let u;
  try {
    u = new URL(text);
  } catch (_) {
    throw fail(
      "auth_required",
      "firebaseUrl invalid",
      t("La URL de Firebase no es válida. Debe empezar con https://", "Firebase URL is invalid. It must start with https://")
    );
  }
  if (u.protocol !== "https:") {
    throw fail(
      "auth_required",
      "firebaseUrl not https",
      t("La URL de Firebase debe usar https://.", "Firebase URL must use https://.")
    );
  }
  if (u.username || u.password || u.search || u.hash || (u.port && u.port !== "443")) {
    throw fail(
      "auth_required",
      "firebaseUrl extra parts",
      t("Pega solo la URL base de Firebase (sin parámetros ni puerto).", "Paste only the base Firebase URL (no query params or port).")
    );
  }
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  const isFirebaseHost =
    host.endsWith(".firebaseio.com") ||
    host.endsWith(".firebasedatabase.app");
  if (!isFirebaseHost) {
    throw fail(
      "auth_required",
      "firebaseUrl not firebase host",
      t(
        "La URL debe ser de Firebase Realtime Database (*.firebaseio.com o *.firebasedatabase.app).",
        "URL must be a Firebase Realtime Database (*.firebaseio.com or *.firebasedatabase.app)."
      )
    );
  }
  return "https://" + host;
}

function getEffectiveBaseUrl(configuredUrl) {
  const base = normalizeFirebaseUrl(configuredUrl);
  if (!base) return null;
  const saved = readStorage(STORAGE_RESOLVED_URL);
  if (saved && saved.startsWith("https://")) {
    const savedBase = (() => { try { return normalizeFirebaseUrl(saved); } catch (_) { return null; } })();
    const baseSub = base.replace("https://", "").split(".")[0];
    const savedSub = savedBase ? savedBase.replace("https://", "").split(".")[0] : "";
    if (savedBase && baseSub && baseSub === savedSub) return savedBase;
  }
  return base;
}

function extractRegionRedirect(status, headers, bodyText) {
  const loc = headers && (headers.location || headers.Location);
  if ((status === 301 || status === 302 || status === 307 || status === 308) && loc) {
    try { return normalizeFirebaseUrl(String(loc).split("/sync/")[0]); } catch (_) { /* ignore */ }
  }
  const m = /https:\/\/[a-z0-9.-]+\.(?:firebaseio\.com|firebasedatabase\.app)/i.exec(String(bodyText || ""));
  if (m) {
    try { return normalizeFirebaseUrl(m[0]); } catch (_) { /* ignore */ }
  }
  return null;
}

function getConfig() {
  const base = getEffectiveBaseUrl(kino.config.get("firebaseUrl"));
  if (!base) {
    throw fail("auth_required", "firebaseUrl missing", t("Falta la URL de Firebase Realtime Database.", "Firebase Realtime Database URL is missing."));
  }
  const syncKey = sanitizeKeySegment(kino.config.get("syncKey"));
  return { base, syncKey, deviceId: getDeviceId(), deviceName: getDeviceName() };
}

function dbPath(base, syncKey, subPath) {
  return `${base}/sync/${encodeURIComponent(syncKey)}/kino/${subPath}.json`;
}

// --- Firebase REST client (with regional auto-correction & ETag support) ---

async function fbFetch(base, syncKey, subPath, { method = "GET", headers = {}, body, timeoutMs = 30000 } = {}, allowRegionRetry = true) {
  const url = dbPath(base, syncKey, subPath);
  let r;
  try {
    r = await kino.fetch(url, {
      method,
      headers: {
        Accept: "application/json",
        ...headers,
      },
      body,
      redirect: "manual",
      cookies: false,
      timeoutMs,
    });
  } catch (e) {
    if (e && e.code === "host_not_allowed") {
      throw fail("auth_required", "host_not_allowed", t("Kino bloqueó la conexión a ese host de Firebase.", "Kino blocked the connection to that Firebase host."));
    }
    if (e && e.code === "too_large") {
      throw fail("unavailable", "too_large", t("La copia supera el tamaño máximo permitido (4 MiB).", "The snapshot exceeds the maximum size (4 MiB)."));
    }
    if (e && e.code === "rate_limited") throw kino.error("rate_limited", "kino.fetch rate_limited");
    throw fail("unavailable", "network error: " + (e && e.code), t("No se pudo conectar con Firebase. Revisa tu conexión a internet.", "Could not reach Firebase. Check your internet connection."));
  }

  let bodyText = "";
  const isRegionCandidate = r.status === 307 || r.status === 302 || r.status === 301 || r.status === 404;
  if (isRegionCandidate && allowRegionRetry) {
    try { bodyText = r.text(); } catch (_) { bodyText = ""; }
    const alt = extractRegionRedirect(r.status, r.headers, bodyText);
    if (alt && alt !== base) {
      writeStorage(STORAGE_RESOLVED_URL, alt);
      return fbFetch(alt, syncKey, subPath, { method, headers, body, timeoutMs }, false);
    }
  }

  if (r.status === 401 || r.status === 403) {
    throw fail(
      "auth_required",
      "permission denied",
      t(
        "Permiso denegado en Firebase. Publica las reglas de seguridad de Ultima Sync en tu Realtime Database.",
        "Permission denied by Firebase. Publish the Ultima Sync security rules in your Realtime Database."
      )
    );
  }
  if (r.status === 429) throw kino.error("rate_limited", "firebase 429");
  if (r.status === 413) {
    throw fail("unavailable", "413 payload too large", t("La copia es demasiado grande para Firebase.", "The snapshot is too large for Firebase."));
  }
  return r;
}

function etagOf(r) {
  const h = r && r.headers ? (r.headers.etag || r.headers.ETag || r.headers.Etag || "") : "";
  return String(h).trim();
}

function parseJsonSafe(r) {
  try {
    const txt = r.text();
    if (!txt || txt === "null") return null;
    return JSON.parse(txt);
  } catch (_) {
    return null;
  }
}

// --- Device registry & Remote Kick / Sign-Out (Ultima parity) ---

async function registerDevice(cfg) {
  try {
    const cur = await fbFetch(cfg.base, cfg.syncKey, `devices/${encodeURIComponent(cfg.deviceId)}`, { method: "GET", timeoutMs: 8000 });
    if (cur.status === 200) {
      const existing = parseJsonSafe(cur);
      if (existing && existing.kicked === true) {
        return { kicked: true };
      }
    }
    const payload = {
      id: cfg.deviceId,
      name: cfg.deviceName,
      kind: isTv() ? "tv" : "phone",
      lastSeen: Date.now(),
      kicked: false,
    };
    await fbFetch(cfg.base, cfg.syncKey, `devices/${encodeURIComponent(cfg.deviceId)}`, {
      method: "PUT",
      body: { json: payload },
      timeoutMs: 8000,
    });
    return { kicked: false };
  } catch (_) {
    return { kicked: false };
  }
}

async function listDevices(cfg) {
  const r = await fbFetch(cfg.base, cfg.syncKey, "devices", { method: "GET", timeoutMs: 10000 });
  if (!r.ok) return [];
  const obj = parseJsonSafe(r);
  if (!obj || typeof obj !== "object") return [];
  const list = [];
  for (const k of Object.keys(obj)) {
    const d = obj[k];
    if (d && typeof d === "object") {
      list.push({
        id: String(d.id || k),
        name: String(d.name || k),
        kind: d.kind === "tv" ? "tv" : "phone",
        lastSeen: Number(d.lastSeen) || 0,
        kicked: d.kicked === true,
      });
    }
  }
  list.sort((a, b) => b.lastSeen - a.lastSeen);
  return list;
}

async function kickDevice(cfg, targetId) {
  if (!targetId || !/^[a-zA-Z0-9_-]{1,64}$/.test(targetId)) return false;
  const r = await fbFetch(cfg.base, cfg.syncKey, `devices/${encodeURIComponent(targetId)}/kicked`, {
    method: "PUT",
    body: { json: true },
    timeoutMs: 10000,
  });
  return r.ok;
}

async function removeDevice(cfg, targetId) {
  if (!targetId || !/^[a-zA-Z0-9_-]{1,64}$/.test(targetId)) return false;
  const r = await fbFetch(cfg.base, cfg.syncKey, `devices/${encodeURIComponent(targetId)}`, {
    method: "DELETE",
    timeoutMs: 10000,
  });
  return r.ok;
}

// --- Kino Sync Provider Contract (syncPull, syncPush, syncStatus) ---

/** Reads the stored encrypted blob and version (ETag or stored version), or null if empty. */
export async function syncPull() {
  const cfg = getConfig();
  const devState = await registerDevice(cfg);
  if (devState.kicked) {
    throw fail(
      "auth_required",
      "device kicked remotely",
      t("Este aparato fue desconectado remotamente desde otro dispositivo.", "This device was remotely signed out from another device.")
    );
  }

  const r = await fbFetch(cfg.base, cfg.syncKey, "blob", {
    method: "GET",
    headers: { "X-Firebase-ETag": "true" },
    timeoutMs: 45000,
  });

  if (r.status === 404) return null;
  if (!r.ok) throw kino.error("unavailable", "firebase pull " + r.status);

  const data = parseJsonSafe(r);
  if (!data || typeof data.blob !== "string" || !data.blob) return null;

  const etag = etagOf(r);
  const version = etag || String(data.version || "");
  if (!version) throw kino.error("unavailable", "missing version in stored blob");

  writeStorage(STORAGE_LAST_REMOTE_VER, String(data.version || version));
  return { blob: data.blob, version };
}

/** Writes the encrypted blob conditionally with Firebase ETag (If-Match). HTTP 412 -> conflict. */
export async function syncPush({ blob, expectedVersion, maxBlobBytes }) {
  if (typeof blob !== "string" || !blob) throw kino.error("invalid_request", "no blob");
  const approxBytes = Math.floor((blob.length * 3) / 4);
  if (maxBlobBytes && approxBytes > maxBlobBytes + 2) {
    throw kino.error("invalid_request", "blob exceeds maxBlobBytes");
  }

  const cfg = getConfig();
  const devState = await registerDevice(cfg);
  if (devState.kicked) {
    throw fail(
      "auth_required",
      "device kicked remotely",
      t("Este aparato fue desconectado remotamente desde otro dispositivo.", "This device was remotely signed out from another device.")
    );
  }

  const now = Date.now();
  const newVer = `${now}-${cfg.deviceId}`;
  const hash = fingerprint(blob);
  const payload = {
    blob,
    version: newVer,
    hash,
    updatedAt: now,
    deviceId: cfg.deviceId,
    deviceName: cfg.deviceName,
    sizeBytes: approxBytes,
  };

  const headers = { "X-Firebase-ETag": "true" };
  if (expectedVersion && typeof expectedVersion === "string") {
    headers["If-Match"] = expectedVersion;
  } else if (expectedVersion === null) {
    headers["If-Match"] = "null_etag";
  }

  const r = await fbFetch(cfg.base, cfg.syncKey, "blob", {
    method: "PUT",
    headers,
    body: { json: payload },
    timeoutMs: 45000,
  });

  if (r.status === 412) {
    throw kino.error("conflict", "firebase etag mismatch: another device wrote first");
  }
  if (!r.ok) throw kino.error("unavailable", "firebase push " + r.status);

  const etag = etagOf(r) || newVer;
  try {
    await fbFetch(cfg.base, cfg.syncKey, "meta", {
      method: "PUT",
      body: {
        json: {
          version: newVer,
          hash,
          updatedAt: now,
          deviceId: cfg.deviceId,
          deviceName: cfg.deviceName,
          sizeBytes: approxBytes,
        },
      },
      timeoutMs: 10000,
    });
  } catch (_) { /* meta is an optimization; blob write already succeeded */ }

  writeStorage(STORAGE_LAST_REMOTE_VER, newVer);
  return { version: etag };
}

/**
 * Lightweight health & instant-change probe.
 * Never downloads the 4 MiB blob — reads only /meta.json.
 * If another device uploaded a newer version, notifies Kino via kino.sync.remoteChanged().
 */
export async function syncStatus() {
  let cfg;
  try {
    cfg = getConfig();
  } catch (e) {
    return { ready: false, message: (e && e.say) || t("Falta configurar Firebase.", "Firebase setup is missing.") };
  }

  try {
    const r = await fbFetch(cfg.base, cfg.syncKey, "meta", { method: "GET", timeoutMs: 12000 });
    if (r.status === 404) {
      return { ready: true, message: t("Conectado a Firebase. Aún no hay copia guardada.", "Connected to Firebase. No snapshot stored yet.") };
    }
    if (!r.ok) {
      return { ready: false, message: t(`Firebase respondió ${r.status}.`, `Firebase answered ${r.status}.`) };
    }
    const meta = parseJsonSafe(r);
    if (!meta || !meta.version) {
      return { ready: true, message: t("Conectado a Firebase. Esperando primera sincronización.", "Connected to Firebase. Waiting for first sync.") };
    }

    const remoteVer = String(meta.version);
    const localVer = readStorage(STORAGE_LAST_REMOTE_VER);
    if (localVer && remoteVer !== localVer && meta.deviceId !== cfg.deviceId) {
      try {
        if (kino.sync && typeof kino.sync.remoteChanged === "function") {
          kino.sync.remoteChanged();
        }
      } catch (_) { /* ignore throttle/version differences */ }
    }

    const by = meta.deviceName ? ` (${meta.deviceName})` : "";
    const kb = meta.sizeBytes ? ` · ${Math.max(1, Math.round(meta.sizeBytes / 1024))} KB` : "";
    return {
      ready: true,
      message: t(`Conectado en tiempo real${by}${kb}.`, `Connected in real time${by}${kb}.`),
    };
  } catch (e) {
    return { ready: false, message: (e && e.say) || t("No se pudo verificar Firebase.", "Could not verify Firebase.") };
  }
}

// --- Settings form compatibility ---

export async function settingsStatus() {
  const s = await syncStatus();
  return { status: s.message };
}

export async function action(key) {
  if (key === "check") {
    const s = await syncStatus();
    return { message: s.message };
  }
  return { message: t("Nada que hacer.", "Nothing to do.") };
}

export async function validateSettings(values) {
  const out = {};
  const url = String((values && values.firebaseUrl) || "").trim();
  if (url) {
    try { normalizeFirebaseUrl(url); } catch (e) { out.firebaseUrl = (e && e.say) || t("URL inválida.", "Invalid URL."); }
  }
  const key = String((values && values.syncKey) || "").trim();
  if (key) {
    try { sanitizeKeySegment(key); } catch (e) { out.syncKey = (e && e.say) || t("Sync Key inválida.", "Invalid Sync Key."); }
  }
  return Object.keys(out).length ? out : null;
}

// --- Connection tester for the Screen UI ---

async function testFirebaseConnection(rawUrl, rawKey) {
  const base = normalizeFirebaseUrl(rawUrl);
  if (!base) throw fail("auth_required", "missing url", t("Escribe la URL de Firebase Realtime Database.", "Enter your Firebase Realtime Database URL."));
  const syncKey = sanitizeKeySegment(rawKey);
  const check = { ok: true, at: Date.now(), from: getDeviceName() };
  const putRes = await fbFetch(base, syncKey, "_check", {
    method: "PUT",
    body: { json: check },
    timeoutMs: 12000,
  });
  if (!putRes.ok) {
    throw fail("unavailable", "check put " + putRes.status, t(`Firebase respondió ${putRes.status} al probar escritura.`, `Firebase answered ${putRes.status} on write test.`));
  }
  const getRes = await fbFetch(base, syncKey, "_check", { method: "GET", timeoutMs: 12000 });
  if (!getRes.ok) {
    throw fail("unavailable", "check get " + getRes.status, t(`Firebase respondió ${getRes.status} al probar lectura.`, `Firebase answered ${getRes.status} on read test.`));
  }
  const resolved = readStorage(STORAGE_RESOLVED_URL) || base;
  return { resolvedUrl: resolved, syncKey };
}

// --- Screen UI (Phone & TV) ---

function txt(esStr, enStr, style) {
  const node = { type: "Text", text: t(esStr, enStr) };
  if (style) node.style = style;
  return node;
}

function formatAgo(ms) {
  if (!ms) return t("nunca", "never");
  const diff = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (diff < 60) return t(`hace ${diff} s`, `${diff}s ago`);
  const mins = Math.floor(diff / 60);
  if (mins < 60) return t(`hace ${mins} min`, `${mins}m ago`);
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return t(`hace ${hrs} h`, `${hrs}h ago`);
  const days = Math.floor(hrs / 24);
  return t(`hace ${days} d`, `${days}d ago`);
}

function isConfigured() {
  try {
    getConfig();
    return true;
  } catch (_) {
    return false;
  }
}

export async function screen({ state = {} } = {}) {
  const configured = isConfigured();
  const statusLine = state.line || "";
  const msg = state.msg || "";
  const devices = Array.isArray(state.devices) ? state.devices : [];
  const generatedKey = state.generatedKey || "";

  const children = [
    txt("Ultima Sync (Firebase)", "Ultima Sync (Firebase)", "h1"),
    txt(
      "Sincronización instantánea entre tus aparatos de Kino usando tu propia base de datos Firebase Realtime Database.",
      "Instant sync across your Kino devices using your own Firebase Realtime Database."
    ),
  ];

  if (statusLine) children.push({ type: "Text", text: statusLine, style: "caption" });
  if (msg) children.push({ type: "Text", text: msg, style: "body" });

  if (isTv()) {
    children.push({
      type: "steps",
      key: "tv_steps",
      items: [
        {
          key: "recv",
          title: "Recibir configuración",
          titleEn: "Receive setup",
          state: configured ? "done" : "current",
          children: [
            txt(
              "Desde tu teléfono: Ajustes ▸ Sincronización ▸ Proveedor ▸ Ultima Sync ▸ Enviar configuración. En esta TV: Recibir configuración.",
              "From your phone: Settings ▸ Sync ▸ Provider ▸ Ultima Sync ▸ Send configuration. On this TV: Receive configuration."
            ),
          ],
        },
        {
          key: "ready",
          title: "Sincronización instantánea",
          titleEn: "Instant sync",
          state: configured ? "current" : "pending",
          children: [
            txt(
              configured
                ? `Conectado como «${getDeviceName()}». Kino sincroniza cambios en 5 s y revisa cada 30 s.`
                : "Esperando configuración desde otro aparato.",
              configured
                ? `Connected as "${getDeviceName()}". Kino pushes changes in 5s and checks every 30s.`
                : "Waiting for setup from another device."
            ),
            {
              type: "Button",
              key: "check_btn",
              label: t("Probar conexión", "Test connection"),
              onTap: { event: "check" },
            },
          ],
        },
      ].map(onlyCurrentOpen),
    });
  } else {
    children.push({
      type: "steps",
      key: "setup_steps",
      items: [
        {
          key: "firebase",
          title: "1. Configurar Firebase y Sync Key",
          titleEn: "1. Configure Firebase & Sync Key",
          state: configured && !state.editing ? "done" : "current",
          children: [
            txt(
              `Reglas en Firebase → Realtime Database → Rules: ${FIREBASE_RULES}`,
              `Rules in Firebase → Realtime Database → Rules: ${FIREBASE_RULES}`,
              "caption"
            ),
            {
              type: "Form",
              key: "fb_form",
              onSubmitted: "save_config",
              children: [
                {
                  type: "TextField",
                  key: "firebaseUrl",
                  required: true,
                  labelText: "URL de Firebase Realtime Database",
                  labelTextEn: "Firebase Realtime Database URL",
                  hintText: "https://tu-proyecto-default-rtdb.firebaseio.com",
                  hintTextEn: "https://your-project-default-rtdb.firebaseio.com",
                },
                {
                  type: "TextField",
                  key: "syncKey",
                  obscureText: true,
                  required: true,
                  maxLength: 128,
                  labelText: "Sync Key (mínimo 16 caracteres)",
                  labelTextEn: "Sync Key (min 16 characters)",
                  hintText: "Usa la misma clave en todos tus aparatos",
                  hintTextEn: "Use the same key on all your devices",
                },
                {
                  type: "TextField",
                  key: "deviceName",
                  maxLength: 64,
                  labelText: "Nombre de este aparato",
                  labelTextEn: "This device's name",
                  hintText: "Ej: TV Sala o Mi Teléfono",
                  hintTextEn: "E.g. Living Room TV or My Phone",
                },
                {
                  type: "ElevatedButton",
                  labelText: "Probar y guardar",
                  labelTextEn: "Test and save",
                  submit: true,
                },
              ],
            },
            {
              type: "Button",
              key: "gen_key",
              label: t("Generar Sync Key aleatoria", "Generate random Sync Key"),
              onTap: { event: "generate_key" },
            },
            ...(generatedKey
              ? [txt(`Clave generada (cópiala y pégala arriba): ${generatedKey}`, `Generated key (copy and paste above): ${generatedKey}`, "caption")]
              : []),
          ],
        },
        {
          key: "sync",
          title: "2. Sincronización activa",
          titleEn: "2. Active sync",
          state: configured ? "current" : "pending",
          children: [
            txt(
              "Envío tras cambios: 5 s · Revisión remota en vivo: 30 s · Límite de copia: 4 MiB · Resolución de conflictos por ETag (If-Match).",
              "Push debounce: 5s · Live remote check: 30s · Max snapshot: 4 MiB · ETag conflict detection (If-Match).",
              "caption"
            ),
            {
              type: "Button",
              key: "check_btn",
              label: t("Verificar estado y aparatos", "Check status & devices"),
              onTap: { event: "check" },
            },
            ...(configured
              ? [{
                  type: "Button",
                  key: "edit_btn",
                  label: t("Editar configuración", "Edit configuration"),
                  onTap: { event: "edit" },
                }]
              : []),
          ],
        },
      ].map(onlyCurrentOpen),
    });
  }

  if (configured && devices.length > 0) {
    const myId = getDeviceId();
    children.push(txt("Aparatos conectados", "Connected devices", "h2"));
    for (const d of devices) {
      const label = `${d.name} (${d.kind === "tv" ? "TV" : t("Tel", "Phone")}) · ${formatAgo(d.lastSeen)}${d.id === myId ? t(" · Este aparato", " · This device") : ""}${d.kicked ? t(" · Desconectado", " · Signed out") : ""}`;
      children.push({
        type: "Row",
        key: "dev_" + d.id,
        gap: 8,
        children: [
          { type: "Text", text: label, style: "body" },
          ...(d.id !== myId && !d.kicked && !isTv()
            ? [{
                type: "Button",
                key: "kick_" + d.id,
                label: t("Desconectar", "Kick"),
                onTap: { event: "kick_device", arg: d.id },
              }]
            : []),
        ],
      });
    }
  }

  return {
    type: "SingleChildScrollView",
    key: "page",
    every: { ms: TICK_MS, event: "tick" },
    children: [
      {
        type: "Column",
        padding: { compact: 16, expanded: 32 },
        gap: 12,
        children,
      },
    ],
  };
}

export async function screenEvent({ name, value, arg, state = {} } = {}) {
  if (name === "open" || name === "check" || name === "tick") {
    const s = await syncStatus();
    let devices = Array.isArray(state.devices) ? state.devices : [];
    if (name !== "tick" || !devices.length) {
      try {
        const cfg = getConfig();
        devices = await listDevices(cfg);
      } catch (_) { /* ignore */ }
    }
    return { state: { ...state, line: s.message, devices, msg: name === "check" ? "" : (state.msg || "") } };
  }

  if (name === "edit") {
    return { state: { ...state, editing: true, msg: "" } };
  }

  if (name === "generate_key") {
    const key = generateSyncKey();
    return {
      state: {
        ...state,
        generatedKey: key,
        msg: t("Clave segura generada. Cópiala para tus otros aparatos y pégala en el campo Sync Key.", "Secure key generated. Copy it for your other devices and paste it in the Sync Key field."),
      },
    };
  }

  if (name === "save_config") {
    const form = value && typeof value === "object" ? value : {};
    const url = String(form.firebaseUrl || "").trim();
    const key = String(form.syncKey || state.generatedKey || "").trim();
    const devName = String(form.deviceName || "").trim() || getDeviceName();
    try {
      const verified = await testFirebaseConnection(url, key);
      const nextCfg = {
        firebaseUrl: verified.resolvedUrl,
        syncKey: verified.syncKey,
        deviceName: devName.slice(0, 64),
      };
      return {
        state: {
          ...state,
          editing: false,
          generatedKey: "",
          msg: t("Conexión con Firebase verificada y guardada.", "Firebase connection verified and saved."),
          line: t("Conectado a Firebase. Sincronización instantánea lista.", "Connected to Firebase. Instant sync ready."),
        },
        config: nextCfg,
      };
    } catch (e) {
      return {
        state: {
          ...state,
          msg: (e && e.say) || t("No se pudo validar Firebase. Revisa la URL, la Sync Key y las reglas.", "Could not validate Firebase. Check the URL, Sync Key, and rules."),
        },
      };
    }
  }

  if (name === "kick_device" && arg) {
    try {
      const cfg = getConfig();
      const ok = await kickDevice(cfg, String(arg));
      const devices = await listDevices(cfg);
      return {
        state: {
          ...state,
          devices,
          msg: ok
            ? t("Aparato marcado para desconexión remota.", "Device marked for remote sign-out.")
            : t("No se pudo desconectar el aparato.", "Could not sign out the device."),
        },
      };
    } catch (e) {
      return { state: { ...state, msg: (e && e.say) || t("Error al desconectar el aparato.", "Error signing out device.") } };
    }
  }

  if (name === "remove_device" && arg) {
    try {
      const cfg = getConfig();
      await removeDevice(cfg, String(arg));
      const devices = await listDevices(cfg);
      return { state: { ...state, devices } };
    } catch (_) {
      return null;
    }
  }

  return null;
}

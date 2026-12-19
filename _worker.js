// ============================================================
//  GitHub Accelerator - Cloudflare Pages Worker
//  Reverse proxy, link generator, cross-domain IP ban & rate
//  limiter, access audit logging, and standalone /admin SPA.
// ============================================================

const ALLOWED_EXACT_HOSTS = new Set([
	'github.com',
	'www.github.com',
	'raw.githubusercontent.com',
	'codeload.github.com',
	'objects.githubusercontent.com',
	'api.github.com',
	'gist.github.com',
	'gist.githubusercontent.com',
	'github.githubassets.com',
	'githubassets.com',
	'camo.githubusercontent.com',
	'avatars.githubusercontent.com',
	'user-images.githubusercontent.com',
	'private-user-images.githubusercontent.com',
	'release-assets.githubusercontent.com',
	'collector.github.com',
	'alive.github.com',
]);

const STRIP_REQ_HEADERS = new Set([
	'host', 'cookie', 'authorization', 'cf-connecting-ip', 'cf-ipcountry', 'cf-ray',
	'cf-visitor', 'cdn-loop', 'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host',
	'x-real-ip', 'accept-encoding', 'connection', 'upgrade', 'proxy-authorization',
]);

const STRIP_RES_HEADERS = new Set([
	'set-cookie', 'content-length', 'content-encoding', 'transfer-encoding',
	'content-security-policy', 'content-security-policy-report-only',
]);

const DEFAULT_CACHE_TTL = 3600;
const KV_MAX_BYTES = 10 * 1024 * 1024;
const DEFAULT_RATE_LIMIT = 20;
const DEFAULT_RATE_WINDOW = 60;
const ADMIN_COOKIE_NAME = 'gh_admin_sid';
const ADMIN_SESSION_TTL = 86400;

// Internal storage namespaces (never treated as user cache entries)
const KV_RL_PREFIX = 'rl:';
const KV_RULE_PREFIX = 'rule:';
const KV_LOG_PREFIX = 'log:';
const KV_GDID_PREFIX = 'gdid:';
const KV_CFG_KEY = 'cfg:settings';
const KV_GD_TOKEN_KEY = 'cfg:gd_token';
const R2_SYS_PREFIX = '_sys/';
const R2_RULES_KEY = '_sys/rules.json';
const MEM_IP_CAP = 5000;
const MEM_LOG_CAP = 300;
const KV_LOG_TTL = 86400;
const DEFAULT_GD_MAX_MB = 100;

// Per-isolate memory state (fast cache / fallback)
const memIpLogs = new Map();
const memIpRules = new Map();
const memAccessLogs = [];
const memSettings = { rateLimit: null, rateWindow: null };
const memGdToken = { token: '', exp: 0 };
let d1Initialized = false;

// ---------- Core Utilities ----------

function isInternalKvKey(name) {
	return name.startsWith(KV_RL_PREFIX) ||
		name.startsWith(KV_RULE_PREFIX) ||
		name.startsWith(KV_LOG_PREFIX) ||
		name.startsWith(KV_GDID_PREFIX) ||
		name === KV_CFG_KEY ||
		name === KV_GD_TOKEN_KEY;
}

function isAllowedHost(hostname) {
	const h = (hostname || '').toLowerCase();
	if (ALLOWED_EXACT_HOSTS.has(h)) return true;
	return h.endsWith('.github.com') ||
		h.endsWith('.githubusercontent.com') ||
		h.endsWith('.github.io') ||
		h.endsWith('.githubassets.com');
}

function isGitProtocol(targetUrl, contentType) {
	const p = targetUrl.pathname;
	if (p.endsWith('/git-upload-pack') || p.endsWith('/git-receive-pack') || p.includes('/info/refs')) return true;
	return /x-git-upload-pack|x-git-receive-pack|git-upload-pack/.test(contentType || '');
}

function getCacheTtl(env) {
	const raw = env && env.CACHE_TTL;
	if (raw === undefined || raw === null || raw === '') return DEFAULT_CACHE_TTL;
	const n = Number(raw);
	if (!isFinite(n)) return DEFAULT_CACHE_TTL;
	if (n === 0) return 0;
	return Math.min(Math.max(Math.floor(n), 60), 7 * 86400);
}

function getDefaultRateLimit(env) {
	const raw = env && env.RATE_LIMIT;
	if (raw === undefined || raw === null || raw === '') return DEFAULT_RATE_LIMIT;
	const n = Number(raw);
	if (!isFinite(n) || n < 0) return DEFAULT_RATE_LIMIT;
	return Math.min(Math.floor(n), 10000);
}

function getClientIp(request) {
	const cfIp = request.headers.get('CF-Connecting-IP');
	if (cfIp && cfIp.trim()) return cfIp.trim().toLowerCase();
	const xff = request.headers.get('X-Forwarded-For');
	if (xff) {
		const first = xff.split(',')[0].trim().toLowerCase();
		if (first) return first;
	}
	return 'unknown';
}

function getClientCountry(request) {
	return (request.headers.get('CF-IPCountry') || '').trim().toUpperCase();
}

function parseShortUa(ua) {
	const s = String(ua || '').trim();
	if (!s) return 'Unknown';
	const cli = s.match(/^(git\/[\d.]+|curl\/[\d.]+|Wget\/[\d.]+|Go-http-client\/[\d.]+|python-requests\/[\d.]+|aria2\/[\d.]+)/i);
	if (cli) return cli[1];
	if (/Edg\//.test(s)) return 'Edge';
	if (/OPR\/|Opera/.test(s)) return 'Opera';
	if (/Chrome\//.test(s) && !/Chromium/.test(s)) return 'Chrome';
	if (/Firefox\//.test(s)) return 'Firefox';
	if (/Safari\//.test(s) && !/Chrome/.test(s)) return 'Safari';
	return s.split(/\s+/)[0].slice(0, 24);
}

function classifyResource(pathname, targetUrlStr) {
	if (pathname === '/' || pathname === '/index.html') return 'Home';
	const t = String(targetUrlStr || '').toLowerCase();
	if (t.includes('/git-upload-pack') || t.includes('/git-receive-pack') || t.includes('/info/refs') || /\.git(?:$|\?)/.test(t)) return 'Git';
	if (t.includes('raw.githubusercontent.com') || t.includes('/raw/')) return 'Raw';
	if (t.includes('/releases/download/') || t.includes('release-assets.githubusercontent.com') || t.includes('objects.githubusercontent.com')) return 'Release';
	if (t.includes('/archive/') || t.includes('codeload.github.com')) return 'Archive';
	if (t.includes('api.github.com')) return 'API';
	if (t.includes('gist.github')) return 'Gist';
	if (t.includes('githubassets.com') || t.includes('avatars.githubusercontent.com') || t.includes('camo.githubusercontent.com') || t.includes('user-images.githubusercontent.com')) return 'Asset';
	return 'Page';
}

function escapeHtml(str) {
	return String(str == null ? '' : str)
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

async function sha256Bytes(text) {
	const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text)));
	return new Uint8Array(buf);
}

async function sha256Hex(text) {
	const bytes = await sha256Bytes(text);
	return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

async function timingSafeEqualStr(a, b) {
	const [ha, hb] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
	if (typeof crypto.subtle.timingSafeEqual === 'function') {
		return crypto.subtle.timingSafeEqual(ha, hb);
	}
	let diff = 0;
	for (let i = 0; i < ha.length; i++) diff |= ha[i] ^ hb[i];
	return diff === 0;
}

async function hmacSha256Hex(secret, message) {
	const enc = new TextEncoder();
	const key = await crypto.subtle.importKey(
		'raw',
		enc.encode(secret),
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign']
	);
	const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
	return Array.from(new Uint8Array(sig), b => b.toString(16).padStart(2, '0')).join('');
}

function parseCookies(header) {
	const out = {};
	if (!header) return out;
	for (const part of header.split(';')) {
		const idx = part.indexOf('=');
		if (idx <= 0) continue;
		out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
	}
	return out;
}

function getAdminPassword(env) {
	return String((env && (env.ADMIN_PASSWORD || env.ADMIN_TOKEN)) || '').trim();
}

async function createSessionToken(secret) {
	const exp = Math.floor(Date.now() / 1000) + ADMIN_SESSION_TTL;
	const payload = String(exp);
	const sig = await hmacSha256Hex(secret, 'admin-session:' + payload);
	return payload + '.' + sig;
}

async function verifySessionToken(secret, token) {
	if (!secret || !token || typeof token !== 'string') return false;
	const dot = token.indexOf('.');
	if (dot <= 0) return false;
	const payload = token.slice(0, dot);
	const sig = token.slice(dot + 1);
	const exp = Number(payload);
	if (!isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
	const expected = await hmacSha256Hex(secret, 'admin-session:' + payload);
	return timingSafeEqualStr(sig, expected);
}

async function isAdminAuthenticated(request, env) {
	const secret = getAdminPassword(env);
	if (!secret) return false;
	const auth = request.headers.get('Authorization') || '';
	if (auth.startsWith('Bearer ')) {
		if (await timingSafeEqualStr(auth.slice(7).trim(), secret)) return true;
	}
	const cookies = parseCookies(request.headers.get('Cookie') || '');
	const sid = cookies[ADMIN_COOKIE_NAME];
	if (sid && await verifySessionToken(secret, sid)) return true;
	return false;
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
	return new Response(JSON.stringify(data), {
		status,
		headers: {
			'Content-Type': 'application/json;charset=utf-8',
			'Cache-Control': 'no-store',
			'X-Robots-Tag': 'noindex, nofollow',
			...extraHeaders,
		},
	});
}

function resolveTargetUrl(rawPath, search = '') {
	let text = (rawPath || '').replace(/^\/+/, '') + (search || '');
	for (let i = 0; i < 2; i++) {
		try {
			const decoded = decodeURIComponent(text);
			if (decoded === text) break;
			text = decoded;
		} catch {
			break;
		}
	}
	if (/^https?:\/\//i.test(text)) return text;
	if (/^(www\.)?github\.com\//i.test(text)) return 'https://' + text;
	if (/^(raw|gist|codeload|objects|api|avatars)\./i.test(text)) return 'https://' + text;
	return 'https://github.com/' + text;
}

// ---------- D1 Schema ----------

async function ensureD1Tables(d1) {
	if (!d1 || d1Initialized) return;
	try {
		await d1.prepare(`CREATE TABLE IF NOT EXISTS gh_cache (
			url_key TEXT PRIMARY KEY,
			url TEXT DEFAULT '',
			storage TEXT NOT NULL,
			ext_id TEXT DEFAULT '',
			content_type TEXT,
			etag TEXT,
			size INTEGER,
			stored_at INTEGER NOT NULL,
			ttl INTEGER NOT NULL
		)`).run();
		try { await d1.prepare(`ALTER TABLE gh_cache ADD COLUMN url TEXT DEFAULT ''`).run(); } catch {}
		try { await d1.prepare(`ALTER TABLE gh_cache ADD COLUMN ext_id TEXT DEFAULT ''`).run(); } catch {}

		await d1.prepare(`CREATE TABLE IF NOT EXISTS ip_logs (
			ip TEXT PRIMARY KEY,
			country TEXT DEFAULT '',
			total_requests INTEGER NOT NULL DEFAULT 0,
			blocked_requests INTEGER NOT NULL DEFAULT 0,
			window_start INTEGER NOT NULL DEFAULT 0,
			window_count INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'normal',
			note TEXT DEFAULT '',
			last_path TEXT DEFAULT '',
			last_host TEXT DEFAULT '',
			last_seen INTEGER NOT NULL DEFAULT 0,
			first_seen INTEGER NOT NULL DEFAULT 0
		)`).run();
		try { await d1.prepare(`ALTER TABLE ip_logs ADD COLUMN last_host TEXT DEFAULT ''`).run(); } catch {}

		await d1.prepare(`CREATE TABLE IF NOT EXISTS access_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			ip TEXT NOT NULL,
			country TEXT DEFAULT '',
			host TEXT DEFAULT '',
			method TEXT DEFAULT 'GET',
			path TEXT DEFAULT '',
			target TEXT DEFAULT '',
			type TEXT DEFAULT 'Page',
			status INTEGER DEFAULT 200,
			cache TEXT DEFAULT '',
			ua TEXT DEFAULT ''
		)`).run();

		await d1.prepare(`CREATE TABLE IF NOT EXISTS admin_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`).run();

		d1Initialized = true;
	} catch { /* degrade gracefully */ }
}

// ---------- Isolated Rule Store (Cross-Domain Safe: D1 > R2 > KV > Memory) ----------
// Rules are NEVER written by traffic requests, eliminating KV overwrite races!

async function readR2RulesMap(env) {
	if (!env || !env.R2) return null;
	try {
		const obj = await env.R2.get(R2_RULES_KEY);
		if (!obj) return {};
		const data = await obj.json();
		return (data && typeof data === 'object') ? data : {};
	} catch {
		return null;
	}
}

async function getIpRule(env, ip) {
	// 1. D1 (strongly consistent)
	if (env && env.D1) {
		try {
			await ensureD1Tables(env.D1);
			const row = await env.D1.prepare('SELECT status, note FROM ip_logs WHERE ip = ?').bind(ip).first();
			if (row && (row.status === 'banned' || row.status === 'whitelist')) {
				return { status: row.status, note: row.note || '' };
			}
			return { status: 'normal', note: '' };
		} catch {}
	}
	// 2. R2 (strongly consistent across all domains & isolates!)
	if (env && env.R2) {
		const map = await readR2RulesMap(env);
		if (map !== null) {
			const r = map[ip];
			if (r && (r.status === 'banned' || r.status === 'whitelist')) {
				return { status: r.status, note: r.note || '', updatedAt: r.updatedAt || 0 };
			}
			return { status: 'normal', note: '', updatedAt: 0 };
		}
	}
	// 3. Dedicated KV rule key (never overwritten by traffic!)
	if (env && env.KV) {
		try {
			const kvRule = await env.KV.get(KV_RULE_PREFIX + ip, 'json');
			const memRule = memIpRules.get(ip);
			if (kvRule && memRule) {
				return (Number(kvRule.updatedAt || 0) >= Number(memRule.updatedAt || 0)) ? kvRule : memRule;
			}
			if (kvRule && (kvRule.status === 'banned' || kvRule.status === 'whitelist')) return kvRule;
			if (memRule) return memRule;
			return { status: 'normal', note: '', updatedAt: 0 };
		} catch {}
	}
	// 4. Memory fallback
	return memIpRules.get(ip) || { status: 'normal', note: '', updatedAt: 0 };
}

async function getAllIpRulesMap(env) {
	const out = new Map();
	if (env && env.D1) {
		try {
			await ensureD1Tables(env.D1);
			const res = await env.D1.prepare("SELECT ip, status, note FROM ip_logs WHERE status != 'normal'").all();
			for (const r of (res && res.results) || []) {
				out.set(r.ip, { status: r.status, note: r.note || '' });
			}
			return out;
		} catch {}
	}
	if (env && env.R2) {
		const map = await readR2RulesMap(env);
		if (map !== null) {
			for (const [ip, r] of Object.entries(map)) {
				if (r && (r.status === 'banned' || r.status === 'whitelist')) out.set(ip, r);
			}
			return out;
		}
	}
	if (env && env.KV) {
		try {
			const listed = await env.KV.list({ prefix: KV_RULE_PREFIX, limit: 1000 });
			const keys = (listed && listed.keys) || [];
			const vals = await Promise.all(keys.map(k => env.KV.get(k.name, 'json').catch(() => null)));
			for (let i = 0; i < keys.length; i++) {
				const ip = keys[i].name.slice(KV_RULE_PREFIX.length);
				const v = vals[i];
				if (v && (v.status === 'banned' || v.status === 'whitelist')) out.set(ip, v);
			}
		} catch {}
	}
	for (const [ip, r] of memIpRules.entries()) {
		const ex = out.get(ip);
		if (!ex || Number(r.updatedAt || 0) >= Number(ex.updatedAt || 0)) {
			if (r.status === 'banned' || r.status === 'whitelist') out.set(ip, r);
			else out.delete(ip);
		}
	}
	return out;
}

async function setIpRule(env, ip, status, note = '') {
	const nowMs = Date.now();
	const nowSec = Math.floor(nowMs / 1000);
	const cleanNote = String(note || '').slice(0, 120);

	if (status === 'normal') {
		memIpRules.set(ip, { status: 'normal', note: '', updatedAt: nowMs });
	} else {
		memIpRules.set(ip, { status, note: cleanNote, updatedAt: nowMs });
	}

	if (env && env.D1) {
		await ensureD1Tables(env.D1);
		await env.D1.prepare(`
			INSERT INTO ip_logs (ip, country, total_requests, blocked_requests, window_start, window_count, status, note, last_path, last_host, last_seen, first_seen)
			VALUES (?, '', 0, 0, ?, 0, ?, ?, '', '', ?, ?)
			ON CONFLICT(ip) DO UPDATE SET
				status = excluded.status,
				note = CASE WHEN excluded.note != '' THEN excluded.note ELSE ip_logs.note END
		`).bind(ip, nowSec, status, cleanNote, nowSec, nowSec).run();
	}
	if (env && env.R2) {
		const map = (await readR2RulesMap(env)) || {};
		if (status === 'normal') delete map[ip];
		else map[ip] = { status, note: cleanNote, updatedAt: nowMs };
		await env.R2.put(R2_RULES_KEY, JSON.stringify(map), {
			httpMetadata: { contentType: 'application/json' },
		});
	}
	if (env && env.KV) {
		if (status === 'normal') {
			await env.KV.delete(KV_RULE_PREFIX + ip);
		} else {
			await env.KV.put(KV_RULE_PREFIX + ip, JSON.stringify({ ip, status, note: cleanNote, updatedAt: nowMs }));
		}
	}
}

// ---------- Settings & Rate Limiting ----------

async function getRateLimitConfig(env) {
	const fallback = {
		rateLimit: memSettings.rateLimit !== null ? memSettings.rateLimit : getDefaultRateLimit(env),
		rateWindow: memSettings.rateWindow !== null ? memSettings.rateWindow : DEFAULT_RATE_WINDOW,
	};
	try {
		if (env && env.D1) {
			await ensureD1Tables(env.D1);
			const res = await env.D1.prepare('SELECT key, value FROM admin_settings WHERE key IN (?, ?)').bind('rate_limit', 'rate_window').all();
			const cfg = { ...fallback };
			for (const r of (res && res.results) || []) {
				const n = Number(r.value);
				if (!isFinite(n)) continue;
				if (r.key === 'rate_limit') cfg.rateLimit = Math.max(0, Math.min(10000, Math.floor(n)));
				if (r.key === 'rate_window') cfg.rateWindow = Math.max(10, Math.min(3600, Math.floor(n)));
			}
			return cfg;
		}
		if (env && env.KV) {
			const raw = await env.KV.get(KV_CFG_KEY, 'json');
			if (raw && typeof raw === 'object') {
				return {
					rateLimit: isFinite(Number(raw.rateLimit)) ? Math.max(0, Math.min(10000, Math.floor(Number(raw.rateLimit)))) : fallback.rateLimit,
					rateWindow: isFinite(Number(raw.rateWindow)) ? Math.max(10, Math.min(3600, Math.floor(Number(raw.rateWindow)))) : fallback.rateWindow,
				};
			}
		}
	} catch {}
	return fallback;
}

async function saveRateLimitConfig(env, rateLimit, rateWindow) {
	const limit = Math.max(0, Math.min(10000, Math.floor(Number(rateLimit))));
	const win = Math.max(10, Math.min(3600, Math.floor(Number(rateWindow))));
	memSettings.rateLimit = limit;
	memSettings.rateWindow = win;
	if (env && env.D1) {
		await ensureD1Tables(env.D1);
		await env.D1.prepare('INSERT OR REPLACE INTO admin_settings (key, value) VALUES (?, ?)').bind('rate_limit', String(limit)).run();
		await env.D1.prepare('INSERT OR REPLACE INTO admin_settings (key, value) VALUES (?, ?)').bind('rate_window', String(win)).run();
	}
	if (env && env.KV) {
		await env.KV.put(KV_CFG_KEY, JSON.stringify({ rateLimit: limit, rateWindow: win }));
	}
	return { rateLimit: limit, rateWindow: win };
}

function pruneMemIpLogs() {
	if (memIpLogs.size <= MEM_IP_CAP) return;
	const entries = Array.from(memIpLogs.entries()).sort((a, b) => a[1].last_seen - b[1].last_seen);
	const removeCount = Math.floor(MEM_IP_CAP * 0.2);
	for (let i = 0; i < removeCount && i < entries.length; i++) {
		memIpLogs.delete(entries[i][0]);
	}
}

async function checkAndRecordIp(request, env, ctx, targetPath, host) {
	const ip = getClientIp(request);
	const country = getClientCountry(request);
	const now = Math.floor(Date.now() / 1000);
	const cfg = await getRateLimitConfig(env);
	const limit = cfg.rateLimit;
	const win = cfg.rateWindow;
	const shortPath = String(targetPath || '').slice(0, 240);
	const shortHost = String(host || '').slice(0, 120);

	// Step 1: Check isolated Rule Store first (D1 > R2 > KV rule: > Memory)
	const rule = await getIpRule(env, ip);
	const status = rule.status || 'normal';

	// 1. D1 strongly consistent path
	if (env && env.D1) {
		try {
			await ensureD1Tables(env.D1);
			const row = await env.D1.prepare(
				'SELECT window_start, window_count, total_requests, blocked_requests, first_seen FROM ip_logs WHERE ip = ?'
			).bind(ip).first();

			const firstSeen = (row && row.first_seen) || now;
			let total = (row && row.total_requests) || 0;
			let blocked = (row && row.blocked_requests) || 0;
			let wStart = (row && row.window_start) || now;
			let wCount = (row && row.window_count) || 0;

			if (status === 'banned') {
				blocked += 1;
				ctx.waitUntil(
					env.D1.prepare(`
						INSERT INTO ip_logs (ip, country, total_requests, blocked_requests, window_start, window_count, status, last_path, last_host, last_seen, first_seen)
						VALUES (?, ?, ?, ?, ?, ?, 'banned', ?, ?, ?, ?)
						ON CONFLICT(ip) DO UPDATE SET
							country = excluded.country,
							blocked_requests = excluded.blocked_requests,
							last_path = excluded.last_path,
							last_host = excluded.last_host,
							last_seen = excluded.last_seen
					`).bind(ip, country, total, blocked, wStart, wCount, shortPath, shortHost, now, firstSeen).run().catch(() => {})
				);
				return { allowed: false, status: 403, remaining: 0, limit, retryAfter: 0, ip };
			}

			if (now - wStart >= win) {
				wStart = now;
				wCount = 0;
			}

			if (status !== 'whitelist' && limit > 0 && wCount >= limit) {
				blocked += 1;
				const retryAfter = Math.max(1, win - (now - wStart));
				await env.D1.prepare(`
					INSERT INTO ip_logs (ip, country, total_requests, blocked_requests, window_start, window_count, status, last_path, last_host, last_seen, first_seen)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT(ip) DO UPDATE SET
						country = excluded.country,
						blocked_requests = excluded.blocked_requests,
						last_path = excluded.last_path,
						last_host = excluded.last_host,
						last_seen = excluded.last_seen
				`).bind(ip, country, total, blocked, wStart, wCount, status, shortPath, shortHost, now, firstSeen).run();
				return { allowed: false, status: 429, remaining: 0, limit, retryAfter, ip };
			}

			wCount += 1;
			total += 1;
			await env.D1.prepare(`
				INSERT INTO ip_logs (ip, country, total_requests, blocked_requests, window_start, window_count, status, last_path, last_host, last_seen, first_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(ip) DO UPDATE SET
					country = excluded.country,
					total_requests = excluded.total_requests,
					window_start = excluded.window_start,
					window_count = excluded.window_count,
					last_path = excluded.last_path,
					last_host = excluded.last_host,
					last_seen = excluded.last_seen
			`).bind(ip, country, total, blocked, wStart, wCount, status, shortPath, shortHost, now, firstSeen).run();

			return { allowed: true, remaining: limit > 0 ? Math.max(0, limit - wCount) : 9999, limit, ip };
		} catch {}
	}

	// 2. KV stats + Memory burst guard (Notice: rl:<ip> NEVER stores or overwrites status!)
	let rec = memIpLogs.get(ip);
	if (env && env.KV) {
		try {
			const kvRec = await env.KV.get(KV_RL_PREFIX + ip, 'json');
			if (kvRec && typeof kvRec === 'object') {
				if (!rec) {
					rec = { ...kvRec };
				} else {
					if (kvRec.window_start > rec.window_start) {
						rec.window_start = kvRec.window_start;
						rec.window_count = kvRec.window_count || 0;
					} else if (kvRec.window_start === rec.window_start) {
						rec.window_count = Math.max(rec.window_count || 0, kvRec.window_count || 0);
					}
					rec.total_requests = Math.max(rec.total_requests || 0, kvRec.total_requests || 0);
					rec.blocked_requests = Math.max(rec.blocked_requests || 0, kvRec.blocked_requests || 0);
					rec.last_seen = Math.max(rec.last_seen || 0, kvRec.last_seen || 0);
				}
			}
		} catch {}
	}
	if (!rec) {
		rec = {
			ip, country, total_requests: 0, blocked_requests: 0,
			window_start: now, window_count: 0,
			last_path: shortPath, last_host: shortHost, last_seen: now, first_seen: now,
		};
	}

	const persistStats = () => {
		memIpLogs.set(ip, rec);
		pruneMemIpLogs();
		if (env && env.KV) {
			ctx.waitUntil(env.KV.put(KV_RL_PREFIX + ip, JSON.stringify(rec)).catch(() => {}));
		}
	};

	if (status === 'banned') {
		rec.blocked_requests += 1;
		rec.last_seen = now;
		rec.last_path = shortPath;
		rec.last_host = shortHost;
		rec.country = country || rec.country;
		persistStats();
		return { allowed: false, status: 403, remaining: 0, limit, retryAfter: 0, ip };
	}

	if (now - rec.window_start >= win) {
		rec.window_start = now;
		rec.window_count = 0;
	}

	if (status !== 'whitelist' && limit > 0 && rec.window_count >= limit) {
		rec.blocked_requests += 1;
		rec.last_seen = now;
		rec.last_path = shortPath;
		rec.last_host = shortHost;
		rec.country = country || rec.country;
		persistStats();
		return { allowed: false, status: 429, remaining: 0, limit, retryAfter: Math.max(1, win - (now - rec.window_start)), ip };
	}

	rec.window_count += 1;
	rec.total_requests += 1;
	rec.last_seen = now;
	rec.last_path = shortPath;
	rec.last_host = shortHost;
	rec.country = country || rec.country;
	persistStats();

	return { allowed: true, remaining: limit > 0 ? Math.max(0, limit - rec.window_count) : 9999, limit, ip };
}

// ---------- Access Audit Logs (Who Accessed What Resource) ----------

async function recordAccessLog(env, entry) {
	memAccessLogs.unshift(entry);
	if (memAccessLogs.length > MEM_LOG_CAP) memAccessLogs.length = MEM_LOG_CAP;

	try {
		if (env && env.D1) {
			await ensureD1Tables(env.D1);
			await env.D1.prepare(
				'INSERT INTO access_logs (ts, ip, country, host, method, path, target, type, status, cache, ua) VALUES (?,?,?,?,?,?,?,?,?,?,?)'
			).bind(
				entry.ts, entry.ip, entry.country, entry.host, entry.method,
				entry.path, entry.target, entry.type, entry.status, entry.cache, entry.ua
			).run();
			if (Math.random() < 0.05) {
				await env.D1.prepare(
					'DELETE FROM access_logs WHERE id NOT IN (SELECT id FROM access_logs ORDER BY id DESC LIMIT 2000)'
				).run().catch(() => {});
			}
			return;
		}
		if (env && env.KV) {
			const invTs = String(9999999999999 - Date.now()).padStart(13, '0');
			const rand = Math.random().toString(36).slice(2, 7);
			await env.KV.put(KV_LOG_PREFIX + invTs + ':' + rand, JSON.stringify(entry), {
				expirationTtl: KV_LOG_TTL,
			});
		}
	} catch {}
}

async function listAccessLogs(env, filters = {}) {
	const limit = Math.min(Math.max(Number(filters.limit || 150), 10), 500);
	let items = [];

	if (env && env.D1) {
		try {
			await ensureD1Tables(env.D1);
			const res = await env.D1.prepare(
				'SELECT ts, ip, country, host, method, path, target, type, status, cache, ua FROM access_logs ORDER BY id DESC LIMIT ?'
			).bind(limit).all();
			items = (res && res.results) || [];
		} catch {}
	} else if (env && env.KV) {
		try {
			const listed = await env.KV.list({ prefix: KV_LOG_PREFIX, limit: Math.min(limit, 200) });
			const keys = (listed && listed.keys) || [];
			const vals = await Promise.all(keys.map(k => env.KV.get(k.name, 'json').catch(() => null)));
			const seen = new Set();
			for (const v of vals) {
				if (v && v.ts) {
					const sig = `${v.ts}|${v.ip}|${v.path}|${v.status}`;
					seen.add(sig);
					items.push(v);
				}
			}
			for (const m of memAccessLogs) {
				const sig = `${m.ts}|${m.ip}|${m.path}|${m.status}`;
				if (!seen.has(sig)) items.push(m);
			}
			items.sort((a, b) => (b.ts || 0) - (a.ts || 0));
		} catch {
			items = memAccessLogs.slice(0, limit);
		}
	} else {
		items = memAccessLogs.slice(0, limit);
	}

	const q = String(filters.q || '').trim().toLowerCase();
	const ipFilter = String(filters.ip || '').trim().toLowerCase();
	const hostFilter = String(filters.host || '').trim().toLowerCase();
	const statusFilter = String(filters.status || 'all').trim();
	const typeFilter = String(filters.type || 'all').trim();

	const hostsSet = new Set();
	for (const it of items) if (it.host) hostsSet.add(it.host);

	const filtered = items.filter(it => {
		if (ipFilter && (it.ip || '').toLowerCase() !== ipFilter) return false;
		if (hostFilter && hostFilter !== 'all' && (it.host || '').toLowerCase() !== hostFilter) return false;
		if (statusFilter !== 'all') {
			if (statusFilter === 'blocked' && it.status !== 403 && it.status !== 429) return false;
			else if (statusFilter !== 'blocked' && String(it.status) !== statusFilter) return false;
		}
		if (typeFilter !== 'all' && it.type !== typeFilter) return false;
		if (q) {
			const hay = `${it.ip} ${it.host} ${it.path} ${it.target} ${it.ua} ${it.country} ${it.type}`.toLowerCase();
			if (!hay.includes(q)) return false;
		}
		return true;
	});

	return { items: filtered.slice(0, limit), hosts: Array.from(hostsSet).sort() };
}

async function clearAccessLogs(env) {
	memAccessLogs.length = 0;
	if (env && env.D1) {
		await ensureD1Tables(env.D1);
		await env.D1.prepare('DELETE FROM access_logs').run();
	}
	if (env && env.KV) {
		let cursor;
		do {
			const listed = await env.KV.list({ prefix: KV_LOG_PREFIX, cursor, limit: 1000 });
			await Promise.all(((listed && listed.keys) || []).map(k => env.KV.delete(k.name).catch(() => {})));
			cursor = listed && !listed.list_complete ? listed.cursor : undefined;
		} while (cursor);
	}
}

// ---------- Google Drive OAuth2 Storage (Google One Pro / Personal Drive) ----------

function isGDriveConfigured(env) {
	return Boolean(env && env.GD_CLIENT_ID && env.GD_CLIENT_SECRET && env.GD_REFRESH_TOKEN);
}

function getGDriveMaxBytes(env) {
	const raw = env && env.GD_MAX_MB;
	if (raw === undefined || raw === null || raw === '') return DEFAULT_GD_MAX_MB * 1024 * 1024;
	const n = Number(raw);
	if (!isFinite(n) || n < 0) return DEFAULT_GD_MAX_MB * 1024 * 1024;
	if (n === 0) return 0; // unlimited
	return Math.floor(n * 1024 * 1024);
}

function gdEscapeQuery(s) {
	return String(s || '').replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function gdQueryBase(env) {
	const folderId = String((env && env.GD_FOLDER_ID) || '').trim();
	const base = "trashed = false and appProperties has { key='gh_acc' and value='1' }";
	return folderId ? `${base} and '${gdEscapeQuery(folderId)}' in parents` : base;
}

async function gdGetAccessToken(env) {
	if (!isGDriveConfigured(env)) return null;
	const now = Math.floor(Date.now() / 1000);
	if (memGdToken.token && memGdToken.exp > now + 60) return memGdToken.token;

	if (env.KV) {
		try {
			const cached = await env.KV.get(KV_GD_TOKEN_KEY, 'json');
			if (cached && cached.token && cached.exp > now + 60) {
				memGdToken.token = cached.token;
				memGdToken.exp = cached.exp;
				return cached.token;
			}
		} catch {}
	}

	const form = new URLSearchParams({
		client_id: String(env.GD_CLIENT_ID).trim(),
		client_secret: String(env.GD_CLIENT_SECRET).trim(),
		refresh_token: String(env.GD_REFRESH_TOKEN).trim(),
		grant_type: 'refresh_token',
	});
	const resp = await fetch('https://oauth2.googleapis.com/token', {
		method: 'POST',
		headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
		body: form.toString(),
	});
	if (!resp.ok) return null;
	const data = await resp.json();
	if (!data || !data.access_token) return null;

	const expiresIn = Number(data.expires_in || 3600);
	const exp = now + expiresIn;
	memGdToken.token = data.access_token;
	memGdToken.exp = exp;
	if (env.KV) {
		await env.KV.put(KV_GD_TOKEN_KEY, JSON.stringify({ token: data.access_token, exp }), {
			expirationTtl: Math.max(60, expiresIn - 120),
		}).catch(() => {});
	}
	return data.access_token;
}

async function gdFindFile(env, cacheKey) {
	const token = await gdGetAccessToken(env);
	if (!token) return null;
	const q = `name = '${gdEscapeQuery(cacheKey)}' and ${gdQueryBase(env)}`;
	const url = `https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(q)}&fields=files(id,name,size,mimeType,description,appProperties,createdTime)&orderBy=createdTime%20desc&pageSize=1`;
	const resp = await fetch(url, { headers: { Authorization: 'Bearer ' + token } });
	if (!resp.ok) return null;
	const data = await resp.json();
	return (data && data.files && data.files[0]) || null;
}

async function gdDownloadStream(env, fileId) {
	const token = await gdGetAccessToken(env);
	if (!token) return null;
	const resp = await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?alt=media`, {
		headers: { Authorization: 'Bearer ' + token },
	});
	return resp.ok ? resp : null;
}

async function gdDeleteFile(env, fileId) {
	const token = await gdGetAccessToken(env);
	if (!token || !fileId) return false;
	const resp = await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}`, {
		method: 'DELETE',
		headers: { Authorization: 'Bearer ' + token },
	});
	return resp.ok || resp.status === 404;
}

async function gdDeleteByKey(env, cacheKey) {
	let fileId = null;
	if (env && env.KV) {
		const idx = await env.KV.get(KV_GDID_PREFIX + cacheKey, 'json').catch(() => null);
		if (idx && idx.id) fileId = idx.id;
		await env.KV.delete(KV_GDID_PREFIX + cacheKey).catch(() => {});
	}
	if (!fileId && env && env.D1) {
		await ensureD1Tables(env.D1);
		const row = await env.D1.prepare("SELECT ext_id FROM gh_cache WHERE url_key = ? AND storage = 'GDRIVE'").bind(cacheKey).first().catch(() => null);
		if (row && row.ext_id) fileId = row.ext_id;
	}
	if (!fileId) {
		const found = await gdFindFile(env, cacheKey).catch(() => null);
		if (found && found.id) fileId = found.id;
	}
	if (fileId) return gdDeleteFile(env, fileId);
	return false;
}

async function gdListFiles(env, pageSize = 200) {
	const token = await gdGetAccessToken(env);
	if (!token) return [];
	const q = gdQueryBase(env);
	const url = `https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(q)}&fields=files(id,name,size,mimeType,description,appProperties,createdTime)&orderBy=createdTime%20desc&pageSize=${Math.min(pageSize, 500)}`;
	const resp = await fetch(url, { headers: { Authorization: 'Bearer ' + token } });
	if (!resp.ok) return [];
	const data = await resp.json();
	return (data && data.files) || [];
}

async function gdUploadStream(env, cacheKey, targetUrl, bodyStream, contentType, contentLength, etag, now, ttl) {
	const token = await gdGetAccessToken(env);
	if (!token) return null;

	const folderId = String((env && env.GD_FOLDER_ID) || '').trim();
	const meta = {
		name: cacheKey,
		description: String(targetUrl || '').slice(0, 4096),
		...(folderId ? { parents: [folderId] } : {}),
		appProperties: {
			gh_acc: '1',
			ct: String(contentType || 'application/octet-stream').slice(0, 90),
			etag: String(etag || '').slice(0, 90),
			stored_at: String(now),
			ttl: String(ttl),
			size: String(contentLength || 0),
		},
	};

	const initHeaders = {
		Authorization: 'Bearer ' + token,
		'Content-Type': 'application/json; charset=UTF-8',
		'X-Upload-Content-Type': contentType || 'application/octet-stream',
	};
	if (contentLength > 0) initHeaders['X-Upload-Content-Length'] = String(contentLength);

	const initResp = await fetch('https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id,size', {
		method: 'POST',
		headers: initHeaders,
		body: JSON.stringify(meta),
	});
	if (!initResp.ok) return null;
	const uploadUrl = initResp.headers.get('location');
	if (!uploadUrl) return null;

	const putHeaders = { 'Content-Type': contentType || 'application/octet-stream' };
	if (contentLength > 0) putHeaders['Content-Length'] = String(contentLength);

	const putResp = await fetch(uploadUrl, {
		method: 'PUT',
		headers: putHeaders,
		body: bodyStream,
		duplex: 'half',
	});
	if (!putResp.ok) return null;
	const uploaded = await putResp.json().catch(() => null);
	if (!uploaded || !uploaded.id) return null;

	if (env.KV) {
		await env.KV.put(KV_GDID_PREFIX + cacheKey, JSON.stringify({
			id: uploaded.id,
			url: targetUrl,
			contentType,
			etag,
			size: Number(uploaded.size || contentLength || 0),
			stored_at: now,
			ttl,
		}), { expirationTtl: ttl }).catch(() => {});
	}
	return uploaded;
}

// ---------- Persistent Storage Cache (KV / R2 / Google Drive / D1) ----------

function buildCacheHitHeaders(contentType, etag, source) {
	const h = new Headers();
	h.set('Content-Type', contentType || 'application/octet-stream');
	if (etag) h.set('ETag', etag);
	h.set('Cache-Control', 'public, max-age=300, s-maxage=7200');
	h.set('Access-Control-Allow-Origin', '*');
	h.set('X-Content-Type-Options', 'nosniff');
	h.set('X-Cache', source);
	return h;
}

async function readCache(env, cacheKey, ttl) {
	const hasGd = isGDriveConfigured(env);
	if (!env || (!env.KV && !env.R2 && !hasGd)) return null;
	const now = Math.floor(Date.now() / 1000);
	try {
		if (env.D1) {
			await ensureD1Tables(env.D1);
			const row = await env.D1.prepare(
				'SELECT storage, ext_id, content_type, etag, size, stored_at, ttl FROM gh_cache WHERE url_key = ?'
			).bind(cacheKey).first();
			if (row && row.stored_at + row.ttl >= now) {
				if (row.storage === 'KV' && env.KV) {
					const { value } = await env.KV.getWithMetadata(cacheKey, 'arrayBuffer');
					if (value) return new Response(value, { status: 200, headers: buildCacheHitHeaders(row.content_type, row.etag, 'HIT-KV') });
				} else if (row.storage === 'R2' && env.R2) {
					const obj = await env.R2.get(cacheKey);
					if (obj) {
						const h = buildCacheHitHeaders(row.content_type || (obj.httpMetadata && obj.httpMetadata.contentType), row.etag, 'HIT-R2');
						h.set('Content-Length', String(obj.size));
						return new Response(obj.body, { status: 200, headers: h });
					}
				} else if (row.storage === 'GDRIVE' && hasGd && row.ext_id) {
					const dl = await gdDownloadStream(env, row.ext_id);
					if (dl && dl.body) {
						const h = buildCacheHitHeaders(row.content_type, row.etag, 'HIT-GDRIVE');
						if (row.size) h.set('Content-Length', String(row.size));
						return new Response(dl.body, { status: 200, headers: h });
					}
				}
			}
			return null;
		}
		if (env.KV) {
			const { value, metadata } = await env.KV.getWithMetadata(cacheKey, 'arrayBuffer');
			if (value) return new Response(value, { status: 200, headers: buildCacheHitHeaders(metadata && metadata.contentType, metadata && metadata.etag, 'HIT-KV') });
		}
		if (env.R2) {
			const obj = await env.R2.get(cacheKey);
			if (obj && obj.customMetadata) {
				const storedAt = Number(obj.customMetadata.stored_at || 0);
				if (storedAt + ttl >= now) {
					const h = buildCacheHitHeaders(obj.httpMetadata && obj.httpMetadata.contentType, obj.customMetadata.etag, 'HIT-R2');
					h.set('Content-Length', String(obj.size));
					return new Response(obj.body, { status: 200, headers: h });
				}
			}
		}
		if (hasGd) {
			let gdMeta = null;
			if (env.KV) gdMeta = await env.KV.get(KV_GDID_PREFIX + cacheKey, 'json').catch(() => null);
			if (!gdMeta) {
				const f = await gdFindFile(env, cacheKey);
				if (f && f.id) {
					const ap = f.appProperties || {};
					gdMeta = {
						id: f.id,
						contentType: ap.ct || f.mimeType,
						etag: ap.etag || '',
						size: Number(f.size || ap.size || 0),
						stored_at: Number(ap.stored_at || Math.floor(new Date(f.createdTime).getTime() / 1000) || 0),
						ttl: Number(ap.ttl || ttl),
					};
				}
			}
			if (gdMeta && gdMeta.id && gdMeta.stored_at + (gdMeta.ttl || ttl) >= now) {
				const dl = await gdDownloadStream(env, gdMeta.id);
				if (dl && dl.body) {
					const h = buildCacheHitHeaders(gdMeta.contentType, gdMeta.etag, 'HIT-GDRIVE');
					if (gdMeta.size) h.set('Content-Length', String(gdMeta.size));
					return new Response(dl.body, { status: 200, headers: h });
				}
			}
		}
	} catch {}
	return null;
}

async function writeCache(env, ctx, cacheKey, targetUrl, upstreamResp, resHeaders, contentType, ttl) {
	const contentLength = Number(upstreamResp.headers.get('content-length') || 0);
	const etag = resHeaders.get('etag') || '';
	const now = Math.floor(Date.now() / 1000);
	const useKv = env.KV && contentLength > 0 && contentLength <= KV_MAX_BYTES;
	const useR2 = !!env.R2;
	const gdMax = getGDriveMaxBytes(env);
	const useGd = isGDriveConfigured(env) && (gdMax === 0 || contentLength <= gdMax);

	const recordD1 = (storage, size, extId = '') => {
		if (!env.D1) return Promise.resolve();
		return ensureD1Tables(env.D1)
			.then(() => env.D1.prepare(
				'INSERT OR REPLACE INTO gh_cache (url_key, url, storage, ext_id, content_type, etag, size, stored_at, ttl) VALUES (?,?,?,?,?,?,?,?,?)'
			).bind(cacheKey, targetUrl, storage, extId, contentType || '', etag, size, now, ttl).run())
			.catch(() => {});
	};

	try {
		if (useKv) {
			const bytes = await upstreamResp.arrayBuffer();
			await env.KV.put(cacheKey, bytes, {
				expirationTtl: ttl,
				metadata: { url: targetUrl, contentType, etag, size: bytes.byteLength, stored_at: String(now), ttl: String(ttl) },
			});
			ctx.waitUntil(recordD1('KV', bytes.byteLength));
			const h = new Headers(resHeaders);
			h.set('X-Cache', 'MISS-STORE-KV');
			return new Response(bytes, { status: 200, headers: h });
		}
		if (useR2 && upstreamResp.body) {
			const [clientStream, cacheStream] = upstreamResp.body.tee();
			ctx.waitUntil(
				env.R2.put(cacheKey, cacheStream, {
					httpMetadata: { contentType, cacheControl: 'public, max-age=300, s-maxage=7200' },
					customMetadata: { url: targetUrl, etag, stored_at: String(now), ttl: String(ttl) },
				}).then(() => recordD1('R2', contentLength)).catch(() => {})
			);
			const h = new Headers(resHeaders);
			h.set('X-Cache', 'MISS-STORE-R2');
			return new Response(clientStream, { status: 200, headers: h });
		}
		if (useGd && upstreamResp.body) {
			const [clientStream, cacheStream] = upstreamResp.body.tee();
			ctx.waitUntil(
				gdUploadStream(env, cacheKey, targetUrl, cacheStream, contentType, contentLength, etag, now, ttl)
					.then(uploaded => {
						if (uploaded && uploaded.id) {
							return recordD1('GDRIVE', Number(uploaded.size || contentLength || 0), uploaded.id);
						}
					})
					.catch(() => {})
			);
			const h = new Headers(resHeaders);
			h.set('X-Cache', 'MISS-STORE-GDRIVE');
			return new Response(clientStream, { status: 200, headers: h });
		}
	} catch {}
	return null;
}

// ---------- Proxy Core ----------

function rewriteHtmlLinks(html, targetUrl, host) {
	html = html.replace(
		/(?<![/\w.:-])(https?:\/\/)(github\.githubassets\.com|avatars\.githubusercontent\.com|user-images\.githubusercontent\.com|private-user-images\.githubusercontent\.com|camo\.githubusercontent\.com|raw\.githubusercontent\.com|codeload\.github\.com|objects\.githubusercontent\.com|api\.github\.com|gist\.github\.com|gist\.githubusercontent\.com|collector\.github\.com|alive\.github\.com|github\.com)/g,
		(m, scheme, h) => '/' + scheme + h
	);
	html = html.replace(
		/(?<!:)(\/\/)(github\.com|raw\.githubusercontent\.com|codeload\.github\.com|objects\.githubusercontent\.com|api\.github\.com|gist\.github\.com|gist\.githubusercontent\.com|github\.githubassets\.com)(?=\/)/g,
		(m, p1, p2) => '//' + host + '/https://' + p2
	);
	html = html.replace(
		/(?<![/\w.:-])github\.githubassets\.com(?=[/"'\s>])/g,
		'https://' + host + '/https://github.githubassets.com'
	);
	return html;
}

async function proxyRequest(request, targetUrlStr, host, env, ctx, rateInfo) {
	let target;
	try {
		target = new URL(targetUrlStr);
	} catch {
		return renderErrorPage(400, 'Invalid URL', 'Unable to parse the target URL.', targetUrlStr, request);
	}
	if (target.protocol !== 'https:' && target.protocol !== 'http:') {
		return renderErrorPage(400, 'Unsupported Protocol', 'Only HTTP and HTTPS URLs are supported.', targetUrlStr, request);
	}
	if (!isAllowedHost(target.hostname)) {
		return renderErrorPage(403, 'Host Not Allowed', 'Only GitHub domains are permitted.', target.hostname, request);
	}

	let method = request.method;
	const reqHeaders = new Headers();
	for (const [k, v] of request.headers) {
		if (STRIP_REQ_HEADERS.has(k.toLowerCase())) continue;
		reqHeaders.set(k, v);
	}
	if (!reqHeaders.has('User-Agent')) reqHeaders.set('User-Agent', 'Mozilla/5.0 (compatible; GitHub-Mirror)');
	if (!reqHeaders.has('Accept')) reqHeaders.set('Accept', '*/*');

	let body = (method === 'GET' || method === 'HEAD') ? null : request.body;

	const cacheTtl = getCacheTtl(env);
	let cacheKey = null;
	const originalHref = target.href;
	if (method === 'GET' && cacheTtl > 0) {
		cacheKey = await sha256Hex(originalHref);
		const hit = await readCache(env, cacheKey, cacheTtl);
		if (hit) {
			if (rateInfo && rateInfo.limit > 0) {
				hit.headers.set('X-RateLimit-Limit', String(rateInfo.limit));
				hit.headers.set('X-RateLimit-Remaining', String(rateInfo.remaining));
			}
			return hit;
		}
	}

	for (let hop = 0; hop < 6; hop++) {
		let upstream;
		try {
			upstream = await fetch(target.href, {
				method,
				headers: reqHeaders,
				body,
				redirect: 'manual',
				...(body ? { duplex: 'half' } : {}),
			});
		} catch (e) {
			return renderErrorPage(502, 'Upstream Error', 'Failed to reach upstream host.', String((e && e.message) || e), request);
		}

		if ([301, 302, 303, 307, 308].includes(upstream.status)) {
			const location = upstream.headers.get('location');
			if (!location) return new Response(upstream.body, { status: upstream.status, headers: upstream.headers });
			let nextUrl;
			try {
				nextUrl = new URL(location, target);
			} catch {
				return renderErrorPage(502, 'Invalid Redirect', 'Upstream returned a malformed redirect location.', location, request);
			}
			if (!isAllowedHost(nextUrl.hostname)) {
				return renderErrorPage(403, 'Redirect Blocked', 'Redirect target is outside allowed domains.', nextUrl.href, request);
			}
			if (upstream.status === 303 || ((upstream.status === 301 || upstream.status === 302) && method !== 'GET' && method !== 'HEAD')) {
				method = 'GET';
				body = null;
			}
			target = nextUrl;
			continue;
		}

		const resHeaders = new Headers();
		for (const [k, v] of upstream.headers) {
			if (STRIP_RES_HEADERS.has(k.toLowerCase())) continue;
			resHeaders.set(k, v);
		}
		resHeaders.set('Access-Control-Allow-Origin', '*');
		resHeaders.set('X-Content-Type-Options', 'nosniff');
		if (rateInfo && rateInfo.limit > 0) {
			resHeaders.set('X-RateLimit-Limit', String(rateInfo.limit));
			resHeaders.set('X-RateLimit-Remaining', String(rateInfo.remaining));
		}

		const contentType = (resHeaders.get('content-type') || '').toLowerCase();
		const contentLength = Number(upstream.headers.get('content-length') || 0);

		if (isGitProtocol(target, contentType)) {
			resHeaders.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
			resHeaders.set('Pragma', 'no-cache');
			return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: resHeaders });
		}

		if (upstream.status === 200 && contentType.includes('text/html') && (!contentLength || contentLength < 5 * 1024 * 1024)) {
			try {
				const raw = await upstream.text();
				const rewritten = rewriteHtmlLinks(raw, target, host);
				resHeaders.set('Cache-Control', 'no-store');
				return new Response(rewritten, { status: 200, headers: resHeaders });
			} catch {}
		}

		if (contentType.includes('text/html')) {
			resHeaders.set('Cache-Control', 'no-store');
		} else {
			resHeaders.set('Cache-Control', 'public, max-age=300, s-maxage=7200');
			if (method === 'GET' && upstream.status === 200 && cacheKey && cacheTtl > 0 && upstream.body) {
				const cachedResp = await writeCache(env, ctx, cacheKey, originalHref, upstream, resHeaders, contentType, cacheTtl);
				if (cachedResp) return cachedResp;
			}
		}
		return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: resHeaders });
	}
	return renderErrorPage(508, 'Too Many Redirects', 'Exceeded maximum redirect limit (6).', '', request);
}

// ---------- Admin Data Operations ----------

async function listAllIps(env, query = '', statusFilter = 'all') {
	const q = query.trim().toLowerCase();
	const now = Math.floor(Date.now() / 1000);
	const cfg = await getRateLimitConfig(env);
	const rulesMap = await getAllIpRulesMap(env);
	const byIp = new Map();

	if (env && env.D1) {
		await ensureD1Tables(env.D1);
		const res = await env.D1.prepare(
			'SELECT ip, country, total_requests, blocked_requests, window_start, window_count, status, note, last_path, last_host, last_seen, first_seen FROM ip_logs ORDER BY last_seen DESC LIMIT 500'
		).all();
		for (const r of (res && res.results) || []) byIp.set(r.ip, r);
	} else {
		if (env && env.KV) {
			const listed = await env.KV.list({ prefix: KV_RL_PREFIX, limit: 500 });
			const keys = (listed && listed.keys) || [];
			const fetched = await Promise.all(keys.map(k => env.KV.get(k.name, 'json').catch(() => null)));
			for (const r of fetched) if (r && r.ip) byIp.set(r.ip, r);
		}
		for (const [ip, r] of memIpLogs.entries()) {
			const ex = byIp.get(ip);
			if (!ex || (r.last_seen || 0) >= (ex.last_seen || 0)) byIp.set(ip, r);
		}
		// Ensure manually banned/whitelisted IPs with no traffic yet appear too
		for (const [ip, rule] of rulesMap.entries()) {
			if (!byIp.has(ip)) {
				byIp.set(ip, {
					ip, country: '', total_requests: 0, blocked_requests: 0,
					window_start: 0, window_count: 0, status: rule.status,
					note: rule.note || '', last_path: '', last_host: '',
					last_seen: Math.floor((rule.updatedAt || Date.now()) / 1000),
					first_seen: Math.floor((rule.updatedAt || Date.now()) / 1000),
				});
			}
		}
	}

	const mapped = Array.from(byIp.values()).map(r => {
		const rule = rulesMap.get(r.ip);
		const effectiveStatus = rule ? rule.status : (r.status || 'normal');
		const effectiveNote = (rule && rule.note) || r.note || '';
		const activeWindowCount = (now - (r.window_start || 0) < cfg.rateWindow) ? (r.window_count || 0) : 0;
		return {
			ip: r.ip,
			country: r.country || '',
			totalRequests: r.total_requests || 0,
			blockedRequests: r.blocked_requests || 0,
			windowCount: activeWindowCount,
			windowStart: r.window_start || 0,
			status: effectiveStatus,
			note: effectiveNote,
			lastPath: r.last_path || '',
			lastHost: r.last_host || '',
			lastSeen: r.last_seen || 0,
			firstSeen: r.first_seen || 0,
			isLimited: effectiveStatus !== 'whitelist' && cfg.rateLimit > 0 && activeWindowCount >= cfg.rateLimit,
		};
	}).sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));

	return mapped.filter(item => {
		if (statusFilter === 'banned' && item.status !== 'banned') return false;
		if (statusFilter === 'whitelist' && item.status !== 'whitelist') return false;
		if (statusFilter === 'limited' && !item.isLimited && item.blockedRequests === 0) return false;
		if (q) {
			const hay = `${item.ip} ${item.lastPath} ${item.lastHost} ${item.country} ${item.note}`.toLowerCase();
			if (!hay.includes(q)) return false;
		}
		return true;
	});
}

async function applyIpAction(env, { action, ip, note }) {
	const now = Math.floor(Date.now() / 1000);

	if (action === 'clear_all') {
		const rules = await getAllIpRulesMap(env);
		for (const key of Array.from(memIpLogs.keys())) {
			if (!rules.has(key)) memIpLogs.delete(key);
		}
		if (env && env.D1) {
			await ensureD1Tables(env.D1);
			await env.D1.prepare("DELETE FROM ip_logs WHERE status = 'normal'").run();
		}
		if (env && env.KV) {
			const listed = await env.KV.list({ prefix: KV_RL_PREFIX, limit: 1000 });
			await Promise.all(((listed && listed.keys) || []).map(async k => {
				const kIp = k.name.slice(KV_RL_PREFIX.length);
				if (!rules.has(kIp)) await env.KV.delete(k.name).catch(() => {});
			}));
		}
		return { ok: true };
	}

	const cleanIp = String(ip || '').trim().toLowerCase();
	if (!cleanIp || cleanIp.length > 64) {
		return { ok: false, error: '无效的 IP 地址' };
	}

	try {
		if (action === 'delete') {
			memIpLogs.delete(cleanIp);
			await setIpRule(env, cleanIp, 'normal');
			if (env && env.D1) {
				await ensureD1Tables(env.D1);
				await env.D1.prepare('DELETE FROM ip_logs WHERE ip = ?').bind(cleanIp).run();
			}
			if (env && env.KV) {
				await env.KV.delete(KV_RL_PREFIX + cleanIp);
			}
			return { ok: true };
		}

		if (action === 'reset') {
			const mem = memIpLogs.get(cleanIp);
			if (mem) {
				mem.window_count = 0;
				mem.window_start = now;
			}
			if (env && env.D1) {
				await ensureD1Tables(env.D1);
				await env.D1.prepare('UPDATE ip_logs SET window_count = 0, window_start = ? WHERE ip = ?').bind(now, cleanIp).run();
			}
			if (env && env.KV) {
				const rec = await env.KV.get(KV_RL_PREFIX + cleanIp, 'json').catch(() => null);
				if (rec) {
					rec.window_count = 0;
					rec.window_start = now;
					await env.KV.put(KV_RL_PREFIX + cleanIp, JSON.stringify(rec));
				}
			}
			return { ok: true };
		}

		const statusMap = { ban: 'banned', unban: 'normal', whitelist: 'whitelist' };
		const newStatus = statusMap[action];
		if (!newStatus) return { ok: false, error: '不支持的操作' };

		await setIpRule(env, cleanIp, newStatus, note || '');
		return { ok: true };
	} catch (e) {
		return { ok: false, error: String((e && e.message) || e) };
	}
}

async function listCacheEntries(env, source = 'auto', query = '') {
	const q = query.trim().toLowerCase();
	const now = Math.floor(Date.now() / 1000);
	const defaultTtl = getCacheTtl(env);
	const entries = [];

	const hasGd = isGDriveConfigured(env);
	const wantD1 = (source === 'd1' || (source === 'auto' && env && env.D1));
	const wantKv = (source === 'kv' || (source === 'auto' && env && env.KV && !env.D1));
	const wantR2 = (source === 'r2' || (source === 'auto' && env && env.R2 && !env.D1));
	const wantGd = (source === 'gdrive' || (source === 'auto' && hasGd && !env.D1));

	if (wantD1 && env && env.D1) {
		await ensureD1Tables(env.D1);
		const res = await env.D1.prepare(
			'SELECT url_key, url, storage, content_type, etag, size, stored_at, ttl FROM gh_cache ORDER BY stored_at DESC LIMIT 500'
		).all();
		for (const r of (res && res.results) || []) {
			const expiresAt = (r.stored_at || 0) + (r.ttl || defaultTtl);
			entries.push({
				key: r.url_key,
				url: r.url || '',
				storage: r.storage || 'UNKNOWN',
				source: 'D1',
				contentType: r.content_type || '',
				size: r.size || 0,
				storedAt: r.stored_at || 0,
				ttl: r.ttl || defaultTtl,
				expiresAt,
				expired: expiresAt < now,
			});
		}
	}

	if (wantKv && env && env.KV) {
		const listed = await env.KV.list({ limit: 500 });
		for (const k of (listed && listed.keys) || []) {
			if (isInternalKvKey(k.name)) continue;
			const m = k.metadata || {};
			const storedAt = Number(m.stored_at || 0);
			const ttl = Number(m.ttl || defaultTtl);
			const expiresAt = k.expiration || (storedAt ? storedAt + ttl : 0);
			entries.push({
				key: k.name,
				url: m.url || '',
				storage: 'KV',
				source: 'KV',
				contentType: m.contentType || '',
				size: Number(m.size || 0),
				storedAt,
				ttl,
				expiresAt,
				expired: expiresAt > 0 && expiresAt < now,
			});
		}
	}

	if (wantR2 && env && env.R2) {
		const listed = await env.R2.list({ limit: 500, include: ['httpMetadata', 'customMetadata'] });
		for (const obj of (listed && listed.objects) || []) {
			if (obj.key.startsWith(R2_SYS_PREFIX)) continue;
			const cm = obj.customMetadata || {};
			const storedAt = Number(cm.stored_at || Math.floor(new Date(obj.uploaded).getTime() / 1000) || 0);
			const ttl = Number(cm.ttl || defaultTtl);
			const expiresAt = storedAt + ttl;
			entries.push({
				key: obj.key,
				url: cm.url || '',
				storage: 'R2',
				source: 'R2',
				contentType: (obj.httpMetadata && obj.httpMetadata.contentType) || '',
				size: obj.size || 0,
				storedAt,
				ttl,
				expiresAt,
				expired: expiresAt < now,
			});
		}
	}

	if (wantGd && hasGd) {
		const files = await gdListFiles(env, 200).catch(() => []);
		for (const f of files) {
			const ap = f.appProperties || {};
			const storedAt = Number(ap.stored_at || Math.floor(new Date(f.createdTime).getTime() / 1000) || 0);
			const ttl = Number(ap.ttl || defaultTtl);
			const expiresAt = storedAt + ttl;
			entries.push({
				key: f.name,
				fileId: f.id,
				url: f.description || '',
				storage: 'GDRIVE',
				source: 'GDRIVE',
				contentType: ap.ct || f.mimeType || '',
				size: Number(f.size || ap.size || 0),
				storedAt,
				ttl,
				expiresAt,
				expired: expiresAt < now,
			});
		}
	}

	return entries.filter(e => {
		if (!q) return true;
		return e.key.toLowerCase().includes(q) ||
			e.url.toLowerCase().includes(q) ||
			e.storage.toLowerCase().includes(q) ||
			e.contentType.toLowerCase().includes(q);
	});
}

async function deleteCacheEntries(env, payload) {
	const mode = payload.mode || 'keys';
	const targets = new Set(Array.isArray(payload.targets) && payload.targets.length ? payload.targets.map(s => String(s).toLowerCase()) : ['kv', 'r2', 'd1', 'gdrive']);
	const deleted = { kv: 0, r2: 0, d1: 0, gdrive: 0 };

	const deleteKeysFromTargets = async (keys) => {
		const unique = Array.from(new Set(keys.map(k => String(k || '').trim()).filter(Boolean)));
		for (const k of unique) {
			if (targets.has('kv') && env && env.KV && !isInternalKvKey(k)) {
				await env.KV.delete(k).catch(() => {});
				deleted.kv += 1;
			}
			if (targets.has('r2') && env && env.R2 && !k.startsWith(R2_SYS_PREFIX)) {
				await env.R2.delete(k).catch(() => {});
				deleted.r2 += 1;
			}
			if (targets.has('gdrive') && isGDriveConfigured(env)) {
				const ok = await gdDeleteByKey(env, k).catch(() => false);
				if (ok) deleted.gdrive += 1;
			}
			if (targets.has('d1') && env && env.D1) {
				await ensureD1Tables(env.D1);
				const res = await env.D1.prepare('DELETE FROM gh_cache WHERE url_key = ?').bind(k).run().catch(() => null);
				if (!res || !res.meta || res.meta.changes !== 0) deleted.d1 += 1;
			}
		}
	};

	if (mode === 'keys') {
		const list = Array.isArray(payload.keys) ? payload.keys : (payload.key ? [payload.key] : []);
		await deleteKeysFromTargets(list);
		return { ok: true, deleted };
	}

	if (mode === 'url') {
		const raw = String(payload.url || '').trim();
		if (!raw) return { ok: false, error: '请输入 URL 或缓存键' };
		let key = raw;
		if (!/^[a-f0-9]{64}$/i.test(raw)) {
			const resolved = resolveTargetUrl(raw);
			try {
				key = await sha256Hex(new URL(resolved).href);
			} catch {
				return { ok: false, error: 'URL 格式无效' };
			}
		} else {
			key = raw.toLowerCase();
		}
		await deleteKeysFromTargets([key]);
		return { ok: true, key, deleted };
	}

	if (mode === 'expired') {
		const now = Math.floor(Date.now() / 1000);
		const expiredKeys = [];
		if (env && env.D1) {
			await ensureD1Tables(env.D1);
			const res = await env.D1.prepare('SELECT url_key FROM gh_cache WHERE stored_at + ttl < ?').bind(now).all();
			for (const r of (res && res.results) || []) expiredKeys.push(r.url_key);
		}
		if (env && env.R2) {
			const defaultTtl = getCacheTtl(env);
			const listed = await env.R2.list({ limit: 500, include: ['customMetadata'] });
			for (const obj of (listed && listed.objects) || []) {
				if (obj.key.startsWith(R2_SYS_PREFIX)) continue;
				const cm = obj.customMetadata || {};
				const storedAt = Number(cm.stored_at || 0);
				const ttl = Number(cm.ttl || defaultTtl);
				if (storedAt && storedAt + ttl < now) expiredKeys.push(obj.key);
			}
		}
		if (isGDriveConfigured(env)) {
			const defaultTtl = getCacheTtl(env);
			const files = await gdListFiles(env, 200).catch(() => []);
			for (const f of files) {
				const ap = f.appProperties || {};
				const storedAt = Number(ap.stored_at || Math.floor(new Date(f.createdTime).getTime() / 1000) || 0);
				const ttl = Number(ap.ttl || defaultTtl);
				if (storedAt && storedAt + ttl < now) expiredKeys.push(f.name);
			}
		}
		await deleteKeysFromTargets(expiredKeys);
		return { ok: true, count: expiredKeys.length, deleted };
	}

	if (mode === 'purge') {
		if (targets.has('d1') && env && env.D1) {
			await ensureD1Tables(env.D1);
			const res = await env.D1.prepare('DELETE FROM gh_cache').run();
			deleted.d1 = (res && res.meta && res.meta.changes) || 1;
		}
		if (targets.has('kv') && env && env.KV) {
			let cursor;
			do {
				const listed = await env.KV.list({ cursor, limit: 1000 });
				for (const k of (listed && listed.keys) || []) {
					if (isInternalKvKey(k.name)) continue;
					await env.KV.delete(k.name).catch(() => {});
					deleted.kv += 1;
				}
				cursor = listed && !listed.list_complete ? listed.cursor : undefined;
			} while (cursor);
		}
		if (targets.has('r2') && env && env.R2) {
			let cursor;
			do {
				const listed = await env.R2.list({ cursor, limit: 500 });
				const keys = ((listed && listed.objects) || []).map(o => o.key).filter(k => !k.startsWith(R2_SYS_PREFIX));
				if (keys.length) {
					await env.R2.delete(keys).catch(() => {});
					deleted.r2 += keys.length;
				}
				cursor = listed && listed.truncated ? listed.cursor : undefined;
			} while (cursor);
		}
		if (targets.has('gdrive') && isGDriveConfigured(env)) {
			const files = await gdListFiles(env, 500).catch(() => []);
			for (const f of files) {
				const ok = await gdDeleteFile(env, f.id).catch(() => false);
				if (ok) deleted.gdrive += 1;
				if (env && env.KV && f.name) await env.KV.delete(KV_GDID_PREFIX + f.name).catch(() => {});
			}
		}
		return { ok: true, deleted };
	}

	return { ok: false, error: '不支持的删除模式' };
}

// ---------- Admin Router ----------

async function handleAdmin(request, url, env) {
	const pathname = url.pathname;
	const password = getAdminPassword(env);

	if (pathname === '/admin' || pathname === '/admin/') {
		if (!password) {
			return new Response(renderAdminUnconfiguredPage(), {
				status: 503,
				headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' },
			});
		}
		const authed = await isAdminAuthenticated(request, env);
		return new Response(authed ? renderAdminDashboardPage() : renderAdminLoginPage(), {
			status: 200,
			headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' },
		});
	}

	if (!password) {
		return jsonResponse({ ok: false, error: 'ADMIN_PASSWORD 未配置' }, 503);
	}

	if (pathname === '/admin/api/login' && request.method === 'POST') {
		let body = {};
		try { body = await request.json(); } catch {}
		const valid = await timingSafeEqualStr(String(body.password || ''), password);
		if (!valid) return jsonResponse({ ok: false, error: '密码错误' }, 401);
		const token = await createSessionToken(password);
		const secureFlag = url.protocol === 'https:' ? '; Secure' : '';
		return jsonResponse({ ok: true }, 200, {
			'Set-Cookie': `${ADMIN_COOKIE_NAME}=${token}; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=${ADMIN_SESSION_TTL}${secureFlag}`,
		});
	}

	if (pathname === '/admin/api/logout' && request.method === 'POST') {
		const secureFlag = url.protocol === 'https:' ? '; Secure' : '';
		return jsonResponse({ ok: true }, 200, {
			'Set-Cookie': `${ADMIN_COOKIE_NAME}=; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=0${secureFlag}`,
		});
	}

	if (!(await isAdminAuthenticated(request, env))) {
		return jsonResponse({ ok: false, error: 'Unauthorized' }, 401);
	}

	if (pathname === '/admin/api/overview' && request.method === 'GET') {
		const [cfg, ips, caches, logRes] = await Promise.all([
			getRateLimitConfig(env),
			listAllIps(env),
			listCacheEntries(env, 'auto', ''),
			listAccessLogs(env, { limit: 200 }),
		]);

		let totalRequests = 0, blockedRequests = 0, bannedIps = 0;
		for (const item of ips) {
			totalRequests += item.totalRequests;
			blockedRequests += item.blockedRequests;
			if (item.status === 'banned') bannedIps += 1;
		}

		// Build 12-bucket activity chart from recent logs (5-min buckets over last 60 min)
		const nowSec = Math.floor(Date.now() / 1000);
		const bucketSize = 300;
		const buckets = [];
		for (let i = 11; i >= 0; i--) {
			const end = nowSec - i * bucketSize;
			const start = end - bucketSize;
			buckets.push({ start, end, ok: 0, blocked: 0 });
		}
		const resourceCounts = new Map();
		for (const lg of logRes.items) {
			for (const b of buckets) {
				if (lg.ts >= b.start && lg.ts <= b.end) {
					if (lg.status === 403 || lg.status === 429) b.blocked += 1;
					else b.ok += 1;
					break;
				}
			}
			const resKey = lg.target || lg.path || '/';
			if (lg.type !== 'Asset') {
				const prev = resourceCounts.get(resKey) || { target: resKey, type: lg.type, count: 0 };
				prev.count += 1;
				resourceCounts.set(resKey, prev);
			}
		}

		const topResources = Array.from(resourceCounts.values()).sort((a, b) => b.count - a.count).slice(0, 6);
		const topIps = ips.slice().sort((a, b) => b.totalRequests - a.totalRequests).slice(0, 6);
		const ruleStorage = (env && env.D1) ? 'D1' : ((env && env.R2) ? 'R2' : ((env && env.KV) ? 'KV' : 'Memory'));

		return jsonResponse({
			ok: true,
			yourIp: getClientIp(request),
			currentHost: url.host,
			bindings: { kv: !!(env && env.KV), r2: !!(env && env.R2), d1: !!(env && env.D1), gdrive: isGDriveConfigured(env) },
			ruleStorage,
			cacheTtl: getCacheTtl(env),
			rateLimit: cfg.rateLimit,
			rateWindow: cfg.rateWindow,
			stats: {
				totalRequests,
				trackedIps: ips.length,
				blockedRequests,
				bannedIps,
				cacheCount: caches.length,
				logCount: logRes.items.length,
			},
			chart: buckets,
			topResources,
			topIps,
		});
	}

	if (pathname === '/admin/api/logs' && request.method === 'GET') {
		const data = await listAccessLogs(env, {
			q: url.searchParams.get('q') || '',
			ip: url.searchParams.get('ip') || '',
			host: url.searchParams.get('host') || 'all',
			status: url.searchParams.get('status') || 'all',
			type: url.searchParams.get('type') || 'all',
			limit: url.searchParams.get('limit') || '150',
		});
		return jsonResponse({ ok: true, ...data });
	}

	if (pathname === '/admin/api/logs/clear' && request.method === 'POST') {
		await clearAccessLogs(env);
		return jsonResponse({ ok: true });
	}

	if (pathname === '/admin/api/settings' && request.method === 'POST') {
		let body = {};
		try { body = await request.json(); } catch {}
		if (!isFinite(Number(body.rateLimit)) || !isFinite(Number(body.rateWindow))) {
			return jsonResponse({ ok: false, error: '无效的数值' }, 400);
		}
		const saved = await saveRateLimitConfig(env, body.rateLimit, body.rateWindow);
		return jsonResponse({ ok: true, ...saved });
	}

	if (pathname === '/admin/api/ips' && request.method === 'GET') {
		const q = url.searchParams.get('q') || '';
		const status = url.searchParams.get('status') || 'all';
		const cfg = await getRateLimitConfig(env);
		const items = await listAllIps(env, q, status);
		return jsonResponse({ ok: true, rateLimit: cfg.rateLimit, rateWindow: cfg.rateWindow, items });
	}

	if (pathname === '/admin/api/ips/action' && request.method === 'POST') {
		let body = {};
		try { body = await request.json(); } catch {}
		const result = await applyIpAction(env, body);
		return jsonResponse(result, result.ok ? 200 : 400);
	}

	if (pathname === '/admin/api/cache' && request.method === 'GET') {
		const source = url.searchParams.get('source') || 'auto';
		const q = url.searchParams.get('q') || '';
		const items = await listCacheEntries(env, source, q);
		return jsonResponse({ ok: true, items });
	}

	if (pathname === '/admin/api/cache/delete' && request.method === 'POST') {
		let body = {};
		try { body = await request.json(); } catch {}
		const result = await deleteCacheEntries(env, body);
		return jsonResponse(result, result.ok ? 200 : 400);
	}

	return jsonResponse({ ok: false, error: 'Not Found' }, 404);
}

// ============================================================
//  PUBLIC FRONTEND (Clean, Minimal, Zero Project Exposure)
// ============================================================

const PUBLIC_THEME_INIT = `<script>(function(){try{var t=localStorage.getItem('gh_pub_theme');if(!t)t=matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light';document.documentElement.setAttribute('data-theme',t);}catch(e){}})();</script>`;

const PUBLIC_CSS = `
:root {
	--bg: #fafafa;
	--surface: #ffffff;
	--subtle: #f4f4f5;
	--border: #e4e4e7;
	--border-strong: #d4d4d8;
	--text: #18181b;
	--text-2: #52525b;
	--muted: #71717a;
	--accent: #18181b;
	--accent-fg: #ffffff;
	--accent-hover: #27272a;
	--ok: #15803d;
	--ok-bg: #f0fdf4;
	--ok-bd: #bbf7d0;
	--err: #b91c1c;
	--err-bg: #fef2f2;
	--err-bd: #fecaca;
	--ring: rgba(24,24,27,.12);
	--font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
	--font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}
[data-theme="dark"] {
	--bg: #0b0c0f;
	--surface: #131519;
	--subtle: #1a1d24;
	--border: #252831;
	--border-strong: #343844;
	--text: #f4f4f5;
	--text-2: #a1a1aa;
	--muted: #71717a;
	--accent: #f4f4f5;
	--accent-fg: #0b0c0f;
	--accent-hover: #d4d4d8;
	--ok: #4ade80;
	--ok-bg: rgba(34,197,94,.12);
	--ok-bd: rgba(34,197,94,.28);
	--err: #f87171;
	--err-bg: rgba(239,68,68,.12);
	--err-bd: rgba(239,68,68,.28);
	--ring: rgba(244,244,245,.16);
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
	background: var(--bg); color: var(--text); font-family: var(--font-sans);
	font-size: 14px; line-height: 1.5; min-height: 100vh;
	display: flex; flex-direction: column; -webkit-font-smoothing: antialiased;
	transition: background .18s ease, color .18s ease;
}
button, input { font-family: inherit; font-size: inherit; color: inherit; }
.mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
@keyframes pubIn { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }
.btn {
	display: inline-flex; align-items: center; justify-content: center; gap: 6px;
	height: 36px; padding: 0 14px; border-radius: 8px;
	border: 1px solid var(--border-strong); background: var(--surface); color: var(--text);
	font-size: 13px; font-weight: 500; cursor: pointer; white-space: nowrap; text-decoration: none;
	transition: background .12s, border-color .12s, transform .08s;
}
.btn:hover { background: var(--subtle); border-color: var(--muted); }
.btn:active { transform: scale(.98); }
.btn-primary { background: var(--accent); color: var(--accent-fg); border-color: var(--accent); }
.btn-primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
.btn-sm { height: 28px; padding: 0 10px; font-size: 12px; border-radius: 6px; }
.btn-icon { width: 32px; height: 32px; padding: 0; }
.input {
	height: 42px; padding: 0 12px; border-radius: 8px;
	border: 1px solid var(--border-strong); background: var(--surface); color: var(--text);
	outline: none; transition: border-color .14s, box-shadow .14s;
}
.input:focus { border-color: var(--text); box-shadow: 0 0 0 3px var(--ring); }
.input::placeholder { color: var(--muted); }
.toast {
	position: fixed; bottom: 24px; left: 50%; transform: translateX(-50%) translateY(10px);
	background: var(--accent); color: var(--accent-fg); padding: 8px 14px;
	border-radius: 7px; font-size: 13px; font-weight: 500; opacity: 0; pointer-events: none;
	transition: opacity .18s, transform .18s; z-index: 100;
}
.toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
`;

function renderErrorPage(status, title, message, detail = '', request = null, extraHeaders = {}) {
	const accept = (request && request.headers.get('Accept')) || '';
	const wantsHtml = !request || accept.includes('text/html') || accept.includes('*/*');
	const ua = ((request && request.headers.get('User-Agent')) || '').toLowerCase();
	const isCli = ua.startsWith('git/') || ua.startsWith('curl/') || ua.startsWith('wget/');

	if (!wantsHtml || isCli) {
		const text = `${status} ${title}: ${message}${detail ? ' (' + detail + ')' : ''}\n`;
		return new Response(text, {
			status,
			headers: { 'Content-Type': 'text/plain;charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders },
		});
	}

	const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${status} ${escapeHtml(title)}</title>
${PUBLIC_THEME_INIT}
<style>
${PUBLIC_CSS}
body { align-items: center; justify-content: center; padding: 24px; }
.err-box { width: 100%; max-width: 440px; border: 1px solid var(--border); background: var(--surface); border-radius: 10px; padding: 28px; animation: pubIn .2s ease; }
.err-code { font-size: 12px; font-weight: 600; color: var(--muted); letter-spacing: .06em; margin-bottom: 6px; }
.err-title { font-size: 18px; font-weight: 600; margin-bottom: 8px; }
.err-msg { font-size: 13.5px; color: var(--text-2); line-height: 1.6; }
.err-detail { margin-top: 14px; padding: 8px 10px; background: var(--subtle); border: 1px solid var(--border); border-radius: 6px; font-size: 12px; color: var(--text-2); word-break: break-all; }
.err-foot { margin-top: 20px; }
</style>
</head>
<body>
<div class="err-box">
	<div class="err-code mono">HTTP ${status}</div>
	<h1 class="err-title">${escapeHtml(title)}</h1>
	<p class="err-msg">${escapeHtml(message)}</p>
	${detail ? `<div class="err-detail mono">${escapeHtml(detail)}</div>` : ''}
	<div class="err-foot"><a class="btn btn-sm" href="/">← 返回首页</a></div>
</div>
</body>
</html>`;
	return new Response(html, {
		status,
		headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders },
	});
}

function renderHomePage(host) {
	const safeHost = escapeHtml(host);
	return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GitHub Mirror</title>
${PUBLIC_THEME_INIT}
<style>
${PUBLIC_CSS}
.container { width: 100%; max-width: 680px; margin: 0 auto; padding: 0 20px; }
header { border-bottom: 1px solid var(--border); background: var(--surface); }
.topbar { height: 52px; display: flex; align-items: center; justify-content: space-between; }
.brand { display: inline-flex; align-items: center; gap: 8px; font-weight: 600; font-size: 14px; letter-spacing: -.01em; }
.brand svg { width: 18px; height: 18px; }
main { flex: 1; padding: 56px 0 64px; }
.intro { margin-bottom: 24px; }
.intro h1 { font-size: 22px; font-weight: 600; letter-spacing: -.02em; margin-bottom: 6px; }
.intro p { font-size: 13.5px; color: var(--text-2); }
.search-bar { display: flex; gap: 8px; }
.input-wrap { position: relative; flex: 1; display: flex; align-items: center; }
.input-wrap .input { width: 100%; padding: 0 34px 0 12px; font-size: 13px; }
.clear-btn {
	position: absolute; right: 8px; width: 22px; height: 22px; display: none;
	align-items: center; justify-content: center; border: none; background: transparent;
	color: var(--muted); border-radius: 4px; cursor: pointer;
}
.clear-btn:hover { color: var(--text); background: var(--subtle); }
.clear-btn.show { display: inline-flex; }
.search-bar .btn-primary { height: 42px; padding: 0 18px; }
.quick-row { display: flex; align-items: center; gap: 12px; margin-top: 10px; font-size: 12px; color: var(--muted); flex-wrap: wrap; }
.quick-link { background: none; border: none; padding: 0; color: var(--text-2); cursor: pointer; font-size: 12px; text-decoration: underline; text-underline-offset: 3px; text-decoration-color: var(--border-strong); transition: color .12s; }
.quick-link:hover { color: var(--text); text-decoration-color: var(--text); }
.panel { margin-top: 24px; border: 1px solid var(--border); background: var(--surface); border-radius: 10px; overflow: hidden; animation: pubIn .22s ease; }
.panel-head { display: flex; align-items: center; justify-content: space-between; padding: 10px 14px; border-bottom: 1px solid var(--border); background: var(--subtle); font-size: 12px; color: var(--text-2); }
.panel-head .repo-tag { font-weight: 600; color: var(--text); }
.branch-edit { display: inline-flex; align-items: center; gap: 6px; }
.branch-edit input { width: 84px; height: 24px; padding: 0 7px; font-size: 12px; border: 1px solid var(--border-strong); border-radius: 5px; background: var(--surface); color: var(--text); }
.result-item { padding: 12px 14px; border-bottom: 1px solid var(--border); display: flex; flex-direction: column; gap: 7px; }
.result-item:last-child { border-bottom: none; }
.result-item.primary { background: var(--subtle); }
.item-meta { display: flex; align-items: center; justify-content: space-between; font-size: 12px; }
.item-label { font-weight: 500; display: inline-flex; align-items: center; gap: 6px; }
.item-label svg { width: 14px; height: 14px; color: var(--muted); }
.item-badge { font-size: 11px; color: var(--muted); border: 1px solid var(--border); border-radius: 4px; padding: 1px 6px; background: var(--surface); }
.item-row { display: flex; gap: 6px; align-items: center; }
.item-val { flex: 1; min-width: 0; height: 34px; padding: 0 10px; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: var(--text); font-size: 12.5px; outline: none; }
.item-val:focus { border-color: var(--border-strong); }
.copy-btn { height: 34px; padding: 0 11px; font-size: 12px; }
.copy-btn.copied { color: var(--ok); border-color: var(--ok-bd); background: var(--ok-bg); }
.open-btn { width: 34px; height: 34px; padding: 0; }
.err-banner { margin-top: 20px; padding: 12px 14px; border-radius: 8px; border: 1px solid var(--err-bd); background: var(--err-bg); color: var(--err); font-size: 13px; animation: pubIn .18s ease; }
.usage { margin-top: 44px; }
.usage-title { font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); margin-bottom: 10px; }
.snippet-list { border: 1px solid var(--border); background: var(--surface); border-radius: 10px; overflow: hidden; }
.snippet { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 14px; border-bottom: 1px solid var(--border); }
.snippet:last-child { border-bottom: none; }
.snippet-left { min-width: 0; display: flex; align-items: baseline; gap: 12px; flex: 1; }
.snippet-name { width: 58px; flex-shrink: 0; font-size: 12px; color: var(--muted); }
.snippet-code { font-size: 12.5px; color: var(--text); overflow-x: auto; white-space: nowrap; }
footer { border-top: 1px solid var(--border); padding: 18px 0; font-size: 12px; color: var(--muted); }
.foot-inner { display: flex; align-items: center; justify-content: space-between; }
@media (max-width: 560px) {
	main { padding: 32px 0 48px; }
	.search-bar { flex-direction: column; }
	.snippet-left { flex-direction: column; gap: 2px; }
	.snippet-name { width: auto; }
}
</style>
</head>
<body>
<header>
	<div class="container topbar">
		<div class="brand">
			<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 12h8M13 8l4 4-4 4"/></svg>
			<span>${safeHost}</span>
		</div>
		<button class="btn btn-icon" id="theme-toggle" title="切换主题" aria-label="切换主题">
			<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>
		</button>
	</div>
</header>

<main>
	<div class="container">
		<div class="intro">
			<h1>GitHub 链接加速</h1>
			<p>输入仓库地址、Raw 文件、Release 附件或 git clone 命令，生成镜像链接。</p>
		</div>

		<div class="search-bar">
			<div class="input-wrap">
				<input id="gh-input" class="input mono" autocomplete="off" spellcheck="false" placeholder="https://github.com/owner/repo 或 owner/repo">
				<button id="clear-btn" class="clear-btn" title="清空" aria-label="清空">
					<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>
				</button>
			</div>
			<button id="gen-btn" class="btn btn-primary">生成</button>
		</div>

		<div class="quick-row">
			<span>示例</span>
			<button class="quick-link mono" data-sample="torvalds/linux">torvalds/linux</button>
			<button class="quick-link mono" data-sample="https://raw.githubusercontent.com/octocat/Hello-World/master/README">raw/README</button>
			<button class="quick-link mono" data-sample="https://github.com/cli/cli/releases/download/v2.60.0/gh_2.60.0_linux_amd64.tar.gz">release</button>
		</div>

		<div id="output"></div>

		<section class="usage">
			<div class="usage-title">直接拼接用法</div>
			<div class="snippet-list">
				<div class="snippet">
					<div class="snippet-left">
						<span class="snippet-name">Clone</span>
						<code class="snippet-code mono">git clone https://${safeHost}/owner/repo.git</code>
					</div>
					<button class="btn btn-sm copy-static" data-copy="git clone https://${safeHost}/owner/repo.git">复制</button>
				</div>
				<div class="snippet">
					<div class="snippet-left">
						<span class="snippet-name">Raw</span>
						<code class="snippet-code mono">https://${safeHost}/raw.githubusercontent.com/owner/repo/main/file</code>
					</div>
					<button class="btn btn-sm copy-static" data-copy="https://${safeHost}/raw.githubusercontent.com/owner/repo/main/file">复制</button>
				</div>
				<div class="snippet">
					<div class="snippet-left">
						<span class="snippet-name">Prefix</span>
						<code class="snippet-code mono">https://${safeHost}/https://github.com/owner/repo</code>
					</div>
					<button class="btn btn-sm copy-static" data-copy="https://${safeHost}/https://github.com/owner/repo">复制</button>
				</div>
			</div>
		</section>
	</div>
</main>

<footer>
	<div class="container foot-inner">
		<span class="mono">${safeHost}</span>
		<span>仅支持公开仓库与公开文件</span>
	</div>
</footer>

<div id="toast" class="toast">已复制到剪贴板</div>

<script>
(function() {
	var $ = function(id) { return document.getElementById(id); };
	var input = $('gh-input'), clearBtn = $('clear-btn'), output = $('output'), toast = $('toast');
	var toastTimer = null, currentParsed = null;

	var ICONS = {
		copy: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
		check: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg>',
		ext: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
		term: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="m4 17 6-6-6-6M12 19h8"/></svg>',
		file: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>',
		box: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><path d="m3.3 7 8.7 5 8.7-5M12 22V12"/></svg>',
		globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>',
		link: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>'
	};

	function showToast(msg) {
		toast.textContent = msg || '已复制';
		toast.classList.add('show');
		clearTimeout(toastTimer);
		toastTimer = setTimeout(function() { toast.classList.remove('show'); }, 1600);
	}

	function esc(s) {
		return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
	}

	function copyText(text, btn) {
		var done = function() {
			showToast('已复制到剪贴板');
			if (btn) {
				var old = btn.innerHTML;
				btn.classList.add('copied');
				btn.innerHTML = ICONS.check + '<span>已复制</span>';
				setTimeout(function() { btn.classList.remove('copied'); btn.innerHTML = old; }, 1400);
			}
		};
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText(text).then(done, function() { fallbackCopy(text, done); });
		} else fallbackCopy(text, done);
	}

	function fallbackCopy(text, cb) {
		var ta = document.createElement('textarea');
		ta.value = text;
		ta.style.cssText = 'position:fixed;opacity:0;pointer-events:none';
		document.body.appendChild(ta);
		ta.select();
		try { document.execCommand('copy'); cb(); } catch (e) {}
		document.body.removeChild(ta);
	}

	function parseInput(raw) {
		var s = (raw || '').trim();
		if (!s) return null;
		s = s.replace(/^git\\s+clone\\s+(?:--\\S+\\s+)*/i, '').trim().replace(/^["']|["']$/g, '');
		var ssh = s.match(/^git@github\\.com:([\\w.-]+)\\/([\\w.-]+?)(?:\\.git)?$/);
		if (ssh) return { type: 'repo', owner: ssh[1], repo: ssh[2], branch: 'main' };
		var m = s.match(/^https?:\\/\\/raw\\.githubusercontent\\.com\\/([\\w.-]+)\\/([\\w.-]+)\\/([^#?]+)$/);
		if (m) {
			var parts = m[3].split('/');
			return { type: 'raw', owner: m[1], repo: m[2], branch: parts.shift() || 'main', file: parts.join('/') };
		}
		m = s.match(/^https?:\\/\\/(?:www\\.)?github\\.com\\/([\\w.-]+)\\/([\\w.-]+?)(?:\\.git)?(\\/[^#?]*)?$/);
		if (m) {
			var owner = m[1], repo = m[2], rest = m[3] || '';
			if (/^\\/blob\\//.test(rest)) {
				var r2 = rest.slice(6), idx = r2.indexOf('/');
				if (idx > 0) return { type: 'raw', owner: owner, repo: repo, branch: r2.slice(0, idx), file: r2.slice(idx + 1) };
			}
			if (/^\\/raw\\//.test(rest)) {
				var r3 = rest.slice(5), idx2 = r3.indexOf('/');
				if (idx2 > 0) return { type: 'raw', owner: owner, repo: repo, branch: r3.slice(0, idx2), file: r3.slice(idx2 + 1) };
			}
			var rel = rest.match(/^\\/releases\\/download\\/([^/]+)\\/([^#?]+)$/);
			if (rel) return { type: 'release', owner: owner, repo: repo, branch: 'main', tag: rel[1], file: rel[2] };
			var arc = rest.match(/^\\/archive\\/(?:refs\\/heads\\/)?([^/]+)(?:\\/.*)?\\.zip$/);
			if (arc) return { type: 'repo', owner: owner, repo: repo, branch: arc[1] };
			return { type: 'repo', owner: owner, repo: repo, branch: 'main', path: rest };
		}
		m = s.match(/^https?:\\/\\/(gist\\.github\\.com|gist\\.githubusercontent\\.com)\\/(.+)$/);
		if (m) return { type: 'direct', rawUrl: s, host: m[1] };
		m = s.match(/^([\\w.-]+)\\/([\\w.-]+?)(?:\\.git)?$/);
		if (m) return { type: 'repo', owner: m[1], repo: m[2], branch: 'main' };
		return null;
	}

	function buildItems(p) {
		var base = 'https://' + location.host, list = [];
		if (p.type === 'direct') {
			var directUrl = base + '/' + p.rawUrl;
			list.push({ primary: true, icon: ICONS.link, label: '镜像链接', value: directUrl, open: directUrl });
			list.push({ icon: ICONS.term, label: 'curl 下载', value: 'curl -fsSLO ' + directUrl });
			return list;
		}
		var o = p.owner, r = p.repo, b = p.branch || 'main';
		if (p.type === 'raw' && p.file) {
			var rawUrl = base + '/raw.githubusercontent.com/' + o + '/' + r + '/' + b + '/' + p.file;
			list.push({ primary: true, icon: ICONS.file, label: 'Raw 文件直链', badge: b, value: rawUrl, open: rawUrl });
			list.push({ icon: ICONS.term, label: 'curl 下载', value: 'curl -fsSLO ' + rawUrl });
		}
		if (p.type === 'release' && p.tag && p.file) {
			var relUrl = base + '/' + o + '/' + r + '/releases/download/' + p.tag + '/' + p.file;
			list.push({ primary: true, icon: ICONS.box, label: 'Release 附件', badge: p.tag, value: relUrl, open: relUrl });
			list.push({ icon: ICONS.term, label: 'curl 下载', value: 'curl -fsSLO ' + relUrl });
		}
		list.push({ primary: p.type === 'repo', icon: ICONS.term, label: 'Git Clone', value: 'git clone ' + base + '/' + o + '/' + r + '.git' });
		list.push({ icon: ICONS.globe, label: '仓库页面', value: base + '/' + o + '/' + r + (p.path || ''), open: base + '/' + o + '/' + r + (p.path || '') });
		list.push({ icon: ICONS.box, label: '源码压缩包 (ZIP)', badge: b, value: base + '/' + o + '/' + r + '/archive/refs/heads/' + b + '.zip', open: base + '/' + o + '/' + r + '/archive/refs/heads/' + b + '.zip' });
		if (p.type !== 'raw') {
			var rawBase = base + '/raw.githubusercontent.com/' + o + '/' + r + '/' + b + '/README.md';
			list.push({ icon: ICONS.file, label: 'Raw 文件路径', value: rawBase, open: rawBase });
		}
		return list;
	}

	function render(p) {
		var items = buildItems(p);
		var headHtml = (p.owner && p.repo)
			? '<div class="panel-head"><span class="repo-tag mono">' + esc(p.owner + '/' + p.repo) + '</span><label class="branch-edit"><span>分支</span><input id="branch-input" class="mono" value="' + esc(p.branch || 'main') + '" spellcheck="false"></label></div>'
			: '';
		output.innerHTML = '<div class="panel">' + headHtml + items.map(function(item) {
			return '<div class="result-item' + (item.primary ? ' primary' : '') + '">'
				+ '<div class="item-meta"><span class="item-label">' + item.icon + '<span>' + esc(item.label) + '</span></span>'
				+ (item.badge ? '<span class="item-badge mono">' + esc(item.badge) + '</span>' : '') + '</div>'
				+ '<div class="item-row"><input class="item-val mono" readonly spellcheck="false" value="' + esc(item.value) + '" onclick="this.select()">'
				+ '<button class="btn copy-btn" data-copy="' + esc(item.value) + '">' + ICONS.copy + '<span>复制</span></button>'
				+ (item.open ? '<a class="btn open-btn" href="' + esc(item.open) + '" target="_blank" rel="noopener" title="打开">' + ICONS.ext + '</a>' : '')
				+ '</div></div>';
		}).join('') + '</div>';

		var brInput = $('branch-input');
		if (brInput) brInput.addEventListener('change', function() {
			if (!currentParsed) return;
			currentParsed.branch = brInput.value.trim() || 'main';
			render(currentParsed);
		});
	}

	function run() {
		var val = input.value.trim();
		clearBtn.classList.toggle('show', !!val);
		if (!val) { output.innerHTML = ''; currentParsed = null; return; }
		var p = parseInput(val);
		if (!p) {
			currentParsed = null;
			output.innerHTML = '<div class="err-banner">无法识别该地址，请输入 GitHub 仓库、Raw 文件、Release 链接或 owner/repo。</div>';
			return;
		}
		currentParsed = p;
		render(p);
	}

	$('gen-btn').addEventListener('click', run);
	input.addEventListener('input', function() { clearBtn.classList.toggle('show', !!input.value.trim()); });
	input.addEventListener('keydown', function(e) { if (e.key === 'Enter') run(); });
	input.addEventListener('paste', function() { setTimeout(run, 30); });
	clearBtn.addEventListener('click', function() { input.value = ''; run(); input.focus(); });

	document.addEventListener('click', function(e) {
		var sample = e.target.closest('.quick-link');
		if (sample) { input.value = sample.getAttribute('data-sample'); run(); return; }
		var cp = e.target.closest('.copy-btn, .copy-static');
		if (cp) copyText(cp.getAttribute('data-copy'), cp.classList.contains('copy-btn') ? cp : null);
	});

	$('theme-toggle').addEventListener('click', function() {
		var cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
		document.documentElement.setAttribute('data-theme', cur);
		try { localStorage.setItem('gh_pub_theme', cur); } catch (e) {}
	});
})();
</script>
</body>
</html>`;
}

// ============================================================
//  STANDALONE ADMIN SPA (/admin) - Independent Design System
// ============================================================

const ADMIN_THEME_INIT = `<script>(function(){try{var t=localStorage.getItem('gh_adm_theme')||'dark';document.documentElement.setAttribute('data-theme',t);}catch(e){}})();</script>`;

const ADMIN_CSS = `
:root {
	--a-bg: #f5f6f8;
	--a-sidebar: #ffffff;
	--a-card: #ffffff;
	--a-card-2: #f9fafb;
	--a-hover: #f3f4f6;
	--a-border: #e5e7eb;
	--a-border-2: #d1d5db;
	--a-text: #111827;
	--a-text-2: #4b5563;
	--a-muted: #6b7280;
	--a-primary: #2563eb;
	--a-primary-hover: #1d4ed8;
	--a-primary-soft: rgba(37, 99, 235, 0.1);
	--a-ok: #059669;
	--a-ok-soft: rgba(5, 150, 105, 0.1);
	--a-ok-bd: rgba(5, 150, 105, 0.25);
	--a-warn: #d97706;
	--a-warn-soft: rgba(217, 119, 6, 0.1);
	--a-warn-bd: rgba(217, 119, 6, 0.28);
	--a-danger: #dc2626;
	--a-danger-soft: rgba(220, 38, 38, 0.09);
	--a-danger-bd: rgba(220, 38, 38, 0.26);
	--a-shadow: 0 1px 2px rgba(0,0,0,.04), 0 4px 12px rgba(0,0,0,.03);
	--a-shadow-lg: 0 16px 40px rgba(0,0,0,.14);
	--a-font: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
	--a-mono: ui-monospace, SFMono-Regular, "JetBrains Mono", Menlo, Consolas, monospace;
}
[data-theme="dark"] {
	--a-bg: #090b10;
	--a-sidebar: #0e1117;
	--a-card: #12161f;
	--a-card-2: #171c27;
	--a-hover: #1c2230;
	--a-border: #222938;
	--a-border-2: #303a4f;
	--a-text: #f1f5f9;
	--a-text-2: #94a3b8;
	--a-muted: #64748b;
	--a-primary: #3b82f6;
	--a-primary-hover: #60a5fa;
	--a-primary-soft: rgba(59, 130, 246, 0.14);
	--a-ok: #34d399;
	--a-ok-soft: rgba(52, 211, 153, 0.12);
	--a-ok-bd: rgba(52, 211, 153, 0.28);
	--a-warn: #fbbf24;
	--a-warn-soft: rgba(251, 191, 36, 0.12);
	--a-warn-bd: rgba(251, 191, 36, 0.28);
	--a-danger: #f87171;
	--a-danger-soft: rgba(248, 113, 113, 0.12);
	--a-danger-bd: rgba(248, 113, 113, 0.28);
	--a-shadow: 0 1px 2px rgba(0,0,0,.25), 0 6px 18px rgba(0,0,0,.22);
	--a-shadow-lg: 0 24px 60px rgba(0,0,0,.55);
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { height: 100%; }
body {
	background: var(--a-bg); color: var(--a-text); font-family: var(--a-font);
	font-size: 13.5px; line-height: 1.5; -webkit-font-smoothing: antialiased;
	overflow-x: hidden;
}
button, input, select { font-family: inherit; font-size: inherit; color: inherit; }
.mono { font-family: var(--a-mono); font-variant-numeric: tabular-nums; }

@keyframes viewIn {
	from { opacity: 0; transform: translateY(8px); }
	to { opacity: 1; transform: translateY(0); }
}
@keyframes pulseDot {
	0%, 100% { opacity: 1; transform: scale(1); }
	50% { opacity: .45; transform: scale(.82); }
}
@keyframes spin {
	to { transform: rotate(360deg); }
}
@keyframes toastIn {
	from { opacity: 0; transform: translateX(20px) scale(.96); }
	to { opacity: 1; transform: translateX(0) scale(1); }
}
@keyframes modalIn {
	from { opacity: 0; transform: scale(.95) translateY(6px); }
	to { opacity: 1; transform: scale(1) translateY(0); }
}

.abtn {
	display: inline-flex; align-items: center; justify-content: center; gap: 6px;
	height: 34px; padding: 0 13px; border-radius: 8px;
	border: 1px solid var(--a-border-2); background: var(--a-card); color: var(--a-text);
	font-size: 12.5px; font-weight: 500; cursor: pointer; white-space: nowrap;
	transition: background .14s, border-color .14s, transform .08s, color .14s;
}
.abtn:hover { background: var(--a-hover); border-color: var(--a-muted); }
.abtn:active { transform: scale(.97); }
.abtn:disabled { opacity: .45; cursor: not-allowed; transform: none; }
.abtn-primary { background: var(--a-primary); color: #fff; border-color: var(--a-primary); }
.abtn-primary:hover { background: var(--a-primary-hover); border-color: var(--a-primary-hover); }
.abtn-danger { color: var(--a-danger); border-color: var(--a-danger-bd); background: var(--a-danger-soft); }
.abtn-danger:hover { border-color: var(--a-danger); background: var(--a-danger); color: #fff; }
.abtn-ok { color: var(--a-ok); border-color: var(--a-ok-bd); background: var(--a-ok-soft); }
.abtn-ok:hover { border-color: var(--a-ok); background: var(--a-ok); color: #fff; }
.abtn-xs { height: 26px; padding: 0 9px; font-size: 11.5px; border-radius: 6px; }
.ainput, .aselect {
	height: 34px; padding: 0 11px; border-radius: 8px;
	border: 1px solid var(--a-border-2); background: var(--a-card-2); color: var(--a-text);
	font-size: 12.5px; outline: none; transition: border-color .14s, box-shadow .14s;
}
.ainput:focus, .aselect:focus { border-color: var(--a-primary); box-shadow: 0 0 0 3px var(--a-primary-soft); }
.ainput::placeholder { color: var(--a-muted); }
.aselect { cursor: pointer; }
`;

function renderAdminUnconfiguredPage() {
	return `<!DOCTYPE html>
<html lang="zh-CN"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Admin Setup</title>
${ADMIN_THEME_INIT}
<style>${ADMIN_CSS}
body { display:flex; align-items:center; justify-content:center; padding:24px; }
.box { width:100%; max-width:420px; background:var(--a-card); border:1px solid var(--a-border); border-radius:14px; padding:28px; box-shadow:var(--a-shadow); animation:viewIn .25s ease; }
h1 { font-size:17px; font-weight:600; margin-bottom:8px; }
p { color:var(--a-text-2); line-height:1.65; }
code { background:var(--a-card-2); border:1px solid var(--a-border); border-radius:5px; padding:1px 6px; font-family:var(--a-mono); font-size:12px; color:var(--a-primary); }
</style></head><body>
<div class="box">
	<h1>后台未配置密码</h1>
	<p>请在 Cloudflare Pages 环境变量中设置 <code>ADMIN_PASSWORD</code> 并重新部署后再访问 <code>/admin</code>。</p>
</div>
</body></html>`;
}

function renderAdminLoginPage() {
	return `<!DOCTYPE html>
<html lang="zh-CN"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Console Sign In</title>
${ADMIN_THEME_INIT}
<style>${ADMIN_CSS}
body { display:flex; align-items:center; justify-content:center; padding:24px; }
.login-shell { width:100%; max-width:380px; background:var(--a-card); border:1px solid var(--a-border); border-radius:16px; padding:32px; box-shadow:var(--a-shadow-lg); animation:modalIn .28s cubic-bezier(.16,1,.3,1); }
.login-logo { width:38px; height:38px; border-radius:10px; background:var(--a-primary-soft); color:var(--a-primary); display:flex; align-items:center; justify-content:center; margin-bottom:16px; }
h1 { font-size:18px; font-weight:600; margin-bottom:4px; }
p { font-size:13px; color:var(--a-muted); margin-bottom:22px; }
.form-stack { display:flex; flex-direction:column; gap:12px; }
.form-stack .ainput, .form-stack .abtn { width:100%; height:40px; font-size:13.5px; }
.err { margin-top:12px; font-size:12.5px; color:var(--a-danger); min-height:18px; }
</style></head><body>
<form class="login-shell" id="login-form">
	<div class="login-logo">
		<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
	</div>
	<h1>控制面板登录</h1>
	<p>输入管理员凭据以进入独立控制台</p>
	<div class="form-stack">
		<input id="pwd" type="password" class="ainput" placeholder="管理员密码" autocomplete="current-password" required autofocus>
		<button type="submit" class="abtn abtn-primary" id="submit-btn">进入控制台</button>
	</div>
	<div class="err" id="err"></div>
</form>
<script>
(function() {
	var form = document.getElementById('login-form'), pwd = document.getElementById('pwd'), err = document.getElementById('err'), btn = document.getElementById('submit-btn');
	form.addEventListener('submit', function(e) {
		e.preventDefault();
		err.textContent = '';
		btn.disabled = true;
		btn.textContent = '验证中...';
		fetch('/admin/api/login', {
			method: 'POST', headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ password: pwd.value })
		}).then(function(r) { return r.json().then(function(d) { return { ok: r.ok, data: d }; }); })
		.then(function(res) {
			if (res.ok && res.data.ok) location.reload();
			else { err.textContent = '密码错误，请重试'; pwd.select(); btn.disabled = false; btn.textContent = '进入控制台'; }
		}).catch(function() {
			err.textContent = '网络请求失败'; btn.disabled = false; btn.textContent = '进入控制台';
		});
	});
})();
</script>
</body></html>`;
}

function renderAdminDashboardPage() {
	return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Console</title>
${ADMIN_THEME_INIT}
<style>
${ADMIN_CSS}
.app { display: flex; min-height: 100vh; }

/* Sidebar */
.sidebar {
	width: 240px; flex-shrink: 0; background: var(--a-sidebar);
	border-right: 1px solid var(--a-border); display: flex; flex-direction: column;
	position: sticky; top: 0; height: 100vh; z-index: 30;
	transition: transform .24s cubic-bezier(.16,1,.3,1);
}
.sb-head { height: 58px; padding: 0 18px; display: flex; align-items: center; gap: 10px; border-bottom: 1px solid var(--a-border); }
.sb-logo { width: 28px; height: 28px; border-radius: 8px; background: var(--a-primary); color: #fff; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
.sb-title { font-size: 14px; font-weight: 600; letter-spacing: -.01em; }
.sb-sub { font-size: 11px; color: var(--a-muted); }
.sb-nav { padding: 14px 10px; flex: 1; display: flex; flex-direction: column; gap: 4px; overflow-y: auto; }
.nav-item {
	display: flex; align-items: center; gap: 10px; padding: 9px 12px;
	border-radius: 8px; border: none; background: transparent; color: var(--a-text-2);
	font-size: 13px; font-weight: 500; cursor: pointer; text-align: left; width: 100%;
	transition: background .14s, color .14s, transform .08s;
}
.nav-item svg { width: 16px; height: 16px; flex-shrink: 0; opacity: .75; }
.nav-item:hover { background: var(--a-hover); color: var(--a-text); }
.nav-item.active { background: var(--a-primary-soft); color: var(--a-primary); }
.nav-item.active svg { opacity: 1; }
.nav-badge { margin-left: auto; font-size: 11px; padding: 1px 7px; border-radius: 999px; background: var(--a-card-2); border: 1px solid var(--a-border); color: var(--a-muted); }
.nav-item.active .nav-badge { background: var(--a-primary); color: #fff; border-color: transparent; }

.sb-foot { padding: 14px; border-top: 1px solid var(--a-border); display: flex; flex-direction: column; gap: 10px; }
.sys-box { padding: 10px 12px; border-radius: 9px; background: var(--a-card-2); border: 1px solid var(--a-border); font-size: 11.5px; display: flex; flex-direction: column; gap: 6px; }
.sys-row { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
.sys-pills { display: flex; gap: 4px; }
.sp { font-size: 10.5px; padding: 1px 6px; border-radius: 5px; border: 1px solid var(--a-border); color: var(--a-muted); }
.sp.on { color: var(--a-ok); border-color: var(--a-ok-bd); background: var(--a-ok-soft); }
.sb-actions { display: flex; gap: 6px; }
.sb-actions .abtn { flex: 1; height: 30px; font-size: 12px; }

/* Main area */
.main { flex: 1; min-width: 0; display: flex; flex-direction: column; }
.topbar {
	height: 58px; padding: 0 24px; background: var(--a-sidebar); border-bottom: 1px solid var(--a-border);
	display: flex; align-items: center; justify-content: space-between; gap: 12px;
	position: sticky; top: 0; z-index: 20;
}
.tb-left { display: flex; align-items: center; gap: 12px; }
.menu-btn { display: none; }
.page-title { font-size: 15px; font-weight: 600; }
.tb-right { display: flex; align-items: center; gap: 8px; }
.live-pill {
	display: inline-flex; align-items: center; gap: 6px; height: 30px; padding: 0 10px;
	border-radius: 999px; border: 1px solid var(--a-border-2); background: var(--a-card);
	font-size: 12px; color: var(--a-text-2); cursor: pointer; transition: all .15s;
}
.live-pill.on { border-color: var(--a-ok-bd); background: var(--a-ok-soft); color: var(--a-ok); }
.live-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--a-muted); }
.live-pill.on .live-dot { background: var(--a-ok); animation: pulseDot 1.6s infinite; }

.content { padding: 24px; max-width: 1360px; width: 100%; margin: 0 auto; }
.view { display: none; animation: viewIn .24s cubic-bezier(.16,1,.3,1); }
.view.active { display: block; }

/* Alert banner */
.alert-bar {
	margin-bottom: 18px; padding: 11px 14px; border-radius: 10px;
	border: 1px solid var(--a-warn-bd); background: var(--a-warn-soft); color: var(--a-warn);
	font-size: 12.5px; display: none; align-items: center; gap: 10px;
}

/* KPI Grid */
.kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 18px; }
.kpi {
	background: var(--a-card); border: 1px solid var(--a-border); border-radius: 12px;
	padding: 16px 18px; box-shadow: var(--a-shadow);
	transition: transform .16s ease, border-color .16s ease;
}
.kpi:hover { transform: translateY(-2px); border-color: var(--a-border-2); }
.kpi-top { display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px; }
.kpi-label { font-size: 12px; color: var(--a-muted); font-weight: 500; }
.kpi-ico { width: 28px; height: 28px; border-radius: 8px; display: flex; align-items: center; justify-content: center; }
.kpi-val { font-size: 26px; font-weight: 700; letter-spacing: -.03em; line-height: 1.2; }
.kpi-sub { font-size: 11.5px; color: var(--a-muted); margin-top: 4px; }

/* Cards & Grid */
.grid-2 { display: grid; grid-template-columns: 1.35fr 1fr; gap: 16px; margin-bottom: 18px; }
.grid-eq { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 18px; }
.panel {
	background: var(--a-card); border: 1px solid var(--a-border); border-radius: 12px;
	box-shadow: var(--a-shadow); overflow: hidden; margin-bottom: 16px;
}
.panel-hd {
	padding: 13px 16px; border-bottom: 1px solid var(--a-border);
	display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
}
.panel-title { font-size: 13.5px; font-weight: 600; }
.panel-bd { padding: 16px; }

/* Chart */
.chart-box { height: 180px; display: flex; align-items: flex-end; gap: 8px; padding-top: 12px; }
.bar-col { flex: 1; display: flex; flex-direction: column; align-items: center; gap: 6px; height: 100%; justify-content: flex-end; }
.bar-stack { width: 100%; max-width: 28px; display: flex; flex-direction: column; justify-content: flex-end; gap: 2px; height: 136px; }
.bar-seg { width: 100%; border-radius: 4px; transition: height .45s cubic-bezier(.16,1,.3,1); min-height: 0; }
.bar-ok { background: var(--a-primary); }
.bar-blk { background: var(--a-danger); }
.bar-lbl { font-size: 10.5px; color: var(--a-muted); }

/* Rank list */
.rank-list { display: flex; flex-direction: column; }
.rank-item { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 9px 16px; border-bottom: 1px solid var(--a-border); transition: background .12s; }
.rank-item:last-child { border-bottom: none; }
.rank-item:hover { background: var(--a-hover); }
.rank-left { min-width: 0; display: flex; align-items: center; gap: 8px; flex: 1; }
.rank-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12.5px; }
.rank-val { font-size: 12px; font-weight: 600; color: var(--a-text-2); white-space: nowrap; }

/* Toolbar */
.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin-bottom: 12px; }
.tb-grp { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }

/* Tables - Zero Awkward Wrapping */
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; text-align: left; }
th {
	padding: 10px 14px; font-size: 11.5px; font-weight: 600; color: var(--a-muted);
	background: var(--a-card-2); border-bottom: 1px solid var(--a-border); white-space: nowrap;
}
td { padding: 10px 14px; border-bottom: 1px solid var(--a-border); vertical-align: middle; white-space: nowrap; }
tbody tr { transition: background .12s; }
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover td { background: var(--a-hover); }
.cell-url { max-width: 340px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: block; }
.cell-ip { cursor: pointer; color: var(--a-primary); font-weight: 500; }
.cell-ip:hover { text-decoration: underline; }
.empty-cell { padding: 42px 16px; text-align: center; color: var(--a-muted); font-size: 13px; }

/* Badges */
.badge {
	display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px;
	border-radius: 999px; font-size: 11px; font-weight: 500; white-space: nowrap;
	border: 1px solid var(--a-border); background: var(--a-card-2); color: var(--a-text-2);
}
.b-ok { color: var(--a-ok); border-color: var(--a-ok-bd); background: var(--a-ok-soft); }
.b-danger { color: var(--a-danger); border-color: var(--a-danger-bd); background: var(--a-danger-soft); }
.b-warn { color: var(--a-warn); border-color: var(--a-warn-bd); background: var(--a-warn-soft); }
.b-blue { color: var(--a-primary); border-color: rgba(59,130,246,.28); background: var(--a-primary-soft); }
.acts { display: inline-flex; gap: 5px; align-items: center; white-space: nowrap; }

/* Drawer */
.drawer-mask {
	position: fixed; inset: 0; background: rgba(0,0,0,.45); backdrop-filter: blur(3px);
	opacity: 0; pointer-events: none; transition: opacity .22s ease; z-index: 60;
}
.drawer-mask.open { opacity: 1; pointer-events: auto; }
.drawer {
	position: fixed; top: 0; right: 0; bottom: 0; width: 560px; max-width: 94vw;
	background: var(--a-sidebar); border-left: 1px solid var(--a-border);
	box-shadow: var(--a-shadow-lg); z-index: 65; display: flex; flex-direction: column;
	transform: translateX(100%); transition: transform .26s cubic-bezier(.16,1,.3,1);
}
.drawer.open { transform: translateX(0); }
.drawer-hd { padding: 16px 20px; border-bottom: 1px solid var(--a-border); display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.drawer-bd { padding: 18px 20px; overflow-y: auto; flex: 1; display: flex; flex-direction: column; gap: 16px; }
.log-card { padding: 10px 12px; border: 1px solid var(--a-border); border-radius: 9px; background: var(--a-card); display: flex; flex-direction: column; gap: 5px; }
.log-card-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 11.5px; }
.log-card-url { font-size: 12px; word-break: break-all; color: var(--a-text); }

/* Custom Modal */
.modal-mask {
	position: fixed; inset: 0; background: rgba(0,0,0,.5); backdrop-filter: blur(3px);
	display: none; align-items: center; justify-content: center; padding: 20px; z-index: 80;
}
.modal-mask.open { display: flex; }
.modal-box {
	width: 100%; max-width: 400px; background: var(--a-card); border: 1px solid var(--a-border);
	border-radius: 14px; padding: 22px; box-shadow: var(--a-shadow-lg); animation: modalIn .2s ease;
}
.modal-title { font-size: 15px; font-weight: 600; margin-bottom: 8px; }
.modal-desc { font-size: 13px; color: var(--a-text-2); line-height: 1.6; margin-bottom: 18px; }
.modal-acts { display: flex; justify-content: flex-end; gap: 8px; }

/* Toasts */
.toast-stack { position: fixed; right: 20px; bottom: 20px; display: flex; flex-direction: column; gap: 8px; z-index: 90; pointer-events: none; }
.t-item {
	background: var(--a-card); border: 1px solid var(--a-border-2); color: var(--a-text);
	padding: 10px 14px; border-radius: 10px; font-size: 12.5px; font-weight: 500;
	box-shadow: var(--a-shadow-lg); display: flex; align-items: center; gap: 8px;
	animation: toastIn .22s cubic-bezier(.16,1,.3,1);
}
.t-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--a-ok); flex-shrink: 0; }
.t-item.err .t-dot { background: var(--a-danger); }

.chk-lbl { display: inline-flex; align-items: center; gap: 5px; font-size: 12.5px; color: var(--a-text-2); cursor: pointer; }
.spin { animation: spin .7s linear infinite; }

@media (max-width: 960px) {
	.kpi-grid { grid-template-columns: repeat(2, 1fr); }
	.grid-2, .grid-eq { grid-template-columns: 1fr; }
	.sidebar { position: fixed; left: 0; top: 0; bottom: 0; transform: translateX(-100%); }
	.sidebar.open { transform: translateX(0); }
	.menu-btn { display: inline-flex; }
	.content { padding: 16px; }
}
</style>
</head>
<body>
<div class="app">
	<aside class="sidebar" id="sidebar">
		<div class="sb-head">
			<div class="sb-logo">
				<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
			</div>
			<div>
				<div class="sb-title">Control Panel</div>
				<div class="sb-sub mono" id="sb-host">-</div>
			</div>
		</div>

		<nav class="sb-nav">
			<button class="nav-item active" data-view="overview">
				<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>
				<span>运行总览</span>
			</button>
			<button class="nav-item" data-view="logs">
				<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h6"/></svg>
				<span>访问日志</span>
				<span class="nav-badge mono" id="nb-logs">0</span>
			</button>
			<button class="nav-item" data-view="ips">
				<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
				<span>IP 与限流</span>
				<span class="nav-badge mono" id="nb-ips">0</span>
			</button>
			<button class="nav-item" data-view="cache">
				<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>
				<span>缓存管理</span>
				<span class="nav-badge mono" id="nb-cache">0</span>
			</button>
		</nav>

		<div class="sb-foot">
			<div class="sys-box">
				<div class="sys-row">
					<span style="color:var(--a-muted)">存储绑定</span>
					<div class="sys-pills" id="sys-pills"></div>
				</div>
				<div class="sys-row">
					<span style="color:var(--a-muted)">封禁同步</span>
					<span class="mono" id="sys-sync" style="font-weight:600">-</span>
				</div>
				<div class="sys-row">
					<span style="color:var(--a-muted)">当前 IP</span>
					<span class="mono" id="sys-ip" style="max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="">-</span>
				</div>
			</div>
			<div class="sb-actions">
				<button class="abtn" id="theme-btn">切换主题</button>
				<button class="abtn" id="logout-btn">退出登录</button>
			</div>
		</div>
	</aside>

	<div class="main">
		<header class="topbar">
			<div class="tb-left">
				<button class="abtn menu-btn" id="menu-btn" style="width:34px;padding:0">
					<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12h18M3 6h18M3 18h18"/></svg>
				</button>
				<h1 class="page-title" id="page-title">运行总览</h1>
			</div>
			<div class="tb-right">
				<button class="live-pill" id="live-btn" title="每 5 秒自动刷新">
					<span class="live-dot"></span>
					<span>实时刷新</span>
				</button>
				<button class="abtn" id="refresh-btn">
					<svg id="ref-ico" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-2.64-6.36L21 8"/><path d="M21 3v5h-5"/></svg>
					<span>刷新</span>
				</button>
			</div>
		</header>

		<div class="content">
			<div class="alert-bar" id="storage-alert"></div>

			<!-- VIEW 1: OVERVIEW -->
			<section class="view active" id="view-overview">
				<div class="kpi-grid">
					<div class="kpi">
						<div class="kpi-top">
							<span class="kpi-label">累计访问请求</span>
							<div class="kpi-ico" style="background:var(--a-primary-soft);color:var(--a-primary)">
								<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>
							</div>
						</div>
						<div class="kpi-val mono" id="k-req">-</div>
						<div class="kpi-sub">全部边缘域名汇总</div>
					</div>
					<div class="kpi">
						<div class="kpi-top">
							<span class="kpi-label">独立访客 IP</span>
							<div class="kpi-ico" style="background:var(--a-ok-soft);color:var(--a-ok)">
								<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/></svg>
							</div>
						</div>
						<div class="kpi-val mono" id="k-ips">-</div>
						<div class="kpi-sub" id="k-banned-sub">封禁 0 个 IP</div>
					</div>
					<div class="kpi">
						<div class="kpi-top">
							<span class="kpi-label">拦截 / 限流次数</span>
							<div class="kpi-ico" style="background:var(--a-danger-soft);color:var(--a-danger)">
								<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="m4.93 4.93 14.14 14.14"/></svg>
							</div>
						</div>
						<div class="kpi-val mono" id="k-blk">-</div>
						<div class="kpi-sub" id="k-limit-sub">限流策略: 20 次 / 60s</div>
					</div>
					<div class="kpi">
						<div class="kpi-top">
							<span class="kpi-label">已缓存对象</span>
							<div class="kpi-ico" style="background:var(--a-warn-soft);color:var(--a-warn)">
								<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>
							</div>
						</div>
						<div class="kpi-val mono" id="k-cache">-</div>
						<div class="kpi-sub" id="k-ttl-sub">TTL: 3600s</div>
					</div>
				</div>

				<div class="grid-2">
					<div class="panel" style="margin-bottom:0">
						<div class="panel-hd">
							<span class="panel-title">近 1 小时请求趋势（5 分钟粒度）</span>
							<div style="display:flex;gap:12px;font-size:11.5px;color:var(--a-muted)">
								<span style="display:inline-flex;align-items:center;gap:5px"><i style="width:8px;height:8px;border-radius:2px;background:var(--a-primary);display:inline-block"></i>正常</span>
								<span style="display:inline-flex;align-items:center;gap:5px"><i style="width:8px;height:8px;border-radius:2px;background:var(--a-danger);display:inline-block"></i>拦截</span>
							</div>
						</div>
						<div class="panel-bd">
							<div class="chart-box" id="chart-box"></div>
						</div>
					</div>
					<div class="panel" style="margin-bottom:0">
						<div class="panel-hd">
							<span class="panel-title">热门访问资源</span>
							<button class="abtn abtn-xs" data-goto="logs">查看全部日志 →</button>
						</div>
						<div class="rank-list" id="top-res-list"></div>
					</div>
				</div>

				<div class="panel" style="margin-top:16px">
					<div class="panel-hd">
						<span class="panel-title">高频活跃 IP（点击 IP 查看访问明细）</span>
						<button class="abtn abtn-xs" data-goto="ips">进入 IP 管理 →</button>
					</div>
					<div class="rank-list" id="top-ip-list"></div>
				</div>
			</section>

			<!-- VIEW 2: ACCESS LOGS -->
			<section class="view" id="view-logs">
				<div class="toolbar">
					<div class="tb-grp">
						<input id="log-q" class="ainput" style="width:240px" placeholder="搜索 IP / GitHub 链接 / 客户端">
						<select id="log-host" class="aselect"><option value="all">全部域名</option></select>
						<select id="log-type" class="aselect">
							<option value="all">全部资源类型</option>
							<option value="Git">Git Clone</option>
							<option value="Raw">Raw 文件</option>
							<option value="Release">Release 附件</option>
							<option value="Archive">ZIP 压缩包</option>
							<option value="Page">网页浏览</option>
							<option value="API">GitHub API</option>
							<option value="Home">首页</option>
						</select>
						<select id="log-status" class="aselect">
							<option value="all">全部状态</option>
							<option value="200">200 正常</option>
							<option value="blocked">403 / 429 已拦截</option>
							<option value="403">403 封禁</option>
							<option value="429">429 限流</option>
						</select>
					</div>
					<div class="tb-grp">
						<button class="abtn abtn-danger" id="clear-logs-btn">清空访问日志</button>
					</div>
				</div>

				<div class="panel">
					<div class="table-wrap">
						<table>
							<thead>
								<tr>
									<th>时间</th>
									<th>访问者 IP</th>
									<th>入口域名</th>
									<th>客户端</th>
									<th>类型</th>
									<th>访问的资源 (Target URL)</th>
									<th>状态</th>
									<th>缓存</th>
									<th>快捷操作</th>
								</tr>
							</thead>
							<tbody id="log-tbody"><tr><td colspan="9" class="empty-cell">加载中...</td></tr></tbody>
						</table>
					</div>
				</div>
			</section>

			<!-- VIEW 3: IP & RATE LIMIT -->
			<section class="view" id="view-ips">
				<div class="grid-eq">
					<div class="panel" style="margin-bottom:0">
						<div class="panel-hd"><span class="panel-title">限流阈值设置</span></div>
						<div class="panel-bd" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">
							<span style="font-size:12.5px;color:var(--a-text-2)">单 IP 允许</span>
							<input id="cfg-limit" type="number" min="0" max="10000" class="ainput mono" style="width:82px" value="20">
							<span style="font-size:12.5px;color:var(--a-text-2)">次 /</span>
							<input id="cfg-window" type="number" min="10" max="3600" class="ainput mono" style="width:78px" value="60">
							<span style="font-size:12.5px;color:var(--a-text-2)">秒 (0=关闭)</span>
							<button class="abtn abtn-primary" id="save-cfg-btn" style="margin-left:auto">保存策略</button>
						</div>
					</div>
					<div class="panel" style="margin-bottom:0">
						<div class="panel-hd"><span class="panel-title">手动添加 IP 规则</span></div>
						<div class="panel-bd" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">
							<input id="manual-ip" class="ainput mono" style="flex:1;min-width:160px" placeholder="输入 IPv4 或 IPv6">
							<input id="manual-note" class="ainput" style="width:120px" placeholder="备注(可选)">
							<button class="abtn abtn-danger" id="manual-ban-btn">封禁</button>
							<button class="abtn abtn-ok" id="manual-wl-btn">白名单</button>
						</div>
					</div>
				</div>

				<div class="toolbar">
					<div class="tb-grp">
						<input id="ip-q" class="ainput" style="width:240px" placeholder="搜索 IP / 地区 / 域名 / 路径">
						<select id="ip-status" class="aselect">
							<option value="all">全部状态</option>
							<option value="banned">已封禁</option>
							<option value="limited">已触发限流</option>
							<option value="whitelist">白名单</option>
						</select>
					</div>
					<div class="tb-grp">
						<button class="abtn" id="clear-ips-btn">清理普通 IP 统计</button>
					</div>
				</div>

				<div class="panel">
					<div class="table-wrap">
						<table>
							<thead>
								<tr>
									<th>IP (点击查明细)</th>
									<th>地区</th>
									<th>最近入口</th>
									<th>当前窗口</th>
									<th>总请求</th>
									<th>拦截</th>
									<th>最近活跃</th>
									<th>状态</th>
									<th>操作</th>
								</tr>
							</thead>
							<tbody id="ip-tbody"><tr><td colspan="9" class="empty-cell">加载中...</td></tr></tbody>
						</table>
					</div>
				</div>
			</section>

			<!-- VIEW 4: CACHE MANAGER -->
			<section class="view" id="view-cache">
				<div class="panel">
					<div class="panel-hd"><span class="panel-title">按 URL 或 Key 指定删除缓存</span></div>
					<div class="panel-bd" style="display:flex;flex-wrap:wrap;gap:10px;align-items:center">
						<input id="del-url-input" class="ainput mono" style="flex:1;min-width:260px" placeholder="粘贴 GitHub URL 或 64 位 SHA-256 缓存键">
						<label class="chk-lbl"><input type="checkbox" class="del-target" value="kv" checked> KV</label>
						<label class="chk-lbl"><input type="checkbox" class="del-target" value="r2" checked> R2</label>
						<label class="chk-lbl"><input type="checkbox" class="del-target" value="d1" checked> D1</label>
						<label class="chk-lbl"><input type="checkbox" class="del-target" value="gdrive" checked> Google Drive</label>
						<button class="abtn abtn-danger" id="del-url-btn">立即删除</button>
					</div>
				</div>

				<div class="toolbar">
					<div class="tb-grp">
						<input id="cache-q" class="ainput" style="width:240px" placeholder="搜索 URL / Key / 类型">
						<select id="cache-source" class="aselect">
							<option value="auto">自动数据源</option>
							<option value="d1">仅 D1 索引</option>
							<option value="kv">仅 KV</option>
							<option value="r2">仅 R2</option>
							<option value="gdrive">仅 Google Drive</option>
						</select>
					</div>
					<div class="tb-grp">
						<button class="abtn abtn-danger" id="del-selected-btn" disabled>删除选中</button>
						<button class="abtn" id="prune-expired-btn">清理过期</button>
						<button class="abtn abtn-danger" data-purge="kv">清空 KV</button>
						<button class="abtn abtn-danger" data-purge="r2">清空 R2</button>
						<button class="abtn abtn-danger" data-purge="gdrive">清空 GD</button>
						<button class="abtn abtn-danger" data-purge="d1">清空 D1</button>
					</div>
				</div>

				<div class="panel">
					<div class="table-wrap">
						<table>
							<thead>
								<tr>
									<th style="width:36px"><input type="checkbox" id="chk-all"></th>
									<th>资源 URL / 缓存键</th>
									<th>存储</th>
									<th>内容类型</th>
									<th>大小</th>
									<th>过期状态</th>
									<th>操作</th>
								</tr>
							</thead>
							<tbody id="cache-tbody"><tr><td colspan="7" class="empty-cell">加载中...</td></tr></tbody>
						</table>
					</div>
				</div>
			</section>
		</div>
	</div>
</div>

<!-- IP Detail Slide-over Drawer -->
<div class="drawer-mask" id="drawer-mask"></div>
<aside class="drawer" id="ip-drawer">
	<div class="drawer-hd">
		<div>
			<div class="mono" style="font-size:14px;font-weight:600" id="dr-ip">-</div>
			<div style="font-size:12px;color:var(--a-muted)" id="dr-sub">访问资源明细</div>
		</div>
		<button class="abtn abtn-xs" id="dr-close">关闭</button>
	</div>
	<div class="drawer-bd">
		<div style="display:flex;gap:6px;flex-wrap:wrap" id="dr-actions"></div>
		<div style="font-size:12px;font-weight:600;color:var(--a-muted)">该 IP 的最近访问记录</div>
		<div id="dr-logs" style="display:flex;flex-direction:column;gap:8px"></div>
	</div>
</aside>

<!-- Custom Confirm Modal -->
<div class="modal-mask" id="modal-mask">
	<div class="modal-box">
		<div class="modal-title" id="modal-title">确认操作</div>
		<div class="modal-desc" id="modal-desc"></div>
		<div class="modal-acts">
			<button class="abtn" id="modal-cancel">取消</button>
			<button class="abtn abtn-danger" id="modal-ok">确认</button>
		</div>
	</div>
</div>

<div class="toast-stack" id="toast-stack"></div>

<script>
(function() {
	var $ = function(id) { return document.getElementById(id); };
	var currentView = 'overview';
	var currentLimit = 20;
	var liveTimer = null;
	var modalCb = null;

	function toast(msg, isErr) {
		var el = document.createElement('div');
		el.className = 't-item' + (isErr ? ' err' : '');
		el.innerHTML = '<span class="t-dot"></span><span>' + esc(msg) + '</span>';
		$('toast-stack').appendChild(el);
		setTimeout(function() {
			el.style.opacity = '0';
			el.style.transform = 'translateX(16px)';
			el.style.transition = 'all .18s ease';
			setTimeout(function() { el.remove(); }, 200);
		}, 2400);
	}

	function askConfirm(title, desc, cb) {
		$('modal-title').textContent = title;
		$('modal-desc').textContent = desc;
		modalCb = cb;
		$('modal-mask').classList.add('open');
	}
	$('modal-cancel').addEventListener('click', function() { $('modal-mask').classList.remove('open'); modalCb = null; });
	$('modal-ok').addEventListener('click', function() {
		$('modal-mask').classList.remove('open');
		if (modalCb) { var fn = modalCb; modalCb = null; fn(); }
	});

	function esc(s) {
		return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
	}

	function fmtSize(n) {
		n = Number(n || 0);
		if (!n) return '-';
		if (n < 1024) return n + ' B';
		if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
		return (n / 1048576).toFixed(2) + ' MB';
	}

	function fmtTime(ts) {
		if (!ts) return '-';
		var d = new Date(ts * 1000);
		return d.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
	}

	function fmtHHMM(ts) {
		var d = new Date(ts * 1000);
		return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
	}

	function api(path, opts) {
		return fetch(path, opts).then(function(r) {
			if (r.status === 401) { location.reload(); throw new Error('Unauthorized'); }
			return r.json();
		});
	}

	function switchView(name) {
		currentView = name;
		document.querySelectorAll('.nav-item').forEach(function(n) { n.classList.toggle('active', n.getAttribute('data-view') === name); });
		document.querySelectorAll('.view').forEach(function(v) { v.classList.toggle('active', v.id === 'view-' + name); });
		var titles = { overview: '运行总览', logs: '访问日志（谁访问了什么资源）', ips: 'IP 与限流控制', cache: '缓存管理 (KV / R2 / Google Drive / D1)' };
		$('page-title').textContent = titles[name] || 'Console';
		$('sidebar').classList.remove('open');
		if (name === 'logs') loadLogs();
		else if (name === 'ips') loadIps();
		else if (name === 'cache') loadCache();
		else loadOverview();
	}

	function loadOverview() {
		return api('/admin/api/overview').then(function(d) {
			if (!d.ok) return;
			currentLimit = d.rateLimit;
			$('sb-host').textContent = d.currentHost || location.host;
			$('sys-ip').textContent = d.yourIp || '-';
			$('sys-ip').title = d.yourIp || '';
			$('sys-pills').innerHTML =
				'<span class="sp' + (d.bindings.d1 ? ' on' : '') + '">D1</span>' +
				'<span class="sp' + (d.bindings.kv ? ' on' : '') + '">KV</span>' +
				'<span class="sp' + (d.bindings.r2 ? ' on' : '') + '">R2</span>' +
				'<span class="sp' + (d.bindings.gdrive ? ' on' : '') + '">GD</span>';
			var syncText = { D1: 'D1 强一致', R2: 'R2 强一致', KV: 'KV 独立键', Memory: '仅单节点内存' };
			$('sys-sync').textContent = syncText[d.ruleStorage] || d.ruleStorage;

			var alertEl = $('storage-alert');
			if (d.ruleStorage === 'Memory') {
				alertEl.style.display = 'flex';
				alertEl.textContent = '当前未绑定 D1 / R2 / KV，封禁和日志仅存于单节点内存，无法跨域名/跨节点同步。建议绑定 D1 或 R2 以实现全局即时封禁。';
			} else if (d.ruleStorage === 'KV') {
				alertEl.style.display = 'flex';
				alertEl.textContent = '当前使用 KV 独立规则键（已避免流量覆盖），但 Cloudflare KV 读取存在最长 60 秒边缘同步延迟；如需跨域名 0 秒即时生效，建议绑定 D1 或 R2。';
			} else {
				alertEl.style.display = 'none';
			}

			$('k-req').textContent = d.stats.totalRequests;
			$('k-ips').textContent = d.stats.trackedIps;
			$('k-banned-sub').textContent = '已封禁 ' + d.stats.bannedIps + ' 个 IP';
			$('k-blk').textContent = d.stats.blockedRequests;
			$('k-limit-sub').textContent = d.rateLimit ? ('限流: ' + d.rateLimit + ' 次 / ' + d.rateWindow + 's') : '限流已关闭';
			$('k-cache').textContent = d.stats.cacheCount;
			$('k-ttl-sub').textContent = '存储缓存 TTL: ' + d.cacheTtl + 's';
			$('nb-logs').textContent = d.stats.logCount;
			$('nb-ips').textContent = d.stats.trackedIps;
			$('nb-cache').textContent = d.stats.cacheCount;
			$('cfg-limit').value = d.rateLimit;
			$('cfg-window').value = d.rateWindow;

			// Render chart
			var maxVal = 1;
			d.chart.forEach(function(b) { if (b.ok + b.blocked > maxVal) maxVal = b.ok + b.blocked; });
			$('chart-box').innerHTML = d.chart.map(function(b) {
				var okH = Math.round((b.ok / maxVal) * 126);
				var blkH = Math.round((b.blocked / maxVal) * 126);
				var tip = fmtHHMM(b.start) + '-' + fmtHHMM(b.end) + ' | 正常 ' + b.ok + ' / 拦截 ' + b.blocked;
				return '<div class="bar-col" title="' + esc(tip) + '">'
					+ '<div class="bar-stack">'
					+ (blkH ? '<div class="bar-seg bar-blk" style="height:' + Math.max(4, blkH) + 'px"></div>' : '')
					+ (okH ? '<div class="bar-seg bar-ok" style="height:' + Math.max(4, okH) + 'px"></div>' : '')
					+ (!okH && !blkH ? '<div class="bar-seg" style="height:3px;background:var(--a-border)"></div>' : '')
					+ '</div><span class="bar-lbl mono">' + fmtHHMM(b.end) + '</span></div>';
			}).join('');

			// Top resources
			$('top-res-list').innerHTML = d.topResources.length
				? d.topResources.map(function(r) {
					return '<div class="rank-item"><div class="rank-left"><span class="badge b-blue">' + esc(r.type) + '</span><span class="rank-name mono" title="' + esc(r.target) + '">' + esc(r.target) + '</span></div><span class="rank-val mono">' + r.count + ' 次</span></div>';
				}).join('')
				: '<div class="empty-cell">暂无访问记录</div>';

			// Top IPs
			$('top-ip-list').innerHTML = d.topIps.length
				? d.topIps.map(function(it) {
					var st = it.status === 'banned' ? '<span class="badge b-danger">封禁</span>' : (it.status === 'whitelist' ? '<span class="badge b-ok">白名单</span>' : '<span class="badge">正常</span>');
					return '<div class="rank-item"><div class="rank-left"><span class="cell-ip mono" data-inspect-ip="' + esc(it.ip) + '">' + esc(it.ip) + '</span>' + (it.country ? '<span class="badge">' + esc(it.country) + '</span>' : '') + st + '</div><span class="rank-val mono">请求 ' + it.totalRequests + ' · 拦截 ' + it.blockedRequests + '</span></div>';
				}).join('')
				: '<div class="empty-cell">暂无 IP 记录</div>';
		});
	}

	function statusBadge(code) {
		if (code === 403) return '<span class="badge b-danger mono">403 封禁</span>';
		if (code === 429) return '<span class="badge b-warn mono">429 限流</span>';
		if (code >= 200 && code < 300) return '<span class="badge b-ok mono">' + code + '</span>';
		return '<span class="badge mono">' + code + '</span>';
	}

	function loadLogs() {
		var qs = new URLSearchParams({
			q: $('log-q').value.trim(),
			host: $('log-host').value,
			type: $('log-type').value,
			status: $('log-status').value,
			limit: '150'
		});
		return api('/admin/api/logs?' + qs.toString()).then(function(d) {
			if (!d.ok) return;
			// Populate host dropdown once/incrementally
			var sel = $('log-host'), cur = sel.value;
			if (d.hosts && d.hosts.length) {
				var opts = '<option value="all">全部域名</option>' + d.hosts.map(function(h) {
					return '<option value="' + esc(h) + '"' + (cur === h ? ' selected' : '') + '>' + esc(h) + '</option>';
				}).join('');
				sel.innerHTML = opts;
			}
			var tb = $('log-tbody');
			if (!d.items.length) {
				tb.innerHTML = '<tr><td colspan="9" class="empty-cell">暂无符合条件的访问日志</td></tr>';
				return;
			}
			tb.innerHTML = d.items.map(function(it) {
				var resDisplay = it.target || it.path || '/';
				return '<tr>'
					+ '<td class="mono" style="color:var(--a-muted)">' + fmtTime(it.ts) + '</td>'
					+ '<td><span class="cell-ip mono" data-inspect-ip="' + esc(it.ip) + '">' + esc(it.ip) + '</span>' + (it.country ? ' <span class="badge">' + esc(it.country) + '</span>' : '') + '</td>'
					+ '<td><span class="badge mono">' + esc(it.host || '-') + '</span></td>'
					+ '<td class="mono" style="color:var(--a-text-2)">' + esc(it.ua || '-') + '</td>'
					+ '<td><span class="badge b-blue">' + esc(it.type || 'Page') + '</span></td>'
					+ '<td><span class="cell-url mono" title="' + esc(resDisplay) + '">' + esc(resDisplay) + '</span></td>'
					+ '<td>' + statusBadge(it.status) + '</td>'
					+ '<td class="mono" style="color:var(--a-muted)">' + esc(it.cache || '-') + '</td>'
					+ '<td><div class="acts">'
					+ '<button class="abtn abtn-xs" data-inspect-ip="' + esc(it.ip) + '">明细</button>'
					+ '<button class="abtn abtn-xs abtn-danger" data-ip-act="ban" data-ip="' + esc(it.ip) + '">封禁</button>'
					+ '</div></td></tr>';
			}).join('');
		});
	}

	function loadIps() {
		var qs = new URLSearchParams({ q: $('ip-q').value.trim(), status: $('ip-status').value });
		return api('/admin/api/ips?' + qs.toString()).then(function(d) {
			var tb = $('ip-tbody');
			if (!d.ok || !d.items.length) {
				tb.innerHTML = '<tr><td colspan="9" class="empty-cell">暂无 IP 记录</td></tr>';
				return;
			}
			currentLimit = d.rateLimit;
			tb.innerHTML = d.items.map(function(item) {
				var stBadge = item.status === 'banned'
					? '<span class="badge b-danger">已封禁</span>'
					: item.status === 'whitelist'
						? '<span class="badge b-ok">白名单</span>'
						: item.isLimited
							? '<span class="badge b-warn">限流中</span>'
							: '<span class="badge">正常</span>';
				var toggleBtn = item.status === 'banned'
					? '<button class="abtn abtn-xs abtn-ok" data-ip-act="unban" data-ip="' + esc(item.ip) + '">解封</button>'
					: '<button class="abtn abtn-xs abtn-danger" data-ip-act="ban" data-ip="' + esc(item.ip) + '">封禁</button>';
				var wlBtn = item.status === 'whitelist'
					? '<button class="abtn abtn-xs" data-ip-act="unban" data-ip="' + esc(item.ip) + '">移出白名单</button>'
					: '<button class="abtn abtn-xs" data-ip-act="whitelist" data-ip="' + esc(item.ip) + '">白名单</button>';
				return '<tr>'
					+ '<td><span class="cell-ip mono" data-inspect-ip="' + esc(item.ip) + '">' + esc(item.ip) + '</span></td>'
					+ '<td class="mono">' + esc(item.country || '-') + '</td>'
					+ '<td><span class="badge mono">' + esc(item.lastHost || '-') + '</span></td>'
					+ '<td class="mono">' + item.windowCount + ' / ' + (currentLimit || '∞') + '</td>'
					+ '<td class="mono">' + item.totalRequests + '</td>'
					+ '<td class="mono">' + item.blockedRequests + '</td>'
					+ '<td class="mono" style="color:var(--a-muted)">' + fmtTime(item.lastSeen) + '</td>'
					+ '<td>' + stBadge + '</td>'
					+ '<td><div class="acts">' + toggleBtn + wlBtn
					+ '<button class="abtn abtn-xs" data-ip-act="reset" data-ip="' + esc(item.ip) + '">重置</button>'
					+ '<button class="abtn abtn-xs" data-ip-act="delete" data-ip="' + esc(item.ip) + '">删除</button>'
					+ '</div></td></tr>';
			}).join('');
		});
	}

	function loadCache() {
		var qs = new URLSearchParams({ source: $('cache-source').value, q: $('cache-q').value.trim() });
		$('chk-all').checked = false;
		$('del-selected-btn').disabled = true;
		$('del-selected-btn').textContent = '删除选中';
		return api('/admin/api/cache?' + qs.toString()).then(function(d) {
			var tb = $('cache-tbody');
			if (!d.ok || !d.items.length) {
				tb.innerHTML = '<tr><td colspan="7" class="empty-cell">暂无缓存条目</td></tr>';
				return;
			}
			var now = Math.floor(Date.now() / 1000);
			tb.innerHTML = d.items.map(function(item) {
				var exp = item.expired
					? '<span class="badge b-danger">已过期</span>'
					: (item.expiresAt ? '<span class="badge b-ok mono">' + Math.max(0, item.expiresAt - now) + 's</span>' : '-');
				var label = item.url || item.key;
				return '<tr>'
					+ '<td><input type="checkbox" class="cache-chk" value="' + esc(item.key) + '"></td>'
					+ '<td><span class="cell-url mono" title="' + esc(label) + '">' + esc(label) + '</span>'
					+ (item.url ? '<span class="mono" style="font-size:11px;color:var(--a-muted)">' + esc(item.key.slice(0, 18)) + '...</span>' : '')
					+ '</td>'
					+ '<td><span class="badge b-blue mono">' + esc(item.storage) + '</span></td>'
					+ '<td class="mono" style="color:var(--a-text-2)">' + esc(item.contentType || '-') + '</td>'
					+ '<td class="mono">' + fmtSize(item.size) + '</td>'
					+ '<td>' + exp + '</td>'
					+ '<td><button class="abtn abtn-xs abtn-danger" data-cache-del="' + esc(item.key) + '">删除</button></td>'
					+ '</tr>';
			}).join('');
		});
	}

	function openIpDrawer(ip) {
		$('dr-ip').textContent = ip;
		$('dr-logs').innerHTML = '<div class="empty-cell">加载该 IP 的访问记录...</div>';
		$('dr-actions').innerHTML =
			'<button class="abtn abtn-xs abtn-danger" data-ip-act="ban" data-ip="' + esc(ip) + '">封禁此 IP</button>' +
			'<button class="abtn abtn-xs abtn-ok" data-ip-act="unban" data-ip="' + esc(ip) + '">解除封禁</button>' +
			'<button class="abtn abtn-xs" data-ip-act="whitelist" data-ip="' + esc(ip) + '">加入白名单</button>' +
			'<button class="abtn abtn-xs" data-ip-act="reset" data-ip="' + esc(ip) + '">重置限流</button>';
		$('drawer-mask').classList.add('open');
		$('ip-drawer').classList.add('open');
		api('/admin/api/logs?ip=' + encodeURIComponent(ip) + '&limit=80').then(function(d) {
			if (!d.ok || !d.items.length) {
				$('dr-logs').innerHTML = '<div class="empty-cell">暂无该 IP 的详细访问日志</div>';
				return;
			}
			$('dr-sub').textContent = '共记录 ' + d.items.length + ' 条最近访问';
			$('dr-logs').innerHTML = d.items.map(function(it) {
				return '<div class="log-card">'
					+ '<div class="log-card-top">'
					+ '<div style="display:flex;gap:6px;align-items:center">' + statusBadge(it.status) + '<span class="badge b-blue">' + esc(it.type) + '</span><span class="badge mono">' + esc(it.host) + '</span></div>'
					+ '<span class="mono" style="color:var(--a-muted)">' + fmtTime(it.ts) + '</span>'
					+ '</div>'
					+ '<div class="log-card-url mono">' + esc(it.target || it.path) + '</div>'
					+ '<div style="font-size:11px;color:var(--a-muted)" class="mono">' + esc(it.method) + ' · ' + esc(it.ua) + (it.cache ? ' · ' + esc(it.cache) : '') + '</div>'
					+ '</div>';
			}).join('');
		});
	}

	function closeDrawer() {
		$('drawer-mask').classList.remove('open');
		$('ip-drawer').classList.remove('open');
	}
	$('dr-close').addEventListener('click', closeDrawer);
	$('drawer-mask').addEventListener('click', closeDrawer);

	function refreshCurrent(showSpin) {
		if (showSpin) $('ref-ico').classList.add('spin');
		var p = Promise.all([
			loadOverview(),
			currentView === 'logs' ? loadLogs() : Promise.resolve(),
			currentView === 'ips' ? loadIps() : Promise.resolve(),
			currentView === 'cache' ? loadCache() : Promise.resolve(),
		]);
		p.finally(function() { setTimeout(function() { $('ref-ico').classList.remove('spin'); }, 260); });
	}

	// Navigation & Controls
	document.querySelectorAll('.nav-item').forEach(function(btn) {
		btn.addEventListener('click', function() { switchView(btn.getAttribute('data-view')); });
	});
	$('menu-btn').addEventListener('click', function() { $('sidebar').classList.toggle('open'); });
	$('refresh-btn').addEventListener('click', function() { refreshCurrent(true); toast('数据已刷新'); });

	$('live-btn').addEventListener('click', function() {
		if (liveTimer) {
			clearInterval(liveTimer); liveTimer = null;
			$('live-btn').classList.remove('on');
			toast('已关闭实时刷新');
		} else {
			$('live-btn').classList.add('on');
			liveTimer = setInterval(function() { refreshCurrent(false); }, 5000);
			toast('已开启 5 秒实时刷新');
		}
	});

	$('theme-btn').addEventListener('click', function() {
		var cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
		document.documentElement.setAttribute('data-theme', cur);
		try { localStorage.setItem('gh_adm_theme', cur); } catch (e) {}
	});

	$('logout-btn').addEventListener('click', function() {
		api('/admin/api/logout', { method: 'POST' }).then(function() { location.reload(); });
	});

	$('save-cfg-btn').addEventListener('click', function() {
		api('/admin/api/settings', {
			method: 'POST', headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ rateLimit: Number($('cfg-limit').value), rateWindow: Number($('cfg-window').value) })
		}).then(function(d) {
			if (d.ok) { toast('限流策略已更新'); refreshCurrent(false); }
			else toast(d.error || '保存失败', true);
		});
	});

	function doManualIp(act) {
		var ip = $('manual-ip').value.trim(), note = $('manual-note').value.trim();
		if (!ip) return toast('请输入 IP 地址', true);
		api('/admin/api/ips/action', {
			method: 'POST', headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ action: act, ip: ip, note: note })
		}).then(function(d) {
			if (d.ok) { $('manual-ip').value = ''; $('manual-note').value = ''; toast('规则已生效'); refreshCurrent(false); }
			else toast(d.error || '操作失败', true);
		});
	}
	$('manual-ban-btn').addEventListener('click', function() { doManualIp('ban'); });
	$('manual-wl-btn').addEventListener('click', function() { doManualIp('whitelist'); });

	$('clear-ips-btn').addEventListener('click', function() {
		askConfirm('清理普通 IP 统计', '确认清空所有普通 IP 的访问统计？已封禁和白名单规则会保留。', function() {
			api('/admin/api/ips/action', {
				method: 'POST', headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ action: 'clear_all' })
			}).then(function() { toast('已清理'); refreshCurrent(false); });
		});
	});

	$('clear-logs-btn').addEventListener('click', function() {
		askConfirm('清空访问日志', '确认清空全部历史访问明细日志？此操作不可恢复。', function() {
			api('/admin/api/logs/clear', { method: 'POST' }).then(function() { toast('日志已清空'); refreshCurrent(false); });
		});
	});

	$('log-q').addEventListener('input', loadLogs);
	$('log-host').addEventListener('change', loadLogs);
	$('log-type').addEventListener('change', loadLogs);
	$('log-status').addEventListener('change', loadLogs);
	$('ip-q').addEventListener('input', loadIps);
	$('ip-status').addEventListener('change', loadIps);
	$('cache-q').addEventListener('input', loadCache);
	$('cache-source').addEventListener('change', loadCache);

	$('del-url-btn').addEventListener('click', function() {
		var url = $('del-url-input').value.trim();
		var targets = [];
		document.querySelectorAll('.del-target:checked').forEach(function(el) { targets.push(el.value); });
		if (!url) return toast('请输入 URL 或 Key', true);
		if (!targets.length) return toast('请至少选择一个存储目标', true);
		api('/admin/api/cache/delete', {
			method: 'POST', headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ mode: 'url', url: url, targets: targets })
		}).then(function(d) {
			if (d.ok) { $('del-url-input').value = ''; toast('指定缓存已删除'); refreshCurrent(false); }
			else toast(d.error || '删除失败', true);
		});
	});

	function updateSelBtn() {
		var n = document.querySelectorAll('.cache-chk:checked').length;
		$('del-selected-btn').disabled = n === 0;
		$('del-selected-btn').textContent = n ? ('删除选中 (' + n + ')') : '删除选中';
	}
	$('chk-all').addEventListener('change', function() {
		var c = $('chk-all').checked;
		document.querySelectorAll('.cache-chk').forEach(function(el) { el.checked = c; });
		updateSelBtn();
	});
	document.addEventListener('change', function(e) {
		if (e.target && e.target.classList && e.target.classList.contains('cache-chk')) updateSelBtn();
	});

	$('del-selected-btn').addEventListener('click', function() {
		var keys = [];
		document.querySelectorAll('.cache-chk:checked').forEach(function(el) { keys.push(el.value); });
		if (!keys.length) return;
		api('/admin/api/cache/delete', {
			method: 'POST', headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ mode: 'keys', keys: keys, targets: ['kv', 'r2', 'd1', 'gdrive'] })
		}).then(function() { toast('已删除 ' + keys.length + ' 项缓存'); refreshCurrent(false); });
	});

	$('prune-expired-btn').addEventListener('click', function() {
		api('/admin/api/cache/delete', {
			method: 'POST', headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ mode: 'expired', targets: ['kv', 'r2', 'd1', 'gdrive'] })
		}).then(function(d) { toast('已清理 ' + (d.count || 0) + ' 条过期缓存'); refreshCurrent(false); });
	});

	document.addEventListener('click', function(e) {
		var gotoBtn = e.target.closest('[data-goto]');
		if (gotoBtn) { switchView(gotoBtn.getAttribute('data-goto')); return; }

		var inspectEl = e.target.closest('[data-inspect-ip]');
		if (inspectEl) { openIpDrawer(inspectEl.getAttribute('data-inspect-ip')); return; }

		var ipBtn = e.target.closest('[data-ip-act]');
		if (ipBtn) {
			var act = ipBtn.getAttribute('data-ip-act'), ip = ipBtn.getAttribute('data-ip');
			api('/admin/api/ips/action', {
				method: 'POST', headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ action: act, ip: ip })
			}).then(function(d) {
				if (d.ok) { toast('操作已生效'); refreshCurrent(false); }
				else toast(d.error || '操作失败', true);
			});
			return;
		}

		var cacheBtn = e.target.closest('[data-cache-del]');
		if (cacheBtn) {
			var key = cacheBtn.getAttribute('data-cache-del');
			api('/admin/api/cache/delete', {
				method: 'POST', headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ mode: 'keys', keys: [key], targets: ['kv', 'r2', 'd1', 'gdrive'] })
			}).then(function() { toast('缓存已删除'); refreshCurrent(false); });
			return;
		}

		var purgeBtn = e.target.closest('[data-purge]');
		if (purgeBtn) {
			var target = purgeBtn.getAttribute('data-purge');
			askConfirm('清空 ' + target.toUpperCase() + ' 缓存', '确认清空 ' + target.toUpperCase() + ' 中的全部文件缓存？IP 规则与配置不受影响。', function() {
				api('/admin/api/cache/delete', {
					method: 'POST', headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ mode: 'purge', targets: [target] })
				}).then(function() { toast('已清空 ' + target.toUpperCase() + ' 缓存'); refreshCurrent(false); });
			});
		}
	});

	loadOverview();
})();
</script>
</body>
</html>`;
}

// ============================================================
//  WORKER ENTRYPOINT
// ============================================================

export default {
	async fetch(request, env, ctx) {
		const url = new URL(request.url);
		const safeEnv = env || {};
		const safeCtx = ctx || { waitUntil: () => {} };

		if (url.protocol === 'http:') {
			return Response.redirect('https://' + url.host + url.pathname + url.search, 301);
		}

		if (request.method === 'OPTIONS') {
			return new Response(null, {
				status: 204,
				headers: {
					'Access-Control-Allow-Origin': '*',
					'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
					'Access-Control-Allow-Headers': '*',
					'Access-Control-Max-Age': '86400',
				},
			});
		}

		const pathname = url.pathname;

		// Standalone hidden Admin Panel
		if (pathname === '/admin' || pathname.startsWith('/admin/')) {
			return handleAdmin(request, url, safeEnv);
		}

		// Lightweight static routes
		if (pathname === '/favicon.ico') {
			const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#18181b"/><path d="M10 16h12M17 11l5 5-5 5" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
			return new Response(svg, { status: 200, headers: { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=86400' } });
		}
		if (pathname === '/robots.txt') {
			return new Response('User-agent: *\nAllow: /\n', { status: 200, headers: { 'Content-Type': 'text/plain;charset=utf-8', 'Cache-Control': 'public, max-age=86400' } });
		}
		if (pathname === '/ok') {
			return new Response('ok', { status: 200, headers: { 'Content-Type': 'text/plain;charset=utf-8', 'Cache-Control': 'no-store' } });
		}

		const ip = getClientIp(request);
		const country = getClientCountry(request);
		const ua = parseShortUa(request.headers.get('User-Agent'));
		const isHome = pathname === '/' || pathname === '/index.html';
		const targetUrlStr = isHome ? '/' : resolveTargetUrl(pathname.slice(1), url.search);
		const resType = classifyResource(pathname, targetUrlStr);

		const logEvent = (status, cache = '') => {
			safeCtx.waitUntil(recordAccessLog(safeEnv, {
				ts: Math.floor(Date.now() / 1000),
				ip,
				country,
				host: url.host,
				method: request.method,
				path: (pathname + url.search).slice(0, 240),
				target: targetUrlStr.slice(0, 300),
				type: resType,
				status,
				cache,
				ua,
			}));
		};

		// IP Ban & Rate Limit Enforcement (Cross-Domain)
		const rateInfo = await checkAndRecordIp(request, safeEnv, safeCtx, pathname + url.search, url.host);
		if (!rateInfo.allowed) {
			if (rateInfo.status === 403) {
				logEvent(403, 'BANNED');
				return renderErrorPage(403, 'Access Denied', 'Your IP address has been restricted.', '', request);
			}
			const retryAfter = rateInfo.retryAfter || 60;
			logEvent(429, 'RATE-LIMIT');
			return renderErrorPage(
				429,
				'Too Many Requests',
				`请求频率超出限制（每分钟最多 ${rateInfo.limit} 次），请在 ${retryAfter} 秒后重试。`,
				'',
				request,
				{
					'Retry-After': String(retryAfter),
					'X-RateLimit-Limit': String(rateInfo.limit),
					'X-RateLimit-Remaining': '0',
				}
			);
		}

		if (isHome) {
			logEvent(200, 'PAGE');
			return new Response(renderHomePage(url.host), {
				status: 200,
				headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store' },
			});
		}

		if (!['GET', 'HEAD', 'POST'].includes(request.method)) {
			logEvent(405, '');
			return renderErrorPage(405, 'Method Not Allowed', 'Only GET, HEAD, and POST requests are supported.', '', request);
		}

		const resp = await proxyRequest(request, targetUrlStr, url.host, safeEnv, safeCtx, rateInfo);
		logEvent(resp.status, resp.headers.get('X-Cache') || 'MISS');
		return resp;
	},
};

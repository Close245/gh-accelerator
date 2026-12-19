// ============================================================
//  GitHub Accelerator - Cloudflare Pages Worker
//  Single-file reverse proxy, link generator, IP rate limiter,
//  and hidden /admin control panel.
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
const KV_RL_PREFIX = 'rl:';
const KV_CFG_KEY = 'cfg:settings';
const MEM_IP_CAP = 5000;

// Best-effort per-isolate fallback when D1 is not bound (and burst guard for KV)
const memIpLogs = new Map();
const memSettings = { rateLimit: null, rateWindow: null };
let d1Initialized = false;

// ---------- Utilities ----------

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
		const k = part.slice(0, idx).trim();
		const v = part.slice(idx + 1).trim();
		out[k] = v;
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
		const token = auth.slice(7).trim();
		if (await timingSafeEqualStr(token, secret)) return true;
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

// ---------- D1 Schema Management ----------

async function ensureD1Tables(d1) {
	if (!d1 || d1Initialized) return;
	try {
		await d1.prepare(`CREATE TABLE IF NOT EXISTS gh_cache (
			url_key TEXT PRIMARY KEY,
			url TEXT DEFAULT '',
			storage TEXT NOT NULL,
			content_type TEXT,
			etag TEXT,
			size INTEGER,
			stored_at INTEGER NOT NULL,
			ttl INTEGER NOT NULL
		)`).run();
		try {
			await d1.prepare(`ALTER TABLE gh_cache ADD COLUMN url TEXT DEFAULT ''`).run();
		} catch { /* column already exists */ }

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
			last_seen INTEGER NOT NULL DEFAULT 0,
			first_seen INTEGER NOT NULL DEFAULT 0
		)`).run();

		await d1.prepare(`CREATE TABLE IF NOT EXISTS admin_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`).run();

		d1Initialized = true;
	} catch {
		/* D1 unavailable; degrade gracefully */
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
			const rows = (res && res.results) || [];
			const cfg = { ...fallback };
			for (const r of rows) {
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
	} catch { /* fallback */ }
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
		if (entries[i][1].status === 'normal') memIpLogs.delete(entries[i][0]);
	}
}

async function checkAndRecordIp(request, env, ctx, targetPath) {
	const ip = getClientIp(request);
	const country = getClientCountry(request);
	const now = Math.floor(Date.now() / 1000);
	const cfg = await getRateLimitConfig(env);
	const limit = cfg.rateLimit;
	const win = cfg.rateWindow;
	const shortPath = String(targetPath || '').slice(0, 240);

	// 1. D1 strongly consistent path
	if (env && env.D1) {
		try {
			await ensureD1Tables(env.D1);
			const row = await env.D1.prepare(
				'SELECT status, window_start, window_count, total_requests, blocked_requests, first_seen FROM ip_logs WHERE ip = ?'
			).bind(ip).first();

			const status = (row && row.status) || 'normal';
			const firstSeen = (row && row.first_seen) || now;
			let total = (row && row.total_requests) || 0;
			let blocked = (row && row.blocked_requests) || 0;
			let wStart = (row && row.window_start) || now;
			let wCount = (row && row.window_count) || 0;

			if (status === 'banned') {
				blocked += 1;
				ctx.waitUntil(
					env.D1.prepare(
						'UPDATE ip_logs SET blocked_requests = ?, last_seen = ?, last_path = ?, country = ? WHERE ip = ?'
					).bind(blocked, now, shortPath, country, ip).run().catch(() => {})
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
					INSERT INTO ip_logs (ip, country, total_requests, blocked_requests, window_start, window_count, status, last_path, last_seen, first_seen)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT(ip) DO UPDATE SET
						country = excluded.country,
						blocked_requests = excluded.blocked_requests,
						last_path = excluded.last_path,
						last_seen = excluded.last_seen
				`).bind(ip, country, total, blocked, wStart, wCount, status, shortPath, now, firstSeen).run();
				return { allowed: false, status: 429, remaining: 0, limit, retryAfter, ip };
			}

			wCount += 1;
			total += 1;
			await env.D1.prepare(`
				INSERT INTO ip_logs (ip, country, total_requests, blocked_requests, window_start, window_count, status, last_path, last_seen, first_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(ip) DO UPDATE SET
					country = excluded.country,
					total_requests = excluded.total_requests,
					window_start = excluded.window_start,
					window_count = excluded.window_count,
					last_path = excluded.last_path,
					last_seen = excluded.last_seen
			`).bind(ip, country, total, blocked, wStart, wCount, status, shortPath, now, firstSeen).run();

			return {
				allowed: true,
				remaining: limit > 0 ? Math.max(0, limit - wCount) : 9999,
				limit,
				ip,
			};
		} catch {
			/* fall through to KV/memory if D1 query fails */
		}
	}

	// 2. KV + in-memory burst guard path (when D1 is not bound)
	if (env && env.KV) {
		try {
			const kvKey = KV_RL_PREFIX + ip;
			let rec = memIpLogs.get(ip);
			const kvRec = await env.KV.get(kvKey, 'json');
			if (kvRec && typeof kvRec === 'object') {
				if (!rec) {
					rec = { ...kvRec };
				} else {
					const kvStatusTs = Number(kvRec.status_updated_at || 0);
					const memStatusTs = Number(rec.status_updated_at || 0);
					if (kvStatusTs > memStatusTs) {
						rec.status = kvRec.status;
						rec.status_updated_at = kvStatusTs;
						if (kvRec.note) rec.note = kvRec.note;
					}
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
			if (!rec) {
				rec = {
					ip, country, total_requests: 0, blocked_requests: 0,
					window_start: now, window_count: 0, status: 'normal', status_updated_at: 0,
					note: '', last_path: shortPath, last_seen: now, first_seen: now,
				};
			}

			if (rec.status === 'banned') {
				rec.blocked_requests += 1;
				rec.last_seen = now;
				rec.last_path = shortPath;
				rec.country = country || rec.country;
				memIpLogs.set(ip, rec);
				ctx.waitUntil(env.KV.put(kvKey, JSON.stringify(rec)).catch(() => {}));
				return { allowed: false, status: 403, remaining: 0, limit, retryAfter: 0, ip };
			}

			if (now - rec.window_start >= win) {
				rec.window_start = now;
				rec.window_count = 0;
			}

			if (rec.status !== 'whitelist' && limit > 0 && rec.window_count >= limit) {
				rec.blocked_requests += 1;
				rec.last_seen = now;
				rec.last_path = shortPath;
				rec.country = country || rec.country;
				memIpLogs.set(ip, rec);
				const retryAfter = Math.max(1, win - (now - rec.window_start));
				ctx.waitUntil(env.KV.put(kvKey, JSON.stringify(rec)).catch(() => {}));
				return { allowed: false, status: 429, remaining: 0, limit, retryAfter, ip };
			}

			rec.window_count += 1;
			rec.total_requests += 1;
			rec.last_seen = now;
			rec.last_path = shortPath;
			rec.country = country || rec.country;
			memIpLogs.set(ip, rec);
			pruneMemIpLogs();
			ctx.waitUntil(env.KV.put(kvKey, JSON.stringify(rec)).catch(() => {}));
			return {
				allowed: true,
				remaining: limit > 0 ? Math.max(0, limit - rec.window_count) : 9999,
				limit,
				ip,
			};
		} catch {
			/* fall through to memory */
		}
	}

	// 3. Pure in-memory fallback (no D1 and no KV bound)
	let rec = memIpLogs.get(ip);
	if (!rec) {
		rec = {
			ip, country, total_requests: 0, blocked_requests: 0,
			window_start: now, window_count: 0, status: 'normal',
			note: '', last_path: shortPath, last_seen: now, first_seen: now,
		};
		memIpLogs.set(ip, rec);
		pruneMemIpLogs();
	}

	if (rec.status === 'banned') {
		rec.blocked_requests += 1;
		rec.last_seen = now;
		rec.last_path = shortPath;
		return { allowed: false, status: 403, remaining: 0, limit, retryAfter: 0, ip };
	}

	if (now - rec.window_start >= win) {
		rec.window_start = now;
		rec.window_count = 0;
	}

	if (rec.status !== 'whitelist' && limit > 0 && rec.window_count >= limit) {
		rec.blocked_requests += 1;
		rec.last_seen = now;
		rec.last_path = shortPath;
		return { allowed: false, status: 429, remaining: 0, limit, retryAfter: Math.max(1, win - (now - rec.window_start)), ip };
	}

	rec.window_count += 1;
	rec.total_requests += 1;
	rec.last_seen = now;
	rec.last_path = shortPath;
	rec.country = country || rec.country;
	return {
		allowed: true,
		remaining: limit > 0 ? Math.max(0, limit - rec.window_count) : 9999,
		limit,
		ip,
	};
}

// ---------- Persistent Storage Cache (KV / R2 / D1) ----------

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
	if (!env || (!env.KV && !env.R2)) return null;
	const now = Math.floor(Date.now() / 1000);
	try {
		if (env.D1) {
			await ensureD1Tables(env.D1);
			const row = await env.D1.prepare(
				'SELECT storage, content_type, etag, size, stored_at, ttl FROM gh_cache WHERE url_key = ?'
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
	} catch { /* fallback to upstream */ }
	return null;
}

async function writeCache(env, ctx, cacheKey, targetUrl, upstreamResp, resHeaders, contentType, ttl) {
	const contentLength = Number(upstreamResp.headers.get('content-length') || 0);
	const etag = resHeaders.get('etag') || '';
	const now = Math.floor(Date.now() / 1000);
	const useKv = env.KV && contentLength > 0 && contentLength <= KV_MAX_BYTES;
	const useR2 = !!env.R2;

	const recordD1 = (storage, size) => {
		if (!env.D1) return Promise.resolve();
		return ensureD1Tables(env.D1)
			.then(() => env.D1.prepare(
				'INSERT OR REPLACE INTO gh_cache (url_key, url, storage, content_type, etag, size, stored_at, ttl) VALUES (?,?,?,?,?,?,?,?)'
			).bind(cacheKey, targetUrl, storage, contentType || '', etag, size, now, ttl).run())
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
	} catch { /* ignore cache write error */ }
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
			} catch {
				/* fallback to streaming */
			}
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

// ---------- Admin API Implementation ----------

async function listAllIps(env, query = '', statusFilter = 'all') {
	const q = query.trim().toLowerCase();
	const now = Math.floor(Date.now() / 1000);
	const cfg = await getRateLimitConfig(env);
	let items = [];

	if (env && env.D1) {
		await ensureD1Tables(env.D1);
		const res = await env.D1.prepare(
			'SELECT ip, country, total_requests, blocked_requests, window_start, window_count, status, note, last_path, last_seen, first_seen FROM ip_logs ORDER BY last_seen DESC LIMIT 500'
		).all();
		items = (res && res.results) || [];
	} else if (env && env.KV) {
		const listed = await env.KV.list({ prefix: KV_RL_PREFIX, limit: 500 });
		const keys = (listed && listed.keys) || [];
		const fetched = await Promise.all(keys.map(k => env.KV.get(k.name, 'json').catch(() => null)));
		const byIp = new Map();
		for (const r of fetched) {
			if (r && r.ip) byIp.set(r.ip, r);
		}
		for (const [ip, r] of memIpLogs.entries()) {
			const existing = byIp.get(ip);
			if (!existing || (r.status_updated_at || 0) > (existing.status_updated_at || 0) || r.last_seen > existing.last_seen) {
				byIp.set(ip, r);
			}
		}
		items = Array.from(byIp.values()).sort((a, b) => (b.last_seen || 0) - (a.last_seen || 0));
	} else {
		items = Array.from(memIpLogs.values()).sort((a, b) => (b.last_seen || 0) - (a.last_seen || 0));
	}

	const mapped = items.map(r => {
		const activeWindowCount = (now - (r.window_start || 0) < cfg.rateWindow) ? (r.window_count || 0) : 0;
		return {
			ip: r.ip,
			country: r.country || '',
			totalRequests: r.total_requests || 0,
			blockedRequests: r.blocked_requests || 0,
			windowCount: activeWindowCount,
			windowStart: r.window_start || 0,
			status: r.status || 'normal',
			note: r.note || '',
			lastPath: r.last_path || '',
			lastSeen: r.last_seen || 0,
			firstSeen: r.first_seen || 0,
			isLimited: r.status !== 'whitelist' && cfg.rateLimit > 0 && activeWindowCount >= cfg.rateLimit,
		};
	});

	return mapped.filter(item => {
		if (statusFilter === 'banned' && item.status !== 'banned') return false;
		if (statusFilter === 'whitelist' && item.status !== 'whitelist') return false;
		if (statusFilter === 'limited' && !item.isLimited && item.blockedRequests === 0) return false;
		if (q && !item.ip.toLowerCase().includes(q) && !item.lastPath.toLowerCase().includes(q) && !item.country.toLowerCase().includes(q) && !item.note.toLowerCase().includes(q)) {
			return false;
		}
		return true;
	});
}

async function applyIpAction(env, { action, ip, note }) {
	const now = Math.floor(Date.now() / 1000);

	if (action === 'clear_all') {
		memIpLogs.clear();
		if (env && env.D1) {
			await ensureD1Tables(env.D1);
			await env.D1.prepare("DELETE FROM ip_logs WHERE status = 'normal'").run();
		}
		if (env && env.KV) {
			const listed = await env.KV.list({ prefix: KV_RL_PREFIX, limit: 1000 });
			const keys = (listed && listed.keys) || [];
			await Promise.all(keys.map(async k => {
				const rec = await env.KV.get(k.name, 'json').catch(() => null);
				if (!rec || rec.status === 'normal') await env.KV.delete(k.name);
			}));
		}
		return { ok: true };
	}

	const cleanIp = String(ip || '').trim().toLowerCase();
	if (!cleanIp || cleanIp.length > 64) {
		return { ok: false, error: 'Invalid IP address' };
	}
	const cleanNote = String(note || '').slice(0, 120);
	const statusTs = Date.now();

	if (action === 'delete') {
		memIpLogs.delete(cleanIp);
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
	if (!newStatus) return { ok: false, error: 'Unsupported action' };

	const existingMem = memIpLogs.get(cleanIp) || {
		ip: cleanIp, country: '', total_requests: 0, blocked_requests: 0,
		window_start: now, window_count: 0, status: newStatus, status_updated_at: statusTs,
		note: cleanNote, last_path: '', last_seen: now, first_seen: now,
	};
	existingMem.status = newStatus;
	existingMem.status_updated_at = statusTs;
	if (cleanNote) existingMem.note = cleanNote;
	memIpLogs.set(cleanIp, existingMem);

	try {
		if (env && env.D1) {
			await ensureD1Tables(env.D1);
			await env.D1.prepare(`
				INSERT INTO ip_logs (ip, country, total_requests, blocked_requests, window_start, window_count, status, note, last_path, last_seen, first_seen)
				VALUES (?, '', 0, 0, ?, 0, ?, ?, '', ?, ?)
				ON CONFLICT(ip) DO UPDATE SET
					status = excluded.status,
					note = CASE WHEN excluded.note != '' THEN excluded.note ELSE ip_logs.note END
			`).bind(cleanIp, now, newStatus, cleanNote, now, now).run();
		}
		if (env && env.KV) {
			const rec = (await env.KV.get(KV_RL_PREFIX + cleanIp, 'json').catch(() => null)) || existingMem;
			rec.status = newStatus;
			rec.status_updated_at = statusTs;
			if (cleanNote) rec.note = cleanNote;
			await env.KV.put(KV_RL_PREFIX + cleanIp, JSON.stringify(rec));
		}
	} catch (e) {
		return { ok: false, error: String((e && e.message) || e) };
	}
	return { ok: true };
}

async function listCacheEntries(env, source = 'auto', query = '') {
	const q = query.trim().toLowerCase();
	const now = Math.floor(Date.now() / 1000);
	const defaultTtl = getCacheTtl(env);
	const entries = [];

	const wantD1 = (source === 'd1' || (source === 'auto' && env && env.D1));
	const wantKv = (source === 'kv' || (source === 'auto' && env && env.KV && !env.D1));
	const wantR2 = (source === 'r2' || (source === 'auto' && env && env.R2 && !env.D1));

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
			if (k.name.startsWith(KV_RL_PREFIX) || k.name === KV_CFG_KEY) continue;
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
	const targets = new Set(Array.isArray(payload.targets) && payload.targets.length ? payload.targets.map(s => String(s).toLowerCase()) : ['kv', 'r2', 'd1']);
	const deleted = { kv: 0, r2: 0, d1: 0 };

	const deleteKeysFromTargets = async (keys) => {
		const unique = Array.from(new Set(keys.map(k => String(k || '').trim()).filter(Boolean)));
		for (const k of unique) {
			if (targets.has('kv') && env && env.KV) {
				if (!k.startsWith(KV_RL_PREFIX) && k !== KV_CFG_KEY) {
					await env.KV.delete(k).catch(() => {});
					deleted.kv += 1;
				}
			}
			if (targets.has('r2') && env && env.R2) {
				await env.R2.delete(k).catch(() => {});
				deleted.r2 += 1;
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
		if (!raw) return { ok: false, error: 'URL or key is required' };
		let key = raw;
		if (!/^[a-f0-9]{64}$/i.test(raw)) {
			const resolved = resolveTargetUrl(raw);
			try {
				key = await sha256Hex(new URL(resolved).href);
			} catch {
				return { ok: false, error: 'Invalid URL' };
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
				const cm = obj.customMetadata || {};
				const storedAt = Number(cm.stored_at || 0);
				const ttl = Number(cm.ttl || defaultTtl);
				if (storedAt && storedAt + ttl < now) expiredKeys.push(obj.key);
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
					if (k.name.startsWith(KV_RL_PREFIX) || k.name === KV_CFG_KEY) continue;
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
				const keys = ((listed && listed.objects) || []).map(o => o.key);
				if (keys.length) {
					await env.R2.delete(keys).catch(() => {});
					deleted.r2 += keys.length;
				}
				cursor = listed && listed.truncated ? listed.cursor : undefined;
			} while (cursor);
		}
		return { ok: true, deleted };
	}

	return { ok: false, error: 'Unsupported delete mode' };
}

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
		return jsonResponse({ ok: false, error: 'ADMIN_PASSWORD is not configured' }, 503);
	}

	if (pathname === '/admin/api/login' && request.method === 'POST') {
		let body = {};
		try { body = await request.json(); } catch {}
		const input = String(body.password || '');
		const valid = await timingSafeEqualStr(input, password);
		if (!valid) {
			return jsonResponse({ ok: false, error: 'Invalid credentials' }, 401);
		}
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
		const cfg = await getRateLimitConfig(env);
		const ips = await listAllIps(env);
		let totalRequests = 0;
		let blockedRequests = 0;
		let bannedIps = 0;
		for (const item of ips) {
			totalRequests += item.totalRequests;
			blockedRequests += item.blockedRequests;
			if (item.status === 'banned') bannedIps += 1;
		}
		const caches = await listCacheEntries(env, 'auto', '');
		return jsonResponse({
			ok: true,
			yourIp: getClientIp(request),
			bindings: { kv: !!(env && env.KV), r2: !!(env && env.R2), d1: !!(env && env.D1) },
			storageMode: (env && env.D1) ? 'D1' : ((env && env.KV) ? 'KV' : 'Memory'),
			cacheTtl: getCacheTtl(env),
			rateLimit: cfg.rateLimit,
			rateWindow: cfg.rateWindow,
			stats: {
				totalRequests,
				trackedIps: ips.length,
				blockedRequests,
				bannedIps,
				cacheCount: caches.length,
			},
		});
	}

	if (pathname === '/admin/api/settings' && request.method === 'POST') {
		let body = {};
		try { body = await request.json(); } catch {}
		if (!isFinite(Number(body.rateLimit)) || !isFinite(Number(body.rateWindow))) {
			return jsonResponse({ ok: false, error: 'Invalid numeric values' }, 400);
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

// ---------- Shared Design System CSS ----------

const BASE_CSS = `
:root {
	--bg: #fafafa;
	--surface: #ffffff;
	--surface-subtle: #f4f4f5;
	--border: #e4e4e7;
	--border-strong: #d4d4d8;
	--text: #18181b;
	--text-secondary: #52525b;
	--text-muted: #71717a;
	--accent: #18181b;
	--accent-fg: #ffffff;
	--accent-hover: #27272a;
	--link: #0969da;
	--ok: #15803d;
	--ok-bg: #f0fdf4;
	--ok-border: #bbf7d0;
	--warn: #b45309;
	--warn-bg: #fffbeb;
	--warn-border: #fde68a;
	--danger: #b91c1c;
	--danger-bg: #fef2f2;
	--danger-border: #fecaca;
	--ring: rgba(24, 24, 27, 0.14);
	--radius: 8px;
	--font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
	--font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
}
[data-theme="dark"] {
	--bg: #0c0d0f;
	--surface: #131518;
	--surface-subtle: #1a1d22;
	--border: #262930;
	--border-strong: #353942;
	--text: #ededef;
	--text-secondary: #a1a1aa;
	--text-muted: #71717a;
	--accent: #ededef;
	--accent-fg: #0c0d0f;
	--accent-hover: #d4d4d8;
	--link: #60a5fa;
	--ok: #4ade80;
	--ok-bg: rgba(34, 197, 94, 0.1);
	--ok-border: rgba(34, 197, 94, 0.25);
	--warn: #fbbf24;
	--warn-bg: rgba(245, 158, 11, 0.1);
	--warn-border: rgba(245, 158, 11, 0.25);
	--danger: #f87171;
	--danger-bg: rgba(239, 68, 68, 0.1);
	--danger-border: rgba(239, 68, 68, 0.25);
	--ring: rgba(237, 237, 239, 0.18);
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { height: 100%; }
body {
	background: var(--bg);
	color: var(--text);
	font-family: var(--font-sans);
	font-size: 14px;
	line-height: 1.5;
	-webkit-font-smoothing: antialiased;
}
button, input, select { font-family: inherit; font-size: inherit; color: inherit; }
a { color: var(--link); text-decoration: none; }
a:hover { text-decoration: underline; }
.mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
.btn {
	display: inline-flex;
	align-items: center;
	justify-content: center;
	gap: 6px;
	height: 36px;
	padding: 0 14px;
	border-radius: var(--radius);
	border: 1px solid var(--border-strong);
	background: var(--surface);
	color: var(--text);
	font-size: 13px;
	font-weight: 500;
	cursor: pointer;
	white-space: nowrap;
	transition: background .12s, border-color .12s, color .12s;
}
.btn:hover { background: var(--surface-subtle); border-color: var(--text-muted); }
.btn:disabled { opacity: .45; cursor: not-allowed; }
.btn-primary {
	background: var(--accent);
	color: var(--accent-fg);
	border-color: var(--accent);
}
.btn-primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
.btn-danger {
	color: var(--danger);
	border-color: var(--danger-border);
	background: var(--danger-bg);
}
.btn-danger:hover { border-color: var(--danger); }
.btn-sm { height: 28px; padding: 0 10px; font-size: 12px; border-radius: 6px; }
.btn-icon { width: 32px; height: 32px; padding: 0; }
.input {
	height: 36px;
	padding: 0 12px;
	border-radius: var(--radius);
	border: 1px solid var(--border-strong);
	background: var(--surface);
	color: var(--text);
	outline: none;
	transition: border-color .12s, box-shadow .12s;
}
.input:focus { border-color: var(--text); box-shadow: 0 0 0 3px var(--ring); }
.input::placeholder { color: var(--text-muted); }
.toast {
	position: fixed;
	bottom: 24px;
	left: 50%;
	transform: translateX(-50%) translateY(12px);
	background: var(--accent);
	color: var(--accent-fg);
	padding: 8px 14px;
	border-radius: 6px;
	font-size: 13px;
	font-weight: 500;
	opacity: 0;
	pointer-events: none;
	transition: opacity .16s, transform .16s;
	z-index: 100;
}
.toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
`;

const THEME_INIT_SCRIPT = `<script>(function(){try{var t=localStorage.getItem('theme');if(!t)t=matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light';document.documentElement.setAttribute('data-theme',t);}catch(e){}})();</script>`;

// ---------- Error Page ----------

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
${THEME_INIT_SCRIPT}
<style>
${BASE_CSS}
body { display: flex; align-items: center; justify-content: center; padding: 24px; }
.err-box { width: 100%; max-width: 440px; border: 1px solid var(--border); background: var(--surface); border-radius: 10px; padding: 28px; }
.err-code { font-size: 13px; font-weight: 600; color: var(--text-muted); letter-spacing: .04em; margin-bottom: 6px; }
.err-title { font-size: 18px; font-weight: 600; margin-bottom: 8px; }
.err-msg { font-size: 13.5px; color: var(--text-secondary); line-height: 1.6; }
.err-detail { margin-top: 14px; padding: 8px 10px; background: var(--surface-subtle); border: 1px solid var(--border); border-radius: 6px; font-size: 12px; color: var(--text-secondary); word-break: break-all; }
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

// ---------- Public Homepage (Clean, Minimal, Zero Project Exposure) ----------

function renderHomePage(host) {
	const safeHost = escapeHtml(host);
	return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GitHub Mirror</title>
${THEME_INIT_SCRIPT}
<style>
${BASE_CSS}
body { display: flex; flex-direction: column; min-height: 100vh; }
.container { width: 100%; max-width: 680px; margin: 0 auto; padding: 0 20px; }
header { border-bottom: 1px solid var(--border); background: var(--surface); }
.topbar { height: 52px; display: flex; align-items: center; justify-content: space-between; }
.brand { display: inline-flex; align-items: center; gap: 8px; font-weight: 600; font-size: 14px; color: var(--text); letter-spacing: -.01em; }
.brand svg { width: 18px; height: 18px; }
main { flex: 1; padding: 56px 0 64px; }
.intro { margin-bottom: 24px; }
.intro h1 { font-size: 22px; font-weight: 600; letter-spacing: -.02em; margin-bottom: 6px; }
.intro p { font-size: 13.5px; color: var(--text-secondary); }
.search-bar { display: flex; gap: 8px; }
.input-wrap { position: relative; flex: 1; display: flex; align-items: center; }
.input-wrap .input { width: 100%; height: 42px; padding: 0 34px 0 12px; font-size: 13px; }
.clear-btn {
	position: absolute; right: 8px; width: 22px; height: 22px;
	display: none; align-items: center; justify-content: center;
	border: none; background: transparent; color: var(--text-muted);
	border-radius: 4px; cursor: pointer;
}
.clear-btn:hover { color: var(--text); background: var(--surface-subtle); }
.clear-btn.show { display: inline-flex; }
.search-bar .btn-primary { height: 42px; padding: 0 18px; }
.quick-row { display: flex; align-items: center; gap: 12px; margin-top: 10px; font-size: 12px; color: var(--text-muted); flex-wrap: wrap; }
.quick-link { background: none; border: none; padding: 0; color: var(--text-secondary); cursor: pointer; font-size: 12px; text-decoration: underline; text-underline-offset: 3px; text-decoration-color: var(--border-strong); }
.quick-link:hover { color: var(--text); text-decoration-color: var(--text); }

.panel { margin-top: 24px; border: 1px solid var(--border); background: var(--surface); border-radius: 10px; overflow: hidden; }
.panel-head { display: flex; align-items: center; justify-content: space-between; padding: 10px 14px; border-bottom: 1px solid var(--border); background: var(--surface-subtle); font-size: 12px; color: var(--text-secondary); }
.panel-head .repo-tag { font-weight: 600; color: var(--text); }
.branch-edit { display: inline-flex; align-items: center; gap: 6px; }
.branch-edit input { width: 84px; height: 24px; padding: 0 7px; font-size: 12px; border: 1px solid var(--border-strong); border-radius: 5px; background: var(--surface); color: var(--text); }
.result-item { padding: 12px 14px; border-bottom: 1px solid var(--border); display: flex; flex-direction: column; gap: 7px; }
.result-item:last-child { border-bottom: none; }
.result-item.primary { background: var(--surface-subtle); }
.item-meta { display: flex; align-items: center; justify-content: space-between; font-size: 12px; }
.item-label { font-weight: 500; color: var(--text); display: inline-flex; align-items: center; gap: 6px; }
.item-label svg { width: 14px; height: 14px; color: var(--text-muted); }
.item-badge { font-size: 11px; color: var(--text-muted); border: 1px solid var(--border); border-radius: 4px; padding: 1px 6px; background: var(--surface); }
.item-row { display: flex; gap: 6px; align-items: center; }
.item-val {
	flex: 1; min-width: 0; height: 34px; padding: 0 10px;
	border: 1px solid var(--border); border-radius: 6px;
	background: var(--bg); color: var(--text); font-size: 12.5px; outline: none;
}
.item-val:focus { border-color: var(--border-strong); }
.copy-btn { height: 34px; padding: 0 11px; font-size: 12px; }
.copy-btn.copied { color: var(--ok); border-color: var(--ok-border); background: var(--ok-bg); }
.open-btn { width: 34px; height: 34px; padding: 0; }
.err-banner { margin-top: 20px; padding: 12px 14px; border-radius: 8px; border: 1px solid var(--danger-border); background: var(--danger-bg); color: var(--danger); font-size: 13px; }

.usage { margin-top: 44px; }
.usage-title { font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: .05em; color: var(--text-muted); margin-bottom: 10px; }
.snippet-list { border: 1px solid var(--border); background: var(--surface); border-radius: 10px; overflow: hidden; }
.snippet { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 14px; border-bottom: 1px solid var(--border); }
.snippet:last-child { border-bottom: none; }
.snippet-left { min-width: 0; display: flex; align-items: baseline; gap: 12px; flex: 1; }
.snippet-name { width: 64px; flex-shrink: 0; font-size: 12px; color: var(--text-muted); }
.snippet-code { font-size: 12.5px; color: var(--text); overflow-x: auto; white-space: nowrap; }

footer { border-top: 1px solid var(--border); padding: 18px 0; font-size: 12px; color: var(--text-muted); }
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
		<button class="btn btn-icon" id="theme-toggle" title="切换深浅色主题" aria-label="切换主题">
			<svg id="theme-icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>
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
	var input = $('gh-input');
	var clearBtn = $('clear-btn');
	var output = $('output');
	var toast = $('toast');
	var toastTimer = null;
	var currentParsed = null;

	var ICONS = {
		copy: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
		check: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>',
		ext: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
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
		} else {
			fallbackCopy(text, done);
		}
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
		s = s.replace(/^git\\s+clone\\s+(?:--\\S+\\s+)*/i, '').trim();
		s = s.replace(/^["']|["']$/g, '');

		var ssh = s.match(/^git@github\\.com:([\\w.-]+)\\/([\\w.-]+?)(?:\\.git)?$/);
		if (ssh) return { type: 'repo', owner: ssh[1], repo: ssh[2], branch: 'main' };

		var m = s.match(/^https?:\\/\\/raw\\.githubusercontent\\.com\\/([\\w.-]+)\\/([\\w.-]+)\\/([^#?]+)$/);
		if (m) {
			var parts = m[3].split('/');
			var br = parts.shift() || 'main';
			return { type: 'raw', owner: m[1], repo: m[2], branch: br, file: parts.join('/') };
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
		var base = 'https://' + location.host;
		var list = [];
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
		var cloneCmd = 'git clone ' + base + '/' + o + '/' + r + '.git';
		var repoUrl = base + '/' + o + '/' + r + (p.path || '');
		var zipUrl = base + '/' + o + '/' + r + '/archive/refs/heads/' + b + '.zip';

		list.push({ primary: p.type === 'repo', icon: ICONS.term, label: 'Git Clone', value: cloneCmd });
		list.push({ icon: ICONS.globe, label: '仓库页面', value: repoUrl, open: repoUrl });
		list.push({ icon: ICONS.box, label: '源码压缩包 (ZIP)', badge: b, value: zipUrl, open: zipUrl });
		if (p.type !== 'raw') {
			var rawBase = base + '/raw.githubusercontent.com/' + o + '/' + r + '/' + b + '/README.md';
			list.push({ icon: ICONS.file, label: 'Raw 文件路径', value: rawBase, open: rawBase });
		}
		return list;
	}

	function render(p) {
		var items = buildItems(p);
		var headHtml = '';
		if (p.owner && p.repo) {
			headHtml = '<div class="panel-head">'
				+ '<span class="repo-tag mono">' + esc(p.owner + '/' + p.repo) + '</span>'
				+ '<label class="branch-edit"><span>分支</span><input id="branch-input" class="mono" value="' + esc(p.branch || 'main') + '" spellcheck="false"></label>'
				+ '</div>';
		}
		var rows = items.map(function(item) {
			return '<div class="result-item' + (item.primary ? ' primary' : '') + '">'
				+ '<div class="item-meta">'
				+ '<span class="item-label">' + item.icon + '<span>' + esc(item.label) + '</span></span>'
				+ (item.badge ? '<span class="item-badge mono">' + esc(item.badge) + '</span>' : '')
				+ '</div>'
				+ '<div class="item-row">'
				+ '<input class="item-val mono" readonly spellcheck="false" value="' + esc(item.value) + '" onclick="this.select()">'
				+ '<button class="btn copy-btn" data-copy="' + esc(item.value) + '">' + ICONS.copy + '<span>复制</span></button>'
				+ (item.open ? '<a class="btn open-btn" href="' + esc(item.open) + '" target="_blank" rel="noopener" title="打开">' + ICONS.ext + '</a>' : '')
				+ '</div></div>';
		}).join('');
		output.innerHTML = '<div class="panel">' + headHtml + rows + '</div>';

		var brInput = $('branch-input');
		if (brInput) {
			brInput.addEventListener('change', function() {
				if (!currentParsed) return;
				currentParsed.branch = brInput.value.trim() || 'main';
				render(currentParsed);
			});
		}
	}

	function run() {
		var val = input.value.trim();
		clearBtn.classList.toggle('show', !!val);
		if (!val) {
			output.innerHTML = '';
			currentParsed = null;
			return;
		}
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
		if (sample) {
			input.value = sample.getAttribute('data-sample');
			run();
			return;
		}
		var cp = e.target.closest('.copy-btn, .copy-static');
		if (cp) {
			copyText(cp.getAttribute('data-copy'), cp.classList.contains('copy-btn') ? cp : null);
		}
	});

	$('theme-toggle').addEventListener('click', function() {
		var cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
		document.documentElement.setAttribute('data-theme', cur);
		try { localStorage.setItem('theme', cur); } catch (e) {}
	});
})();
</script>
</body>
</html>`;
}

// ---------- Hidden Admin Pages (/admin) ----------

function renderAdminUnconfiguredPage() {
	return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Admin</title>
${THEME_INIT_SCRIPT}
<style>
${BASE_CSS}
body { display: flex; align-items: center; justify-content: center; padding: 24px; }
.box { width: 100%; max-width: 420px; border: 1px solid var(--border); background: var(--surface); border-radius: 10px; padding: 26px; }
h1 { font-size: 16px; font-weight: 600; margin-bottom: 8px; }
p { font-size: 13px; color: var(--text-secondary); line-height: 1.6; }
code { background: var(--surface-subtle); border: 1px solid var(--border); border-radius: 4px; padding: 1px 5px; font-family: var(--font-mono); font-size: 12px; }
</style>
</head>
<body>
<div class="box">
	<h1>后台未启用</h1>
	<p>请先在环境变量中配置 <code>ADMIN_PASSWORD</code> 后再访问管理后台。</p>
</div>
</body>
</html>`;
}

function renderAdminLoginPage() {
	return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Sign In</title>
${THEME_INIT_SCRIPT}
<style>
${BASE_CSS}
body { display: flex; align-items: center; justify-content: center; padding: 24px; }
.login-card { width: 100%; max-width: 360px; border: 1px solid var(--border); background: var(--surface); border-radius: 10px; padding: 26px; }
.login-card h1 { font-size: 16px; font-weight: 600; margin-bottom: 4px; }
.login-card p { font-size: 12.5px; color: var(--text-muted); margin-bottom: 18px; }
.field { display: flex; flex-direction: column; gap: 10px; }
.field .input, .field .btn { width: 100%; height: 38px; }
.err { margin-top: 10px; font-size: 12.5px; color: var(--danger); min-height: 18px; }
</style>
</head>
<body>
<form class="login-card" id="login-form">
	<h1>管理后台</h1>
	<p>请输入管理员密码继续</p>
	<div class="field">
		<input id="pwd" type="password" class="input" placeholder="Password" autocomplete="current-password" required autofocus>
		<button type="submit" class="btn btn-primary" id="submit-btn">登录</button>
	</div>
	<div class="err" id="err"></div>
</form>
<script>
(function() {
	var form = document.getElementById('login-form');
	var pwd = document.getElementById('pwd');
	var err = document.getElementById('err');
	var btn = document.getElementById('submit-btn');
	form.addEventListener('submit', function(e) {
		e.preventDefault();
		err.textContent = '';
		btn.disabled = true;
		fetch('/admin/api/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ password: pwd.value })
		}).then(function(r) { return r.json().then(function(d) { return { ok: r.ok, data: d }; }); })
		.then(function(res) {
			if (res.ok && res.data.ok) {
				location.reload();
			} else {
				err.textContent = '密码错误，请重试';
				pwd.select();
				btn.disabled = false;
			}
		}).catch(function() {
			err.textContent = '请求失败';
			btn.disabled = false;
		});
	});
})();
</script>
</body>
</html>`;
}

function renderAdminDashboardPage() {
	return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Control Panel</title>
${THEME_INIT_SCRIPT}
<style>
${BASE_CSS}
.wrap { max-width: 1120px; margin: 0 auto; padding: 0 20px; }
header { border-bottom: 1px solid var(--border); background: var(--surface); position: sticky; top: 0; z-index: 20; }
.nav { height: 52px; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.nav-left { display: flex; align-items: center; gap: 12px; }
.nav-title { font-size: 14px; font-weight: 600; }
.pills { display: flex; gap: 6px; }
.pill { font-size: 11px; padding: 2px 7px; border-radius: 999px; border: 1px solid var(--border); color: var(--text-muted); background: var(--surface-subtle); }
.pill.on { color: var(--ok); border-color: var(--ok-border); background: var(--ok-bg); }
.nav-right { display: flex; align-items: center; gap: 8px; }

main { padding: 24px 0 60px; }
.stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
.stat { border: 1px solid var(--border); background: var(--surface); border-radius: 8px; padding: 14px 16px; }
.stat-label { font-size: 12px; color: var(--text-muted); margin-bottom: 4px; }
.stat-val { font-size: 22px; font-weight: 600; letter-spacing: -.02em; }
.notice { margin-bottom: 16px; padding: 10px 14px; border-radius: 8px; border: 1px solid var(--warn-border); background: var(--warn-bg); color: var(--warn); font-size: 12.5px; display: none; }

.tabs { display: flex; gap: 4px; border-bottom: 1px solid var(--border); margin-bottom: 16px; }
.tab {
	padding: 8px 14px; background: none; border: none; border-bottom: 2px solid transparent;
	color: var(--text-secondary); font-size: 13px; font-weight: 500; cursor: pointer; margin-bottom: -1px;
}
.tab.active { color: var(--text); border-bottom-color: var(--text); }

.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin-bottom: 12px; }
.toolbar-group { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.card { border: 1px solid var(--border); background: var(--surface); border-radius: 8px; padding: 14px; margin-bottom: 14px; }
.card-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.card-label { font-size: 12.5px; color: var(--text-secondary); font-weight: 500; }
.input-sm { height: 32px; font-size: 12.5px; padding: 0 10px; }
select.input { height: 32px; font-size: 12.5px; padding: 0 8px; cursor: pointer; }
.chk-label { display: inline-flex; align-items: center; gap: 5px; font-size: 12.5px; color: var(--text-secondary); cursor: pointer; }

.table-wrap { border: 1px solid var(--border); background: var(--surface); border-radius: 8px; overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; text-align: left; }
th { padding: 9px 12px; font-size: 11.5px; font-weight: 600; color: var(--text-muted); background: var(--surface-subtle); border-bottom: 1px solid var(--border); white-space: nowrap; }
td { padding: 9px 12px; border-bottom: 1px solid var(--border); vertical-align: middle; }
tr:last-child td { border-bottom: none; }
tr:hover td { background: var(--surface-subtle); }
.empty { padding: 36px; text-align: center; color: var(--text-muted); font-size: 13px; }
.trunc { max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: block; }
.tag { display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 11px; font-weight: 500; border: 1px solid var(--border); }
.tag-normal { color: var(--text-secondary); background: var(--surface-subtle); }
.tag-banned { color: var(--danger); border-color: var(--danger-border); background: var(--danger-bg); }
.tag-whitelist { color: var(--ok); border-color: var(--ok-border); background: var(--ok-bg); }
.tag-limited { color: var(--warn); border-color: var(--warn-border); background: var(--warn-bg); }
.actions { display: flex; gap: 4px; flex-wrap: nowrap; }

@media (max-width: 760px) {
	.stats { grid-template-columns: repeat(2, 1fr); }
}
</style>
</head>
<body>
<header>
	<div class="wrap nav">
		<div class="nav-left">
			<span class="nav-title">Control Panel</span>
			<div class="pills" id="binding-pills"></div>
		</div>
		<div class="nav-right">
			<span class="pill mono" id="your-ip-pill" title="当前访问 IP"></span>
			<button class="btn btn-sm" id="refresh-btn">刷新</button>
			<button class="btn btn-sm" id="theme-btn">主题</button>
			<button class="btn btn-sm" id="logout-btn">退出</button>
		</div>
	</div>
</header>

<main class="wrap">
	<div class="notice" id="mem-notice">当前未绑定 D1 或 KV，封禁与限流仅在单边缘节点内存中临时生效，无法跨节点同步；请绑定 D1 数据库以实现全局实时封禁。</div>

	<section class="stats">
		<div class="stat"><div class="stat-label">累计代理请求</div><div class="stat-val mono" id="st-req">-</div></div>
		<div class="stat"><div class="stat-label">记录 IP 数</div><div class="stat-val mono" id="st-ips">-</div></div>
		<div class="stat"><div class="stat-label">拦截 / 限流次数</div><div class="stat-val mono" id="st-blk">-</div></div>
		<div class="stat"><div class="stat-label">缓存条目</div><div class="stat-val mono" id="st-cache">-</div></div>
	</section>

	<div class="tabs">
		<button class="tab active" data-tab="ips">IP 与限流</button>
		<button class="tab" data-tab="cache">缓存管理</button>
	</div>

	<section id="panel-ips">
		<div class="card">
			<div class="card-row" style="justify-content:space-between">
				<div class="card-row">
					<span class="card-label">限流策略</span>
					<input id="cfg-limit" type="number" min="0" max="10000" class="input input-sm mono" style="width:82px" value="20">
					<span style="font-size:12px;color:var(--text-muted)">次 /</span>
					<input id="cfg-window" type="number" min="10" max="3600" class="input input-sm mono" style="width:74px" value="60">
					<span style="font-size:12px;color:var(--text-muted)">秒 (0 为关闭)</span>
					<button class="btn btn-sm btn-primary" id="save-cfg-btn">保存</button>
				</div>
				<div class="card-row">
					<input id="manual-ip" class="input input-sm mono" style="width:160px" placeholder="手动添加 IP">
					<button class="btn btn-sm btn-danger" id="manual-ban-btn">封禁</button>
					<button class="btn btn-sm" id="manual-wl-btn">加白名单</button>
				</div>
			</div>
		</div>

		<div class="toolbar">
			<div class="toolbar-group">
				<input id="ip-search" class="input input-sm" style="width:220px" placeholder="搜索 IP / 路径 / 地区">
				<select id="ip-filter" class="input">
					<option value="all">全部状态</option>
					<option value="limited">已触发限流</option>
					<option value="banned">已封禁</option>
					<option value="whitelist">白名单</option>
				</select>
			</div>
			<div class="toolbar-group">
				<button class="btn btn-sm" id="clear-ips-btn">清空普通 IP 记录</button>
			</div>
		</div>

		<div class="table-wrap">
			<table>
				<thead>
					<tr>
						<th>IP (CF-Connecting-IP)</th>
						<th>地区</th>
						<th>当前窗口</th>
						<th>总请求</th>
						<th>拦截</th>
						<th>最近路径</th>
						<th>最近活跃</th>
						<th>状态</th>
						<th>操作</th>
					</tr>
				</thead>
				<tbody id="ip-tbody"><tr><td colspan="9" class="empty">加载中...</td></tr></tbody>
			</table>
		</div>
	</section>

	<section id="panel-cache" hidden>
		<div class="card">
			<div class="card-row">
				<span class="card-label">指定删除</span>
				<input id="del-url-input" class="input input-sm mono" style="flex:1;min-width:240px" placeholder="输入 GitHub URL 或 SHA-256 缓存键">
				<label class="chk-label"><input type="checkbox" class="del-target" value="kv" checked> KV</label>
				<label class="chk-label"><input type="checkbox" class="del-target" value="r2" checked> R2</label>
				<label class="chk-label"><input type="checkbox" class="del-target" value="d1" checked> D1</label>
				<button class="btn btn-sm btn-danger" id="del-url-btn">删除缓存</button>
			</div>
		</div>

		<div class="toolbar">
			<div class="toolbar-group">
				<input id="cache-search" class="input input-sm" style="width:220px" placeholder="搜索 URL / Key / 类型">
				<select id="cache-source" class="input">
					<option value="auto">自动数据源</option>
					<option value="d1">仅 D1 索引</option>
					<option value="kv">仅 KV</option>
					<option value="r2">仅 R2</option>
				</select>
			</div>
			<div class="toolbar-group">
				<button class="btn btn-sm btn-danger" id="del-selected-btn" disabled>删除选中</button>
				<button class="btn btn-sm" id="prune-expired-btn">清理过期</button>
				<button class="btn btn-sm btn-danger" data-purge="kv">清空 KV</button>
				<button class="btn btn-sm btn-danger" data-purge="r2">清空 R2</button>
				<button class="btn btn-sm btn-danger" data-purge="d1">清空 D1</button>
			</div>
		</div>

		<div class="table-wrap">
			<table>
				<thead>
					<tr>
						<th style="width:32px"><input type="checkbox" id="chk-all"></th>
						<th>URL / Key</th>
						<th>存储</th>
						<th>类型</th>
						<th>大小</th>
						<th>过期状态</th>
						<th>操作</th>
					</tr>
				</thead>
				<tbody id="cache-tbody"><tr><td colspan="7" class="empty">加载中...</td></tr></tbody>
			</table>
		</div>
	</section>
</main>

<div id="toast" class="toast"></div>

<script>
(function() {
	var $ = function(id) { return document.getElementById(id); };
	var toast = $('toast'), toastTimer = null;
	var currentLimit = 20;

	function notify(msg) {
		toast.textContent = msg;
		toast.classList.add('show');
		clearTimeout(toastTimer);
		toastTimer = setTimeout(function() { toast.classList.remove('show'); }, 2000);
	}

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

	function api(path, opts) {
		return fetch(path, opts).then(function(r) {
			if (r.status === 401) { location.reload(); throw new Error('Unauthorized'); }
			return r.json();
		});
	}

	function loadOverview() {
		return api('/admin/api/overview').then(function(d) {
			if (!d.ok) return;
			currentLimit = d.rateLimit;
			$('st-req').textContent = d.stats.totalRequests;
			$('st-ips').textContent = d.stats.trackedIps;
			$('st-blk').textContent = d.stats.blockedRequests;
			$('st-cache').textContent = d.stats.cacheCount;
			$('cfg-limit').value = d.rateLimit;
			$('cfg-window').value = d.rateWindow;
			$('mem-notice').style.display = d.storageMode === 'Memory' ? 'block' : 'none';
			$('your-ip-pill').textContent = d.yourIp ? ('IP: ' + d.yourIp) : '';
			$('binding-pills').innerHTML =
				'<span class="pill' + (d.bindings.d1 ? ' on' : '') + '">D1</span>' +
				'<span class="pill' + (d.bindings.kv ? ' on' : '') + '">KV</span>' +
				'<span class="pill' + (d.bindings.r2 ? ' on' : '') + '">R2</span>';
		});
	}

	function loadIps() {
		var q = encodeURIComponent($('ip-search').value.trim());
		var st = encodeURIComponent($('ip-filter').value);
		return api('/admin/api/ips?q=' + q + '&status=' + st).then(function(d) {
			var tb = $('ip-tbody');
			if (!d.ok || !d.items.length) {
				tb.innerHTML = '<tr><td colspan="9" class="empty">暂无 IP 记录</td></tr>';
				return;
			}
			currentLimit = d.rateLimit;
			tb.innerHTML = d.items.map(function(item) {
				var stBadge = item.status === 'banned'
					? '<span class="tag tag-banned">封禁</span>'
					: item.status === 'whitelist'
						? '<span class="tag tag-whitelist">白名单</span>'
						: item.isLimited
							? '<span class="tag tag-limited">限流中</span>'
							: '<span class="tag tag-normal">正常</span>';
				var toggleBtn = item.status === 'banned'
					? '<button class="btn btn-sm" data-ip-act="unban" data-ip="' + esc(item.ip) + '">解封</button>'
					: '<button class="btn btn-sm btn-danger" data-ip-act="ban" data-ip="' + esc(item.ip) + '">封禁</button>';
				var wlBtn = item.status === 'whitelist'
					? '<button class="btn btn-sm" data-ip-act="unban" data-ip="' + esc(item.ip) + '">移出白名单</button>'
					: '<button class="btn btn-sm" data-ip-act="whitelist" data-ip="' + esc(item.ip) + '">白名单</button>';
				return '<tr>'
					+ '<td class="mono">' + esc(item.ip) + '</td>'
					+ '<td class="mono">' + esc(item.country || '-') + '</td>'
					+ '<td class="mono">' + item.windowCount + ' / ' + (currentLimit || '∞') + '</td>'
					+ '<td class="mono">' + item.totalRequests + '</td>'
					+ '<td class="mono">' + item.blockedRequests + '</td>'
					+ '<td><span class="trunc mono" title="' + esc(item.lastPath) + '">' + esc(item.lastPath || '-') + '</span></td>'
					+ '<td class="mono">' + fmtTime(item.lastSeen) + '</td>'
					+ '<td>' + stBadge + '</td>'
					+ '<td><div class="actions">' + toggleBtn + wlBtn
					+ '<button class="btn btn-sm" data-ip-act="reset" data-ip="' + esc(item.ip) + '">重置</button>'
					+ '<button class="btn btn-sm" data-ip-act="delete" data-ip="' + esc(item.ip) + '">删除</button>'
					+ '</div></td></tr>';
			}).join('');
		});
	}

	function loadCache() {
		var q = encodeURIComponent($('cache-search').value.trim());
		var src = encodeURIComponent($('cache-source').value);
		$('chk-all').checked = false;
		$('del-selected-btn').disabled = true;
		return api('/admin/api/cache?source=' + src + '&q=' + q).then(function(d) {
			var tb = $('cache-tbody');
			if (!d.ok || !d.items.length) {
				tb.innerHTML = '<tr><td colspan="7" class="empty">暂无缓存条目</td></tr>';
				return;
			}
			var now = Math.floor(Date.now() / 1000);
			tb.innerHTML = d.items.map(function(item) {
				var expText = item.expired
					? '<span class="tag tag-banned">已过期</span>'
					: (item.expiresAt ? '<span class="mono">' + Math.max(0, item.expiresAt - now) + 's</span>' : '-');
				var label = item.url || item.key;
				return '<tr>'
					+ '<td><input type="checkbox" class="cache-chk" value="' + esc(item.key) + '"></td>'
					+ '<td><span class="trunc mono" title="' + esc(label) + '">' + esc(label) + '</span>'
					+ (item.url ? '<span class="trunc mono" style="font-size:11px;color:var(--text-muted)">' + esc(item.key.slice(0, 16)) + '...</span>' : '')
					+ '</td>'
					+ '<td><span class="tag tag-normal mono">' + esc(item.storage) + '</span></td>'
					+ '<td><span class="trunc mono" style="max-width:140px">' + esc(item.contentType || '-') + '</span></td>'
					+ '<td class="mono">' + fmtSize(item.size) + '</td>'
					+ '<td>' + expText + '</td>'
					+ '<td><button class="btn btn-sm btn-danger" data-cache-del="' + esc(item.key) + '">删除</button></td>'
					+ '</tr>';
			}).join('');
		});
	}

	function refreshAll() {
		loadOverview();
		loadIps();
		loadCache();
	}

	function getSelectedTargets() {
		var out = [];
		document.querySelectorAll('.del-target:checked').forEach(function(el) { out.push(el.value); });
		return out;
	}

	function updateSelectedBtn() {
		var count = document.querySelectorAll('.cache-chk:checked').length;
		$('del-selected-btn').disabled = count === 0;
		$('del-selected-btn').textContent = count ? ('删除选中 (' + count + ')') : '删除选中';
	}

	document.querySelectorAll('.tab').forEach(function(t) {
		t.addEventListener('click', function() {
			document.querySelectorAll('.tab').forEach(function(x) { x.classList.remove('active'); });
			t.classList.add('active');
			var name = t.getAttribute('data-tab');
			$('panel-ips').hidden = name !== 'ips';
			$('panel-cache').hidden = name !== 'cache';
		});
	});

	$('refresh-btn').addEventListener('click', function() { refreshAll(); notify('已刷新'); });
	$('theme-btn').addEventListener('click', function() {
		var cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
		document.documentElement.setAttribute('data-theme', cur);
		try { localStorage.setItem('theme', cur); } catch (e) {}
	});
	$('logout-btn').addEventListener('click', function() {
		api('/admin/api/logout', { method: 'POST' }).then(function() { location.reload(); });
	});

	$('save-cfg-btn').addEventListener('click', function() {
		api('/admin/api/settings', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ rateLimit: Number($('cfg-limit').value), rateWindow: Number($('cfg-window').value) })
		}).then(function(d) {
			if (d.ok) { notify('限流配置已保存'); refreshAll(); }
			else notify(d.error || '保存失败');
		});
	});

	function manualIpAction(action) {
		var ip = $('manual-ip').value.trim();
		if (!ip) return notify('请输入 IP');
		api('/admin/api/ips/action', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ action: action, ip: ip })
		}).then(function(d) {
			if (d.ok) { $('manual-ip').value = ''; notify('操作成功'); refreshAll(); }
			else notify(d.error || '操作失败');
		});
	}
	$('manual-ban-btn').addEventListener('click', function() { manualIpAction('ban'); });
	$('manual-wl-btn').addEventListener('click', function() { manualIpAction('whitelist'); });
	$('clear-ips-btn').addEventListener('click', function() {
		if (!confirm('确认清空所有普通 IP 记录？(封禁与白名单记录会保留)')) return;
		api('/admin/api/ips/action', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ action: 'clear_all' })
		}).then(function() { notify('已清空'); refreshAll(); });
	});

	$('ip-search').addEventListener('input', loadIps);
	$('ip-filter').addEventListener('change', loadIps);
	$('cache-search').addEventListener('input', loadCache);
	$('cache-source').addEventListener('change', loadCache);

	$('del-url-btn').addEventListener('click', function() {
		var url = $('del-url-input').value.trim();
		var targets = getSelectedTargets();
		if (!url) return notify('请输入 URL 或 Key');
		if (!targets.length) return notify('请至少选择一个存储目标');
		api('/admin/api/cache/delete', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ mode: 'url', url: url, targets: targets })
		}).then(function(d) {
			if (d.ok) { $('del-url-input').value = ''; notify('已删除指定缓存'); refreshAll(); }
			else notify(d.error || '删除失败');
		});
	});

	$('del-selected-btn').addEventListener('click', function() {
		var keys = [];
		document.querySelectorAll('.cache-chk:checked').forEach(function(el) { keys.push(el.value); });
		if (!keys.length) return;
		api('/admin/api/cache/delete', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ mode: 'keys', keys: keys, targets: ['kv', 'r2', 'd1'] })
		}).then(function() { notify('已删除 ' + keys.length + ' 项缓存'); refreshAll(); });
	});

	$('prune-expired-btn').addEventListener('click', function() {
		api('/admin/api/cache/delete', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ mode: 'expired', targets: ['kv', 'r2', 'd1'] })
		}).then(function(d) { notify('已清理 ' + (d.count || 0) + ' 条过期缓存'); refreshAll(); });
	});

	$('chk-all').addEventListener('change', function() {
		var checked = $('chk-all').checked;
		document.querySelectorAll('.cache-chk').forEach(function(el) { el.checked = checked; });
		updateSelectedBtn();
	});

	document.addEventListener('change', function(e) {
		if (e.target && e.target.classList && e.target.classList.contains('cache-chk')) updateSelectedBtn();
	});

	document.addEventListener('click', function(e) {
		var ipBtn = e.target.closest('[data-ip-act]');
		if (ipBtn) {
			var act = ipBtn.getAttribute('data-ip-act');
			var ip = ipBtn.getAttribute('data-ip');
			api('/admin/api/ips/action', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ action: act, ip: ip })
			}).then(function() { notify('操作已生效'); refreshAll(); });
			return;
		}
		var cacheBtn = e.target.closest('[data-cache-del]');
		if (cacheBtn) {
			var key = cacheBtn.getAttribute('data-cache-del');
			api('/admin/api/cache/delete', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ mode: 'keys', keys: [key], targets: ['kv', 'r2', 'd1'] })
			}).then(function() { notify('已删除缓存'); refreshAll(); });
			return;
		}
		var purgeBtn = e.target.closest('[data-purge]');
		if (purgeBtn) {
			var target = purgeBtn.getAttribute('data-purge');
			if (!confirm('确认清空 ' + target.toUpperCase() + ' 中的全部缓存？')) return;
			api('/admin/api/cache/delete', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ mode: 'purge', targets: [target] })
			}).then(function() { notify('已清空 ' + target.toUpperCase() + ' 缓存'); refreshAll(); });
		}
	});

	refreshAll();
})();
</script>
</body>
</html>`;
}

// ---------- Entrypoint ----------

export default {
	async fetch(request, env, ctx) {
		const url = new URL(request.url);
		const safeEnv = env || {};
		const safeCtx = ctx || { waitUntil: () => {} };

		// HTTP -> HTTPS redirect
		if (url.protocol === 'http:') {
			return Response.redirect('https://' + url.host + url.pathname + url.search, 301);
		}

		// CORS preflight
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

		// Hidden Admin Panel (/admin & /admin/api/*)
		if (pathname === '/admin' || pathname.startsWith('/admin/')) {
			return handleAdmin(request, url, safeEnv);
		}

		// Lightweight static routes (not rate-limited)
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

		// IP recording, ban enforcement, and rate limiting (CF-Connecting-IP, default 20 req / min)
		const rateInfo = await checkAndRecordIp(request, safeEnv, safeCtx, pathname + url.search);
		if (!rateInfo.allowed) {
			if (rateInfo.status === 403) {
				return renderErrorPage(403, 'Access Denied', 'Your IP address has been restricted.', '', request);
			}
			const retryAfter = rateInfo.retryAfter || 60;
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

		// Public homepage
		if (pathname === '/' || pathname === '/index.html') {
			return new Response(renderHomePage(url.host), {
				status: 200,
				headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store' },
			});
		}

		// Proxy routes
		if (!['GET', 'HEAD', 'POST'].includes(request.method)) {
			return renderErrorPage(405, 'Method Not Allowed', 'Only GET, HEAD, and POST requests are supported.', '', request);
		}

		const targetUrlStr = resolveTargetUrl(pathname.slice(1), url.search);
		return proxyRequest(request, targetUrlStr, url.host, safeEnv, safeCtx, rateInfo);
	},
};

// ============================================================
//  GitHub 加速站 (GitHub Accelerator)
//  部署在 Cloudflare Pages 上的 GitHub 加速代理与链接生成器
//  开源许可: MIT
//
//  部署: Cloudflare Pages (高级模式: 输出目录根部放本文件)
//   - 控制台: Pages -> 上传资产 -> 上传含本文件的文件夹
//   - 命令行: npx wrangler pages deploy .
//
//  用法 (把 HOST 换成你的站点域名):
//   - 网页生成: 访问 https://HOST/ 粘贴链接一键生成
//   - 链接前缀: https://HOST/https://github.com/owner/repo
//   - git clone: git clone https://HOST/owner/repo.git
//
//  可选缓存加速 (全部可选,不绑定也能用):
//   - KV 命名空间(绑定名 KV):    缓存 <=10MB 的小文件
//   - R2 存储桶(绑定名 R2):      缓存任意大小的文件/安装包
//   - D1 数据库(绑定名 D1):      缓存索引(加速命中判断)
//   - 环境变量 CACHE_TTL:        缓存时长(秒),默认 3600,填 0 关闭存储缓存
// ============================================================

const Version = '2026-08-17-r2';
const 站点名称 = 'GitHub 加速站';

// 允许代理的上游域名白名单(仅 GitHub 相关域名,防止被滥用为开放代理)
const 白名单精确域名 = new Set([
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

function 是否白名单域名(hostname) {
	const h = (hostname || '').toLowerCase();
	if (白名单精确域名.has(h)) return true;
	// GitHub 官方子域名后缀(所有 *.github.com / *.githubusercontent.com / *.github.io 均归 GitHub 所有)
	return h.endsWith('.github.com') ||
		h.endsWith('.githubusercontent.com') ||
		h.endsWith('.github.io') ||
		h.endsWith('.githubassets.com');
}

// 需要从上游请求中剥离的请求头
const 剥离请求头 = new Set([
	'host', 'cookie', 'authorization', 'cf-connecting-ip', 'cf-ipcountry', 'cf-ray',
	'cf-visitor', 'cdn-loop', 'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host',
	'x-real-ip', 'accept-encoding', 'connection', 'upgrade', 'proxy-authorization',
]);

// 需要从上游响应中剥离的响应头
// 注: CSP 必须剥离——代理重写资源链接后,原 CSP 只允许 githubassets 域加载资源,
//     浏览器会拒绝加载重写后的 CSS/JS,导致页面渲染失败
const 剥离响应头 = new Set(['set-cookie', 'content-length', 'content-encoding', 'transfer-encoding', 'content-security-policy', 'content-security-policy-report-only']);

// 判断是否为 git 智能协议请求(克隆/拉取),此类响应禁止缓存
function 是否Git协议(targetUrl, contentType) {
	const p = targetUrl.pathname;
	if (p.endsWith('/git-upload-pack') || p.endsWith('/git-receive-pack') || p.includes('/info/refs')) return true;
	return /x-git-upload-pack|x-git-receive-pack|git-upload-pack/.test(contentType || '');
}

// ---------- 错误页面 ----------
function 错误页面(status, 标题, 说明, 附加信息 = '') {
	const html = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${status} - ${站点名称}</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{background:#0d1117;color:#c9d1d9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:40px;max-width:560px;width:100%;text-align:center}
.big{font-size:64px;font-weight:700;color:#f85149;margin-bottom:12px}
h1{font-size:22px;margin-bottom:12px;color:#f0f6fc}
p{font-size:14px;line-height:1.7;color:#8b949e;margin-bottom:8px}
.code{display:inline-block;background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:6px 10px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;color:#f0883e;margin:8px 0;word-break:break-all}
a{display:inline-block;margin-top:20px;color:#58a6ff;text-decoration:none;font-size:14px}
a:hover{text-decoration:underline}
</style></head><body><div class="card">
<div class="big">${status >= 500 ? '💥' : '⚠️'}</div>
<h1>${标题}</h1>
<p>${说明}</p>${附加信息 ? `<div class="code">${附加信息}</div>` : ''}
<a href="/">← 返回 ${站点名称}首页</a>
</div></body></html>`;
	return new Response(html, { status, headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store' } });
}

// ---------- 可选持久化缓存 (R2 / KV / D1) ----------
// 全部可选: 不绑定任何存储也能正常运行; 绑定后自动生效
//  KV: 缓存 <=10MB 的小文件(raw/脚本/订阅), 自带过期
//  R2: 缓存任意大小的文件(zip/安装包/大文件), 用自定义元数据记录过期时间
//  D1: 缓存索引表(可选), 命中判断更快更准, 同时记录内容类型等元信息
const 默认缓存TTL = 3600;                    // 秒
const KV缓存最大字节 = 10 * 1024 * 1024;      // KV 单值上限 25MB, 留足余量

function 获取缓存TTL(env) {
	const raw = env.CACHE_TTL;
	if (raw === undefined || raw === null || raw === '') return 默认缓存TTL;
	const n = Number(raw);
	if (!isFinite(n)) return 默认缓存TTL;
	if (n === 0) return 0; // 0 = 关闭存储缓存
	return Math.min(Math.max(n, 60), 7 * 86400);
}

async function sha256十六进制(文本) {
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(文本));
	return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}

async function 确保D1表(d1) {
	try {
		await d1.prepare(`CREATE TABLE IF NOT EXISTS gh_cache (
			url_key TEXT PRIMARY KEY,
			storage TEXT NOT NULL,
			content_type TEXT,
			etag TEXT,
			size INTEGER,
			stored_at INTEGER NOT NULL,
			ttl INTEGER NOT NULL
		)`).run();
	} catch { /* D1 不可用时静默降级 */ }
}

function 缓存命中响应头(contentType, etag, 命中来源) {
	const 头 = new Headers();
	头.set('Content-Type', contentType || 'application/octet-stream');
	if (etag) 头.set('ETag', etag);
	头.set('Cache-Control', 'public, max-age=300, s-maxage=7200');
	头.set('Access-Control-Allow-Origin', '*');
	头.set('X-Content-Type-Options', 'nosniff');
	头.set('X-Cache', 命中来源);
	头.set('X-GitHub-Accelerator', Version);
	return 头;
}

// 尝试从 KV / R2 / D1 读取缓存,未命中返回 null
async function 读取缓存(env, 缓存键, ttl) {
	if (!env.KV && !env.R2) return null;
	const now = Math.floor(Date.now() / 1000);
	try {
		if (env.D1) {
			await 确保D1表(env.D1);
			const row = await env.D1.prepare('SELECT storage, content_type, etag, size, stored_at, ttl FROM gh_cache WHERE url_key = ?').bind(缓存键).first();
			if (row && row.stored_at + row.ttl >= now) {
				if (row.storage === 'KV' && env.KV) {
					const { value } = await env.KV.getWithMetadata(缓存键, 'arrayBuffer');
					if (value) return new Response(value, { status: 200, headers: 缓存命中响应头(row.content_type, row.etag, 'HIT-KV') });
				} else if (row.storage === 'R2' && env.R2) {
					const obj = await env.R2.get(缓存键);
					if (obj) {
						const 头 = 缓存命中响应头(row.content_type || (obj.httpMetadata && obj.httpMetadata.contentType), row.etag, 'HIT-R2');
						头.set('Content-Length', String(obj.size));
						return new Response(obj.body, { status: 200, headers: 头 });
					}
				}
			}
			return null;
		}
		// 无 D1: 各存储自带元数据判断
		if (env.KV) {
			const { value, metadata } = await env.KV.getWithMetadata(缓存键, 'arrayBuffer');
			if (value) return new Response(value, { status: 200, headers: 缓存命中响应头(metadata && metadata.contentType, metadata && metadata.etag, 'HIT-KV') });
		}
		if (env.R2) {
			const obj = await env.R2.get(缓存键);
			if (obj && obj.customMetadata) {
				const storedAt = Number(obj.customMetadata.stored_at || 0);
				if (storedAt + ttl >= now) {
					const 头 = 缓存命中响应头(obj.httpMetadata && obj.httpMetadata.contentType, obj.customMetadata.etag, 'HIT-R2');
					头.set('Content-Length', String(obj.size));
					return new Response(obj.body, { status: 200, headers: 头 });
				}
			}
		}
	} catch { /* 缓存读取失败静默降级为直连 */ }
	return null;
}

// 把上游响应写入 KV / R2(并登记到 D1),返回应发给客户端的 Response; 都不适用时返回 null
async function 写入缓存(env, ctx, 缓存键, 上游响应, 响应头, contentType, ttl) {
	const 内容长度 = Number(上游响应.headers.get('content-length') || 0);
	const etag = 响应头.get('etag') || '';
	const now = Math.floor(Date.now() / 1000);
	const 用KV = env.KV && 内容长度 > 0 && 内容长度 <= KV缓存最大字节;
	const 用R2 = !!env.R2;

	const 登记D1 = (storage, size) => {
		if (!env.D1) return Promise.resolve();
		return 确保D1表(env.D1)
			.then(() => env.D1.prepare('INSERT OR REPLACE INTO gh_cache (url_key, storage, content_type, etag, size, stored_at, ttl) VALUES (?,?,?,?,?,?,?)')
				.bind(缓存键, storage, contentType || '', etag, size, now, ttl).run())
			.catch(() => {});
	};

	try {
		if (用KV) {
			const bytes = await 上游响应.arrayBuffer();
			await env.KV.put(缓存键, bytes, {
				expirationTtl: ttl,
				metadata: { contentType, etag, size: bytes.byteLength, stored_at: String(now), ttl: String(ttl) },
			});
			ctx.waitUntil(登记D1('KV', bytes.byteLength));
			const 头 = new Headers(响应头);
			头.set('X-Cache', 'MISS-STORE-KV');
			return new Response(bytes, { status: 200, headers: 头 });
		}
		if (用R2 && 上游响应.body) {
			const [客户端流, 缓存流] = 上游响应.body.tee();
			ctx.waitUntil(env.R2.put(缓存键, 缓存流, {
				httpMetadata: { contentType, cacheControl: 'public, max-age=300, s-maxage=7200' },
				customMetadata: { etag, stored_at: String(now), ttl: String(ttl) },
			}).then(() => 登记D1('R2', 内容长度)).catch(() => {}));
			const 头 = new Headers(响应头);
			头.set('X-Cache', 'MISS-STORE-R2');
			return new Response(客户端流, { status: 200, headers: 头 });
		}
	} catch { /* 缓存写入失败不影响主流程 */ }
	return null;
}

const MIT许可文本 = `MIT License

Copyright (c) 2026 Close245

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`;

// ---------- 核心代理 ----------
async function 代理请求(request, 目标URL文本, 本站host, env, ctx) {
	let 目标;
	try {
		目标 = new URL(目标URL文本);
	} catch {
		return 错误页面(400, '链接格式错误', '无法解析目标链接,请检查后重试。', 目标URL文本);
	}
	if (目标.protocol !== 'https:' && 目标.protocol !== 'http:') {
		return 错误页面(400, '不支持的协议', '仅支持 http/https 链接。', 目标URL文本);
	}
	if (!是否白名单域名(目标.hostname)) {
		return 错误页面(403, '目标域名不在白名单', '本站仅代理 GitHub 相关域名(github.com / githubusercontent.com / github.io),不会代理其他网站。', 目标.hostname);
	}

	let method = request.method;
	const 请求头 = new Headers();
	for (const [k, v] of request.headers) {
		if (剥离请求头.has(k.toLowerCase())) continue;
		请求头.set(k, v);
	}
	if (!请求头.has('User-Agent')) 请求头.set('User-Agent', 'Mozilla/5.0 (compatible; GitHub-Accelerator/' + Version + ')');
	if (!请求头.has('Accept')) 请求头.set('Accept', '*/*');

	let body = (method === 'GET' || method === 'HEAD') ? null : request.body;

	// 存储缓存读取:命中则直接返回,完全跳过上游请求(重定向链都不用走)
	const 缓存TTL值 = 获取缓存TTL(env);
	let 缓存键 = null;
	if (method === 'GET' && 缓存TTL值 > 0) {
		缓存键 = await sha256十六进制(目标.href);
		const 缓存命中 = await 读取缓存(env, 缓存键, 缓存TTL值);
		if (缓存命中) return 缓存命中;
	}

	// 手动跟随重定向(逐跳校验白名单,最多 6 跳)
	for (let 跳数 = 0; 跳数 < 6; 跳数++) {
		let 上游响应;
		try {
			上游响应 = await fetch(目标.href, {
				method,
				headers: 请求头,
				body,
				redirect: 'manual',
				...(body ? { duplex: 'half' } : {}),
			});
		} catch (e) {
			return 错误页面(502, '上游请求失败', '连接 GitHub 失败,请稍后重试。', String(e && e.message || e));
		}

		// 重定向处理
		if ([301, 302, 303, 307, 308].includes(上游响应.status)) {
			const location = 上游响应.headers.get('location');
			if (!location) return new Response(上游响应.body, { status: 上游响应.status, headers: 上游响应.headers });
			let 下一跳;
			try {
				下一跳 = new URL(location, 目标);
			} catch {
				return 错误页面(502, '重定向地址无效', 'GitHub 返回了无法解析的重定向地址。', location);
			}
			if (!是否白名单域名(下一跳.hostname)) {
				return 错误页面(403, '重定向目标被拦截', '重定向指向了非 GitHub 域名,已被安全策略拦截。', 下一跳.href);
			}
			// 303 一律转 GET;301/302 时非 GET/HEAD 转 GET(浏览器习惯);307/308 保持原方法
			if (上游响应.status === 303 || ((上游响应.status === 301 || 上游响应.status === 302) && method !== 'GET' && method !== 'HEAD')) {
				method = 'GET';
				body = null;
			}
			目标 = 下一跳;
			continue;
		}

		// 构造响应
		const 响应头 = new Headers();
		for (const [k, v] of 上游响应.headers) {
			if (剥离响应头.has(k.toLowerCase())) continue;
			响应头.set(k, v);
		}
		响应头.set('Access-Control-Allow-Origin', '*');
		响应头.set('X-Content-Type-Options', 'nosniff');
		响应头.set('X-GitHub-Accelerator', Version);

		const contentType = (响应头.get('content-type') || '').toLowerCase();
		const 内容长度 = Number(上游响应.headers.get('content-length') || 0);

		if (是否Git协议(目标, contentType)) {
			// git 克隆/拉取协议:绝对禁止缓存,否则仓库数据会串
			响应头.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
			响应头.set('Pragma', 'no-cache');
			return new Response(上游响应.body, { status: 上游响应.status, statusText: 上游响应.statusText, headers: 响应头 });
		}

		// HTML 页面:重写站内链接,使整个 github.com 浏览体验都走本加速站
		if (上游响应.status === 200 && contentType.includes('text/html') && (!内容长度 || 内容长度 < 5 * 1024 * 1024)) {
			try {
				const 原文 = await 上游响应.text();
				const 重写后 = 重写HTML链接(原文, 目标, 本站host);
				响应头.set('Cache-Control', 'no-store');
				return new Response(重写后, { status: 200, headers: 响应头 });
			} catch {
				// 读取失败则退回流式直传
			}
		}

		if (contentType.includes('text/html')) {
			响应头.set('Cache-Control', 'no-store');
		} else {
			响应头.set('Cache-Control', 'public, max-age=300, s-maxage=7200');
			// 可选存储缓存:GET + 200 + 非 HTML + 非 git 协议时写入 KV/R2
			if (method === 'GET' && 上游响应.status === 200 && 缓存键 && 缓存TTL值 > 0 && 上游响应.body) {
				const 写缓存响应 = await 写入缓存(env, ctx, 缓存键, 上游响应, 响应头, contentType, 缓存TTL值);
				if (写缓存响应) return 写缓存响应;
			}
		}
		return new Response(上游响应.body, { status: 上游响应.status, statusText: 上游响应.statusText, headers: 响应头 });
	}
	return 错误页面(508, '重定向次数过多', '上游重定向超过 6 次,已中止请求。');
}

// 把 GitHub 页面中的绝对链接重写为本站代理链接,实现"浏览也加速"
function 重写HTML链接(html, 当前上游URL, 本站host) {
	// 带协议的绝对链接 -> /https://...
	// 前字符边界(?<![/\w.:-]) 防止把已带 / 前缀或 http(s):// 内部的子串二次破坏;
	// 长域名分支排在 github.com 之前,避免 api.github.com 之类被截断
	html = html.replace(/(?<![/\w.:-])(https?:\/\/)(github\.githubassets\.com|avatars\.githubusercontent\.com|user-images\.githubusercontent\.com|private-user-images\.githubusercontent\.com|camo\.githubusercontent\.com|raw\.githubusercontent\.com|codeload\.github\.com|objects\.githubusercontent\.com|api\.github\.com|gist\.github\.com|gist\.githubusercontent\.com|collector\.github\.com|alive\.github\.com|github\.com)/g,
		(m, scheme, host) => '/' + scheme + host);
	// 协议相对 //github.com -> //本站/https://github.com (排除 http(s):// 中的 ://)
	html = html.replace(/(?<!:)(\/\/)(github\.com|raw\.githubusercontent\.com|codeload\.github\.com|objects\.githubusercontent\.com|api\.github\.com|gist\.github\.com|gist\.githubusercontent\.com|github\.githubassets\.com)(?=\/)/g,
		(m, p1, p2) => '//' + 本站host + '/https://' + p2);
	// 兜底: JS 动态拼接的裸域名字符串(如 var base="github.githubassets.com";+路径)
	// 前不能是 / . : 等(避免误伤 https:// 或已重写的形式),后必须是 / " ' 空格 > 等
	html = html.replace(/(?<![/\w.:-])github\.githubassets\.com(?=[/"'\s>])/g,
		'https://' + 本站host + '/https://github.githubassets.com');
	return html;
}

// ---------- 首页 ----------
function 首页HTML(host, env) {
	const 缓存状态KV = !!env.KV, 缓存状态R2 = !!env.R2, 缓存状态D1 = !!env.D1, 缓存状态TTL = 获取缓存TTL(env);
	const 状态图标 = 开 => (开 ? '✅' : '⬜');
	return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="GitHub 加速链接生成器 - 一键生成高速克隆、下载、浏览链接,基于 Cloudflare Pages 部署">
<title>${站点名称} - GitHub 加速链接生成器</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{background:#0d1117;color:#c9d1d9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;min-height:100vh;display:flex;flex-direction:column}
a{color:#58a6ff;text-decoration:none}
a:hover{text-decoration:underline}
.wrap{max-width:860px;width:100%;margin:0 auto;padding:0 20px}
header{border-bottom:1px solid #21262d;background:#010409;position:sticky;top:0;z-index:10}
.header-inner{display:flex;align-items:center;justify-content:space-between;height:56px}
.logo{font-size:17px;font-weight:700;color:#f0f6fc}
.logo .rocket{margin-right:6px}
.badge{font-size:12px;color:#8b949e;border:1px solid #30363d;border-radius:999px;padding:3px 10px;background:#161b22}
main{flex:1;padding:44px 0 60px}
.hero{text-align:center;margin-bottom:36px}
.hero h1{font-size:34px;color:#f0f6fc;margin-bottom:12px}
.hero h1 .accent{background:linear-gradient(90deg,#58a6ff,#3fb950);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent}
.hero .sub{font-size:15px;color:#8b949e;line-height:1.7;max-width:640px;margin:0 auto}
.input-row{display:flex;gap:10px;max-width:640px;margin:26px auto 14px}
.input-row input{flex:1;background:#0d1117;border:1px solid #30363d;border-radius:10px;padding:13px 16px;color:#f0f6fc;font-size:14px;font-family:ui-monospace,SFMono-Regular,Consolas,'Courier New',monospace;outline:none;transition:border-color .15s}
.input-row input:focus{border-color:#58a6ff;box-shadow:0 0 0 3px rgba(88,166,255,.15)}
.input-row input::placeholder{color:#484f58}
.btn{background:#238636;color:#fff;border:none;border-radius:10px;padding:0 22px;font-size:14px;font-weight:600;cursor:pointer;transition:background .15s;white-space:nowrap}
.btn:hover{background:#2ea043}
.btn:active{background:#196c2e}
.examples{font-size:13px;color:#8b949e}
.examples .eg{background:none;border:1px dashed #30363d;border-radius:6px;color:#58a6ff;padding:4px 10px;font-size:12px;cursor:pointer;margin:0 2px;transition:border-color .15s}
.examples .eg:hover{border-color:#58a6ff}
#results{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:44px}
@media(max-width:700px){#results{grid-template-columns:1fr}}
.card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:16px;display:flex;flex-direction:column;gap:10px}
.card-head{display:flex;align-items:center;gap:8px}
.card-head .ico{font-size:18px}
.card-title{font-size:14px;font-weight:600;color:#f0f6fc}
.card .row{display:flex;gap:8px}
.card .row input{flex:1;min-width:0;background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:9px 10px;color:#58a6ff;font-size:12px;font-family:ui-monospace,SFMono-Regular,Consolas,'Courier New',monospace;outline:none}
.card .row input:focus{border-color:#f0883e}
.copy{background:#21262d;color:#c9d1d9;border:1px solid #30363d;border-radius:8px;padding:0 14px;font-size:12px;font-weight:600;cursor:pointer;transition:all .15s;white-space:nowrap}
.copy:hover{background:#30363d;border-color:#8b949e}
.copy.ok{background:#238636;border-color:#238636;color:#fff}
.hint{font-size:12px;color:#8b949e;line-height:1.5}
.card.err{border-color:#f85149;color:#f85149;font-size:14px}
.card.wide{grid-column:1/-1}
.section{margin-bottom:36px}
.section h2{font-size:20px;color:#f0f6fc;margin-bottom:16px;padding-bottom:10px;border-bottom:1px solid #21262d}
.section h3{font-size:15px;color:#f0f6fc;margin:16px 0 8px}
.section p{font-size:13.5px;color:#8b949e;line-height:1.8}
.section ol,.section ul{padding-left:22px;font-size:13.5px;color:#8b949e;line-height:2}
.section li::marker{color:#58a6ff}
pre{background:#010409;border:1px solid #30363d;border-radius:8px;padding:12px 14px;overflow-x:auto;font-size:12.5px;line-height:1.7;color:#7ee787;font-family:ui-monospace,SFMono-Regular,Consolas,'Courier New',monospace;margin:8px 0}
pre .cm{color:#8b949e}
pre code{font-family:inherit}
.host-ph{color:#f0883e;font-weight:600}
footer{border-top:1px solid #21262d;background:#010409;padding:22px 0;text-align:center;font-size:12.5px;color:#8b949e;line-height:2}
</style>
</head>
<body>
<header><div class="wrap header-inner">
	<div class="logo"><span class="rocket">🚀</span>${站点名称}</div>
	<div class="badge">Cloudflare Pages</div>
</div></header>
<main><div class="wrap">

	<section class="hero">
		<h1>GitHub <span class="accent">加速</span>链接生成器</h1>
		<p class="sub">粘贴任意 GitHub 链接 / 仓库地址,一键生成高速克隆、下载、浏览链接。<br>本站在 Cloudflare 全球边缘网络运行,访问 GitHub 无需任何客户端配置。</p>
		<div class="input-row">
			<input id="gh-url" placeholder="https://github.com/owner/repo 或 owner/repo 或 raw 文件链接" spellcheck="false">
			<button class="btn" id="gen-btn">🚀 生成加速链接</button>
		</div>
		<div class="examples">试试:
			<button class="eg" data-url="octocat/Hello-World">示例仓库</button>
			<button class="eg" data-url="https://raw.githubusercontent.com/octocat/Hello-World/master/README">示例文件</button>
		</div>
	</section>

	<section id="results" hidden></section>

	<section class="section">
		<h2>📖 使用说明</h2>
		<p>把下方所有示例中的 <span class="host-ph">HOST</span> 替换为本站域名 <span class="host-ph">${host}</span> 即可,三种方式任选:</p>
		<h3>方式一:本页生成</h3>
		<p>在上方输入框粘贴链接,点击「生成加速链接」,一键复制所需链接。</p>
		<h3>方式二:链接加前缀</h3>
		<pre><code>原链接: <span class="cm">https://github.com/owner/repo</span>
加速:  <span class="cm">https://</span><span class="host-ph">${host}</span><span class="cm">/https://github.com/owner/repo</span></code></pre>
		<h3>方式三:git clone 命令</h3>
		<pre><code>git clone <span class="cm">https://</span><span class="host-ph">${host}</span><span class="cm">/owner/repo.git</span></code></pre>
		<p>支持:仓库浏览、git clone / pull 智能协议、ZIP 源码包、Raw 文件、Release 附件下载。</p>
	</section>

	<section class="section">
		<h2>🚀 部署到 Cloudflare Pages(无需任何服务器)</h2>
		<h3>方式一:控制台上传(最简单)</h3>
		<ol>
			<li>登录 <a href="https://dash.cloudflare.com" target="_blank" rel="noopener">Cloudflare 控制台</a> → Workers 和 Pages → 创建 → Pages → 上传资产</li>
			<li>创建项目后,把本项目文件夹(含 <code>_worker.js</code>)拖入上传区</li>
			<li>部署完成后,在项目「自定义域」中绑定你的域名(pages.dev 域名在国内访问不稳,绑自有域名后加速才生效)</li>
		</ol>
		<h3>方式二:命令行 wrangler</h3>
		<pre><code>npm install -g wrangler
wrangler login
npx wrangler pages deploy . --project-name gh-accelerator</code></pre>
	</section>

	<section class="section">
		<h2>⚡ 存储缓存加速(可选)</h2>
		<p>默认已启用 CDN 边缘缓存(热门文件 2 小时内由边缘节点直接返回)。进一步绑定 Cloudflare 存储后,大文件/安装包可持久缓存,重复下载不再回源 GitHub:</p>
		<ul>
			<li><b>KV 命名空间</b>(绑定名 <code>KV</code>):缓存 ≤10MB 的小文件(raw/脚本/订阅)</li>
			<li><b>R2 存储桶</b>(绑定名 <code>R2</code>):缓存任意大小文件(zip/安装包)</li>
			<li><b>D1 数据库</b>(绑定名 <code>D1</code>):缓存索引表,命中判断更快(可选,会自动建表)</li>
			<li><b>环境变量 <code>CACHE_TTL</code></b>:缓存时长(秒),默认 3600,填 0 关闭存储缓存</li>
		</ul>
		<p>绑定位置:Pages 项目 → 设置 → Functions → KV 命名空间绑定 / R2 存储桶绑定 / D1 数据库绑定 / 环境变量。首次使用需先在控制台创建对应资源(免费额度足够个人使用)。</p>
		<p>当前状态: ${状态图标(缓存状态KV)} KV&nbsp; ${状态图标(缓存状态R2)} R2&nbsp; ${状态图标(缓存状态D1)} D1&nbsp; · CACHE_TTL ${缓存状态TTL} 秒</p>
	</section>

	<section class="section">
		<h2>🛡️ 安全说明</h2>
		<ul>
			<li>仅代理 GitHub 官方域名(github.com / githubusercontent.com / github.io),拒绝一切其他目标,不会被滥用为开放代理</li>
			<li>剥离 Cookie / Authorization 等敏感头,纯只读加速;仅在绑定存储后缓存公开文件的副本,与上游内容一致且自动过期</li>
			<li>git 协议响应强制 no-store,杜绝仓库数据串扰</li>
		</ul>
	</section>

</div></main>
<footer><div class="wrap">
	🚀 ${站点名称} · 开源许可 <a href="/LICENSE" target="_blank" rel="noopener">MIT</a><br>
	Powered by Cloudflare Pages · v${Version}
</div></footer>

<script>
(function(){
	var $ = function(id){ return document.getElementById(id); };
	var input = $('gh-url'), results = $('results');

	function parse(s){
		s = (s || '').trim();
		if(!s) return null;
		s = s.replace(/^git\\s+clone\\s+/i, '');
		var ssh = s.match(/^git@github\\.com:([\\w.-]+)\\/([\\w.-]+?)(?:\\.git)?$/);
		if(ssh) return { type:'repo', owner:ssh[1], repo:ssh[2] };
		var m = s.match(/^https?:\\/\\/raw\\.githubusercontent\\.com\\/([\\w.-]+)\\/([\\w.-]+)\\/([^#?]+)$/);
		if(m){
			var parts = m[3].split('/');
			return { type:'raw', owner:m[1], repo:m[2], branch:parts.shift(), file:parts.join('/') };
		}
		m = s.match(/^https?:\\/\\/github\\.com\\/([\\w.-]+)\\/([\\w.-]+)(?:\\.git)?(\\/[^#?]*)?$/);
		if(m){
			var owner = m[1], repo = m[2], rest = m[3] || '';
			if(/^\\/blob\\//.test(rest)){
				var r2 = rest.slice(6), i = r2.indexOf('/');
				return { type:'raw', owner:owner, repo:repo, branch:r2.slice(0,i), file:r2.slice(i+1) };
			}
			if(/^\\/raw\\//.test(rest)){
				var r3 = rest.slice(5), j = r3.indexOf('/');
				return { type:'raw', owner:owner, repo:repo, branch:r3.slice(0,j), file:r3.slice(j+1) };
			}
			var rel = rest.match(/^\\/releases\\/download\\/([^/]+)\\/([^#?]+)$/);
			if(rel) return { type:'release', owner:owner, repo:repo, tag:rel[1], file:rel[2] };
			var arc = rest.match(/^\\/archive\\/(?:refs\\/heads\\/)?([^/]+)(?:\\/.*)?\\.zip$/);
			if(arc) return { type:'repo', owner:owner, repo:repo, branch:arc[1] };
			return { type:'repo', owner:owner, repo:repo, path:rest };
		}
		m = s.match(/^([\\w.-]+)\\/([\\w.-]+)$/);
		if(m) return { type:'repo', owner:m[1], repo:m[2] };
		return null;
	}

	function esc(s){
		return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
	}

	function build(p){
		var host = location.host;
		var owner = esc(p.owner), repo = esc(p.repo);
		var branch = esc(p.branch || 'main');
		var links = [];
		links.push({ icon:'🌐', title:'网页浏览(加速访问仓库页面)', value:'https://' + host + '/' + owner + '/' + repo + (p.path ? esc(p.path) : ''), hint:'仓库主页、代码、Issue 等页面均可通过本站浏览' });
		links.push({ icon:'📦', title:'git clone(命令行加速克隆)', value:'git clone https://' + host + '/' + owner + '/' + repo + '.git', hint:'将命令粘贴到终端执行,支持 clone / pull / fetch' });
		links.push({ icon:'🗜️', title:'下载 ZIP 源码包', value:'https://' + host + '/' + owner + '/' + repo + '/archive/refs/heads/' + branch + '.zip', hint:'链接中的 ' + branch + ' 可替换为任意分支名' });
		if(p.type === 'raw' && p.file){
			links.push({ icon:'📄', title:'Raw 文件加速下载', value:'https://' + host + '/' + owner + '/' + repo + '/raw/' + branch + '/' + esc(p.file), hint:'适合下载脚本、配置文件、订阅链接' });
		} else {
			links.push({ icon:'📄', title:'Raw 文件加速下载', value:'https://' + host + '/' + owner + '/' + repo + '/raw/' + branch + '/', hint:'在末尾追加文件路径即可,例如 /raw/main/README.md' });
		}
		if(p.type === 'release' && p.tag && p.file){
			links.push({ icon:'📥', title:'Release 附件下载', value:'https://' + host + '/' + owner + '/' + repo + '/releases/download/' + esc(p.tag) + '/' + esc(p.file), hint:'二进制安装包、压缩包高速下载' });
		} else {
			links.push({ icon:'📥', title:'Release 附件下载', value:'https://' + host + '/' + owner + '/' + repo + '/releases/download/', hint:'在末尾追加 标签/文件名,例如 v1.0/app.zip' });
		}
		links.push({ icon:'🔗', title:'任意 GitHub 链接加前缀', value:'https://' + host + '/https://github.com/' + owner + '/' + repo, hint:'把任意 github.com 链接直接拼接在本站域名之后即可' });
		return links;
	}

	function render(links){
		var html = '';
		for(var k = 0; k < links.length; k++){
			var L = links[k];
			html += '<div class="card">'
				+ '<div class="card-head"><span class="ico">' + L.icon + '</span><span class="card-title">' + L.title + '</span></div>'
				+ '<div class="row"><input readonly spellcheck="false" value="' + L.value.replace(/"/g,'&quot;') + '" onclick="this.select()">'
				+ '<button class="copy" data-v="' + L.value.replace(/"/g,'&quot;') + '">复制</button></div>'
				+ '<div class="hint">' + L.hint + '</div></div>';
		}
		results.innerHTML = html;
		results.hidden = false;
	}

	function run(){
		var p = parse(input.value);
		if(!p){
			results.innerHTML = '<div class="card wide err">⚠️ 无法识别该链接。请输入 github.com 仓库链接、raw 文件链接、Release 下载链接,或 owner/repo 格式。</div>';
			results.hidden = false;
			return;
		}
		render(build(p));
	}

	function legacyCopy(v, t){
		var ta = document.createElement('textarea');
		ta.value = v;
		ta.style.position = 'fixed';
		ta.style.opacity = '0';
		document.body.appendChild(ta);
		ta.select();
		try{ document.execCommand('copy'); flash(t); }catch(e){}
		document.body.removeChild(ta);
	}

	function flash(t){
		var o = t.textContent;
		t.textContent = '✅ 已复制';
		t.classList.add('ok');
		setTimeout(function(){ t.textContent = o; t.classList.remove('ok'); }, 1500);
	}

	$('gen-btn').addEventListener('click', run);
	input.addEventListener('keydown', function(e){ if(e.key === 'Enter') run(); });
	input.addEventListener('paste', function(){ setTimeout(run, 50); });

	document.addEventListener('click', function(e){
		var t = e.target;
		if(t && t.classList && t.classList.contains('copy')){
			var v = t.getAttribute('data-v');
			if(navigator.clipboard && navigator.clipboard.writeText){
				navigator.clipboard.writeText(v).then(function(){ flash(t); }, function(){ legacyCopy(v, t); });
			} else {
				legacyCopy(v, t);
			}
		}
		if(t && t.classList && t.classList.contains('eg')){
			input.value = t.getAttribute('data-url');
			run();
		}
	});
})();
</script>
</body>
</html>`;
}

// ---------- 主入口 ----------
export default {
	async fetch(request, env, ctx) {
		const url = new URL(request.url);

		// http -> https
		if (url.protocol === 'http:') {
			return Response.redirect('https://' + url.host + url.pathname + url.search, 301);
		}

		// 预检请求(CORS)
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

		// 保留路由
		const pathname = url.pathname;
		if (pathname === '/' || pathname === '/index.html') {
			return new Response(首页HTML(url.host, env), {
				status: 200,
				headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store' },
			});
		}
		if (pathname === '/favicon.ico') {
			const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y=".9em" font-size="90">🚀</text></svg>';
			return new Response(svg, { status: 200, headers: { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=86400' } });
		}
		if (pathname === '/robots.txt') {
			return new Response('User-agent: *\nAllow: /\n', { status: 200, headers: { 'Content-Type': 'text/plain;charset=utf-8', 'Cache-Control': 'public, max-age=86400' } });
		}
		if (pathname === '/LICENSE') {
			return new Response(MIT许可文本, { status: 200, headers: { 'Content-Type': 'text/plain;charset=utf-8', 'Cache-Control': 'public, max-age=86400' } });
		}
		if (pathname === '/ok') {
			return new Response('ok', { status: 200, headers: { 'Content-Type': 'text/plain;charset=utf-8', 'Cache-Control': 'no-store' } });
		}
		if (pathname === '/version') {
			return new Response(JSON.stringify({ name: 站点名称, version: Version, platform: 'Cloudflare Pages', license: 'MIT' }), {
				status: 200,
				headers: { 'Content-Type': 'application/json;charset=utf-8', 'Cache-Control': 'no-store' },
			});
		}

		// 代理路由: /owner/repo | /github.com/... | /https://github.com/...
		if (!['GET', 'HEAD', 'POST'].includes(request.method)) {
			return 错误页面(405, '请求方法不受支持', '加速站仅支持 GET / HEAD / POST 请求。');
		}

		let 目标URL文本 = pathname.slice(1) + url.search;
		// 解码(兼容单/双重 URL 编码)
		for (let i = 0; i < 2; i++) {
			try {
				const 解码后 = decodeURIComponent(目标URL文本);
				if (解码后 === 目标URL文本) break;
				目标URL文本 = 解码后;
			} catch { break; }
		}

		let 目标;
		if (/^https?:\/\//i.test(目标URL文本)) {
			目标 = 目标URL文本;
		} else if (/^(www\.)?github\.com\//i.test(目标URL文本)) {
			目标 = 'https://' + 目标URL文本;
		} else if (/^(raw|gist|codeload|objects|api|avatars)\./i.test(目标URL文本)) {
			目标 = 'https://' + 目标URL文本;
		} else {
			目标 = 'https://github.com/' + 目标URL文本;
		}

		return await 代理请求(request, 目标, url.host, env, ctx);
	},
};

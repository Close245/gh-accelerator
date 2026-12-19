# 🚀 GitHub 加速站 (GitHub Accelerator)

[![Stars](https://img.shields.io/github/stars/YOUR_NAME/gh-accelerator?style=flat-square&logo=github)](https://github.com/Close245/gh-accelerator/stargazers)
[![Forks](https://img.shields.io/github/forks/YOUR_NAME/gh-accelerator?style=flat-square&logo=github)](https://github.com/Close245/gh-accelerator/network/members)
[![License](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](./LICENSE)


---

## 📖 项目简介

**GitHub 加速站** 是一个部署在 **Cloudflare Pages** 边缘网络上的 GitHub 加速链接生成器与反向加速代理。零服务器、零依赖、**单文件**（`_worker.js`），利用 Cloudflare 全球边缘网络为 GitHub 的下载、克隆、浏览提速，无需任何客户端配置。

- 🖥️ **Demo 演示站点**：[https://git.summersun.top](https://git.summersun.top)

### ✨ 核心特性

- 🖥️ **链接生成器**：粘贴任意 GitHub 链接（仓库 / raw 文件 / Release / git 命令），一键生成加速链接并复制
- 📦 **git clone 加速**：支持完整 git 智能协议（clone / pull / fetch）
- 🗜️ **文件下载加速**：ZIP 源码包、Raw 文件、Release 附件高速下载
- 🌐 **网页浏览加速**：仓库页面、代码、Issue 均可经本站浏览（自动重写页内链接，CSS/JS/头像全走加速通道）
- ⚡ **三层缓存**：CDN 边缘缓存（默认）+ KV / R2 持久缓存 + D1 缓存索引（全部可选）
- 🚦 **IP 记录与限流**：基于 `CF-Connecting-IP` 记录请求并默认限制单 IP 每分钟 20 次请求，支持白名单与封禁
- 🛠️ **隐藏后台管理**：通过 `/admin` 访问，支持实时查看 IP 记录、动态调整限流阈值、自定义删除 KV / R2 / D1 缓存
- 🛡️ **安全白名单**：仅代理 GitHub 官方域名，剥离敏感请求头，杜绝开放代理滥用

---

## 💡 快速部署

>[!TIP]
> 📖 **零门槛**：无需服务器、无需构建、无需环境变量，单文件上传即用。

### ⚙️ Pages 控制台部署（最简单）

<details>
<summary><code><strong>「 Pages 控制台部署文字教程 」</strong></code></summary>

1. 登录 [Cloudflare 控制台](https://dash.cloudflare.com)：
   - 在 `Workers 和 Pages` 中点击 `创建`，选择 `Pages` → `上传资产`。
   - 创建项目后，将本项目文件夹（含 `_worker.js`）拖入上传区，点击 `部署`。

2. 绑定自定义域（强烈建议）：
   - 在 Pages 项目的 `自定义域`选项卡，点击 `设置自定义域`。
   - 填入你已转入 Cloudflare 的次级域名（如 `git.yourdomain.com`），按提示完成 DNS 记录并 `激活域`。
   - `pages.dev` 域名在国内访问不稳定，绑定自有域名后加速才真正生效。

3. 访问首页：
   - 打开 `https://git.yourdomain.com/`，看到「🚀 GitHub 加速链接生成器」即部署成功。

</details>

### ⚙️ 命令行部署（wrangler）

<details>
<summary><code><strong>「 wrangler 部署文字教程 」</strong></code></summary>

```bash
npm install -g wrangler
wrangler login
npx wrangler pages deploy . --project-name gh-accelerator
```

</details>

---

## 🔑 环境变量与绑定说明

全部**可选**，不配置也能正常使用。配置后可开启持久缓存加速：

| 名称 | 类型 | 必填 | 示例 | 详细备注 |
| :--- | :--- | :---: | :--- | :--- |
| **KV** | KV 命名空间绑定 | ❌ | 命名空间 `gh-cache` | 缓存 ≤10MB 的小文件（raw / 脚本 / 订阅），未绑定 D1 时也用于持久化 IP 记录 |
| **R2** | R2 存储桶绑定 | ❌ | 存储桶 `gh-cache` | 缓存任意大小文件（zip / 安装包 / 大文件） |
| **D1** | D1 数据库绑定 | ❌ | 数据库 `gh-cache` | 缓存索引表、IP 访问与限流记录、后台配置（自动建表） |
| **CACHE_TTL** | 环境变量 | ❌ | `3600` | 存储缓存时长（秒），默认 `3600`，填 `0` 关闭存储缓存 |
| **ADMIN_PASSWORD** | 环境变量（建议加密） | ❌ | `your-strong-password` | 后台管理 `/admin` 登录密码（未配置时后台不可访问，亦兼容 `ADMIN_TOKEN`） |
| **RATE_LIMIT** | 环境变量 | ❌ | `20` | 单 IP 每分钟最大代理请求数，默认 `20`，填 `0` 关闭限流（可在后台动态调整） |
| **GD_CLIENT_ID** | 环境变量 | ❌ | `xxx.apps.googleusercontent.com` | Google Drive OAuth2 Client ID（支持个人免费盘与 Google One Pro） |
| **GD_CLIENT_SECRET** | 环境变量（建议加密） | ❌ | `GOCSPX-xxx` | Google Drive OAuth2 Client Secret |
| **GD_REFRESH_TOKEN** | 环境变量（建议加密） | ❌ | `1//04xxx` | Google Drive OAuth2 Refresh Token（建议 scope 为 `https://www.googleapis.com/auth/drive.file`） |
| **GD_FOLDER_ID** | 环境变量 | ❌ | `1AbCdEfGh...` | 指定 Google Drive 缓存文件夹 ID（URL 中 `/folders/` 后面的部分，可选但强烈建议） |
| **GD_MAX_MB** | 环境变量 | ❌ | `100` | 单文件写入 Google Drive 的大小上限（MB），默认 `100`，填 `0` 不限 |

> [!NOTE]
> **Google Drive 安全隔离**：Worker 上传的所有缓存文件均带有 `appProperties.gh_acc = '1'` 标记，后台列表、过期清理与一键清空**只会**操作本加速站创建的缓存文件，绝不会触碰你 Google One Pro 云盘中的任何个人文件。

### ☁️ Google One Pro / Google Drive 绑定简明步骤

<details>
<summary><code><strong>「 获取 Google Drive OAuth2 Refresh Token 教程 」</strong></code></summary>

1. 打开 [Google Cloud Console](https://console.cloud.google.com/)，新建项目并在 **API 和服务 → 库** 中启用 **Google Drive API**。
2. 在 **OAuth 同意屏幕** 选择 `外部`（External），测试用户添加你自己的 Google 账号邮箱；如需长期不失效，可将发布状态切为 `生产中`。
3. 在 **凭据 → 创建凭据 → OAuth 客户端 ID**，类型选 **Web 应用**，已获授权的重定向 URI 填入：`https://developers.google.com/oauthplayground`。记下 `Client ID` 和 `Client Secret`。
4. 打开 [OAuth 2.0 Playground](https://developers.google.com/oauthplayground/)：
   - 点击右上角齿轮 ⚙️ → 勾选 **Use your own OAuth credentials** → 填入刚才的 `Client ID` 和 `Client Secret`。
   - 左侧选中 `Drive API v3` → `https://www.googleapis.com/auth/drive.file` → 点击 **Authorize APIs** 并登录你的 Google One Pro 账号授权。
   - 点击 **Exchange authorization code for tokens**，复制得到的 `Refresh token`。
5. 在 Google Drive 新建一个专用目录（如 `gh-cache`），打开该目录，复制浏览器地址栏 `/folders/` 后的 ID 作为 `GD_FOLDER_ID`。
6. 将 `GD_CLIENT_ID`、`GD_CLIENT_SECRET`、`GD_REFRESH_TOKEN`、`GD_FOLDER_ID` 填入 Cloudflare Pages 环境变量后重新部署，在 `/admin` 侧边栏看到 `GD` 亮绿即生效。

</details>

绑定位置：Pages 项目 → `设置` → `Functions` → KV 命名空间绑定 / R2 存储桶绑定 / D1 数据库绑定 / 环境变量。

---

## 📖 使用说明

把示例中的 `HOST` 替换为你的站点域名，三种方式任选：

### 方式一：网页生成（推荐）

访问 `https://HOST/`，粘贴链接（支持 `owner/repo`、`https://github.com/owner/repo`、raw 文件链接、Release 下载链接、`git clone` 命令、`git@` SSH 地址），一键复制加速链接。

### 方式二：链接加前缀

```url
原链接: https://github.com/owner/repo
加速:   https://HOST/https://github.com/owner/repo
```

任意 `github.com` 链接直接拼接在站点域名之后即可，也支持简写：

```url
https://HOST/owner/repo
https://HOST/github.com/owner/repo
https://HOST/raw.githubusercontent.com/owner/repo/main/file
```

### 方式三：git clone 命令

```bash
git clone https://HOST/owner/repo.git
```

支持 clone / pull / fetch 全套智能协议。

---

## 🛡️ 安全说明

- **上游白名单**：仅代理 `github.com`、`githubusercontent.com`、`github.io` 等 GitHub 官方域名，其余目标一律 403
- **重定向逐跳校验**：手动跟随重定向并逐跳检查白名单，防止跳转逃逸为开放代理
- **敏感头剥离**：移除 Cookie / Authorization / X-Forwarded-For 等请求头与 Set-Cookie 响应头，纯只读加速
- **git 协议禁缓存**：`git-upload-pack` 等响应强制 `no-store`，杜绝仓库数据串扰
- **CSP 剥离**：代理页面自动移除原站 CSP 并重写页内资源链接，保证浏览渲染正常

---

## 📄 开源许可

本项目使用 [MIT License](./LICENSE) 开源，欢迎 Star、Fork、PR。

---

## ⚠️ 免责声明

1. 本项目仅供**学习交流与个人使用**，旨在解决访问 GitHub 的网络不畅问题。
2. 使用者必须严格遵守所在地区的法律法规，仅加速**公开资源**的访问。
3. 本项目不会也无法访问你的登录凭证；请勿通过本项目传输任何敏感信息。
4. 作者对任何滥用本项目代码导致的行为或后果均不承担任何责任。

---

**如果您觉得项目对您有帮助，请给一个 Star 🌟，这是对我最大的鼓励！**

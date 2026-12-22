# dsh-auth

面向 DeepSeek Harness（DSH `0.3.0+`）的极简**单密码远程访问保护插件**。

当你通过 `wstunnel`、`frp` 等反向代理把本机 `3080` 暴露到 VPS（如 `http://<remote_ip>:3080`）时，本插件使用 DSH `0.3.0+` 原生扩展点（`connection.authentication`、`webserver/request`、`webserver/upgrade`、`settings.section` 与 `settings.section.icon`）提供开箱即用的远程单密码登录保护。

## 特性

- **单密码登录（无需用户名）**：远程访问仅需输入一个固定密码；默认**不设置密码**，未设密前拒绝所有远程访问（fail-closed）。
- **本机免弹窗**：`localhost` / `127.0.0.1` / `[::1]`（且无非回环 `X-Forwarded-Host`）直接走 DSH 原生本地认证，不会弹出本插件密码页。
- **跨重启持久登录**：密码哈希（`scrypt`）、版本 epoch 与签名密钥原子保存在 `$DSH_HOME/dsh-auth/state.json`（权限 `0600`），完全不依赖 DSH 每次启动生成的 `?token=...`，重启 DSH 后远程登录 Cookie 继续有效（默认 7 天；密码本身永久有效）。
- **纯 WebUI 配置（无需改 `cordis.patch.yml`）**：在 DSH WebUI「设置 → 远程访问」（或「插件 → dsh-auth」）即可增删允许的远程访问地址（`IP:端口` 或域名）以及设置/修改/清除密码、下线全部远程会话，保存后立即生效、无需重启或独立 CLI。
- **零外部存储依赖**：利用 DSH `0.3.0+` 原生 `webserver/authorize` 接缝，并热同步 WebUI 白名单到 `connection.trustedHosts`（使 `dsh-market`、`dsh-remote` 等已安装插件无需修改 `cordis.patch.yml` 即可在反代域名下正常工作），不 monkey-patch `webServer` 或 `connection.admit`，不依赖 `@deepseek-ai/dsh-storage-domain`。
- **即时吊销**：修改密码、清除密码或点击「下线全部远程会话」会立即轮换密钥并释放远程 Peer，断开活跃 WebSocket。

## 界面预览

### WebUI 远程访问设置面板

![WebUI 远程访问设置面板](./assets/screenshots/settings-remote-access.png)

### 远程单密码登录页（浅色）

![远程单密码登录页（浅色）](./assets/screenshots/login-page.png)

### 远程单密码登录页（深色）

![远程单密码登录页（深色）](./assets/screenshots/login-page-dark.png)

## 安装

### 方式一：通过 dsh-market 一键安装与更新

收录进 [dsh-market](https://github.com/dsh-market/dsh-market)（目录：[awesome-dsh-plugin](https://github.com/awesome-dsh-plugin/awesome-dsh-plugin)）后，在 DSH 插件市场搜索 `GreyRaphael/dsh-auth` 即可一键安装；后续发版时市场会自动检测新版本并支持点击更新。

### 方式二：安装 GitHub Release 预构建包（推荐）

免本地构建，直接使用最新 Release 的固定名 `.tgz` 安装（安装后同样支持在 `dsh-market` 中检测并点击更新）：

```sh
dsh plugin --profile web add https://github.com/GreyRaphael/dsh-auth/releases/latest/download/dsh-auth.tgz
```

### 方式三：从源码构建安装

```sh
git clone https://github.com/GreyRaphael/dsh-auth.git
cd dsh-auth
pnpm install && pnpm run build
dsh plugin --profile web add .
```

## 反代与使用步骤

使用 `wstunnel` 或 `frp` 将 VPS 的端口转发到本机 `127.0.0.1:3080`（或你的监听端口）：

- `wstunnel` 示例：`-R tcp://0.0.0.0:3080:127.0.0.1:3080`
- `frp` 示例：在 `frpc.toml` 中配置 `localIP = "127.0.0.1"`、`localPort = 3080`、`remotePort = 3080`
- Caddy HTTPS 示例：直接 `reverse_proxy 127.0.0.1:3080`（不要改写 `Host` 头）
- Nginx HTTPS 示例（特别是使用 `:8443` 等非标准端口时）：务必设置 `proxy_set_header Host $http_host;`（**不要用 `$host`**，否则会丢掉 `:8443` 端口导致浏览器 `Origin` 校验返回 `403`）、`proxy_set_header X-Forwarded-Proto $scheme;`，以及 WebSocket 所需的 `proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";`

然后只需在 WebUI 完成配置，**无需手动编辑 `cordis.patch.yml`**：

1. 重启 `dsh web`（仅首次安装插件时需要）。
2. 在**本机**打开 `http://127.0.0.1:3080` 进入 DSH WebUI。
3. 打开「设置 → 远程访问」：
   - 在「允许的远程访问地址」中添加你的 VPS 地址或域名（如 `203.0.113.10:3080` 或 `dsh.example.com`），保存后**立即生效**。
   - 设置远程密码（默认至少 **8 位**，须同时包含大写字母、小写字母和数字）。
4. 从远程浏览器打开 `http://<remote_ip>:3080`（或 `https://dsh.example.com`），输入密码即可登录。

> 注：插件仍完全兼容你在 `cordis.patch.yml` 或 `--trusted-host` 中声明的地址。

## 可选配置

在 `~/.dsh/profiles/web/cordis.patch.yml` 中按 `id: dsh-auth` 覆盖（无需重复写 `insert`）：

```yaml
- id: dsh-auth
  name: dsh-auth
  config:
    minPasswordLength: 8
    sessionTtlDays: 7
    cookieSecure: auto
```

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `minPasswordLength` | `8` | 最小密码长度（下限 `8`，上限 `128`），同时强制包含大小写字母和数字 |
| `sessionTtlDays` | `7` | 远程登录态 Cookie 保持时长（天，范围 `1`～`30`；更高安全性场景可调至 `1`） |
| `cookieName` | `dsh_auth` | 会话 Cookie 名称 |
| `cookieSecure` | `auto` | `auto`（HTTPS 或 `X-Forwarded-Proto: https` 时启用 `Secure`）、`always` 或 `never` |
| `rateLimitMaxFailures` | `5` | 窗口期内连续失败多少次触发临时锁定 |
| `rateLimitWindowSeconds` | `60` | 限速滑动窗口与锁定时间（秒） |
| `stateFile` | `""` | 自定义状态文件路径（留空使用 `$DSH_HOME/dsh-auth/state.json`） |

## 安全说明

- **本机防绕过**：本插件在 `localhost` 上仅选择不拦截，仍保留 DSH 原生认证；因此即使在 TCP 转发模式下公网客户端伪造 `Host: 127.0.0.1:3080`，也无法绕过鉴权。
- **权限边界**：首次设置密码与清除密码仅允许本机执行；远程修改密码必须先验证当前密码。
- **明文 HTTP 提示**：通过 `http://<remote_ip>:3080` 直接访问时，密码与 Cookie 在公网上为明文传输，仅能防止未授权访问，无法防止中间链路窃听；建议有域名后在 VPS 前面套 HTTPS 反向代理（`cookieSecure: auto` 会自动启用 `Secure`）。

## 开发与测试

```sh
pnpm run typecheck
pnpm run build
pnpm run test
```

## 许可证

[MIT](./LICENSE)

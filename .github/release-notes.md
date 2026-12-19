## [0.2.0]

## 主要特性

- **单密码远程访问门禁**：基于 DSH `0.3.0+` 原生 `connection.authentication`、`webserver/request` 与 `webserver/upgrade` 扩展点实现单密码登录（无需用户名）；默认不设密码，未设密前拒绝全部远程访问（fail-closed）。
- **本机免弹窗直通**：`localhost` / `127.0.0.1` / `[::1]`（且无非回环 `X-Forwarded-Host`）直接走 DSH 原生本地认证，不影响本机使用，也不会绕过公网鉴权。
- **WebUI 热配置密码与远程访问白名单**：在「设置 → 远程访问」即可增删允许的远程访问地址（`IP:端口` 或域名）、设置/修改/清除密码以及一键下线全部远程会话，保存后立即生效，无需手动修改 `cordis.patch.yml` 或重启。
- **7 天跨重启持久会话与即时吊销**：密码哈希（`scrypt`）与 HMAC-SHA256 签名密钥原子保存在 `$DSH_HOME/dsh-auth/state.json`（权限 `0600`），重启 DSH 不受 `?token=...` 变化影响；改密、清密或主动吊销会立即轮换密钥并断开活跃远程 WebSocket。
- **防爆破限速与 HTTPS 反代适配**：默认 60 秒窗口内连续失败 5 次触发临时锁定；登录页使用 `same-origin` Referrer 策略避免表单提交 `403`；`cookieSecure: auto` 自动适配 `X-Forwarded-Proto: https` 等 HTTPS 反向代理。
- **自动化 CI 与发布**：新增 GitHub Actions 双平台（Linux / Windows）类型检查、测试、构建与 tarball 内容校验工作流，以及自动生成中文 Release 并附带 `.tgz` 产物的发布工作流。

## 安装方式

### 方式一：从 Release 安装

下载本页附件 `dsh-auth-0.2.0.tgz`，执行：

```sh
dsh plugin --profile web add ./dsh-auth-0.2.0.tgz
```

### 方式二：本地源码构建安装

```sh
pnpm install && pnpm run build
dsh plugin --profile web add /path/to/dsh-auth
```

## 验证结果

- `pnpm run typecheck` 通过
- `pnpm run build` 通过
- `vitest` **3 个测试文件、17 项测试全部通过**
- DSH `0.3` 实机联调与 CI tarball 打包校验通过

# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.3] - 2026-12-22

### Fixed

- **修复反代域名下其他已安装插件返回 403 的问题**：当仅在 WebUI「设置 → 远程访问」配置允许的远程访问地址（未在 `cordis.patch.yml` / `--trusted-host` 中重复声明）时，插件现会在已设密状态下热同步白名单至 DSH 的 `connection.trustedHosts` 数组，使调用 `connection.admit()` 或校验 `connection.trustedHosts` 的兄弟插件（如 `dsh-market`、`dsh-remote` 等）无需重启即可在反代域名下正常工作；清除密码或卸载插件时自动还原原白名单，不 monkey-patch `connection.admit`。

### Security & Compatibility

- **前置远程请求与 WebSocket 门禁**：为 `webserver/request` 与 `webserver/upgrade` 监听器启用 `prepend: true`，确保远程未认证请求先于宿主默认加载的 `authentication-token`（`/?token=`）与 `remote-connection` 监听器被拦截，并补充已取消信号 / 已销毁 Socket 的拒绝判定与大小写不敏感请求头读取兜底。
- **精简类型声明与补充反代说明**：移除发布产物 `lib/index.d.ts` 中多余的宿主 Cordis 模块扩展声明，并在 `README.md` 补充 Nginx 非标准端口反代配置注意事项（`Host $http_host`）。

## [0.2.2] - 2026-12-19

### Changed

- **统一示例 IP 占位符**：将 WebUI「允许的远程访问地址」输入框占位符、测试夹具与文档中的示例 IP 统一替换为 RFC 5737 示例地址 `203.0.113.10`（占位符端口统一为 `3080`）。

### Added

- **界面预览截图与 `screenshots.json`**：新增 WebUI 远程访问设置面板及浅色/深色远程单密码登录页 3 张截图、仓库根 `screenshots.json` 声明及 README「界面预览」章节，适配 `dsh-market` 详情页展示。

## [0.2.1] - 2026-12-19

### Changed

- **附加固定文件名 `dsh-auth.tgz` 发布资产**：Release 工作流在保留 `dsh-auth-<version>.tgz` 的同时额外上传无版本号的 `dsh-auth.tgz`，使 `dsh-market` / `awesome-dsh-plugin` 可通过 `releases/latest/download/dsh-auth.tgz` 提供免构建一键安装与自动版本检测更新，避免与 npm 上已有的同名包冲突。
- **更新安装说明**：`README.md` 补充 `dsh-market` 插件市场与 GitHub Release 预构建包一键安装方式，并移除源码安装命令中的本机绝对路径。

## [0.2.0] - 2026-12-19

### Added

- **单密码远程访问保护（DSH `0.3.0+`）**：基于 DSH 原生 `connection.authentication`、`webserver/request` 与 `webserver/upgrade` 扩展点实现单密码远程门禁（无需用户名），未设置密码前默认拒绝所有远程访问（fail-closed）。
- **本机回环免密直通**：`localhost`、`127.0.0.1`、`[::1]`（且无非回环 `X-Forwarded-Host`）直接走 DSH 原生本地认证，不会弹出本插件登录页。
- **WebUI「设置 → 远程访问」热配置**：支持在 WebUI 中直接设置、修改、清除远程密码，下线全部远程会话，以及动态增删允许的远程访问地址（`allowedHosts`，支持 `IP:端口` 或域名），保存后立即生效，无需手动修改 `cordis.patch.yml` 或重启。
- **跨重启持久化会话与即时吊销**：密码哈希（`scrypt`）、版本 epoch 与 HMAC-SHA256 签名密钥原子保存在 `$DSH_HOME/dsh-auth/state.json`（权限 `0600`），默认会话有效期 7 天且不受 DSH 启动 `?token=...` 变化影响；改密、清密或主动吊销会立即轮换密钥并踢出活跃远程连接。
- **登录防暴力破解限速**：支持通过配置项 `rateLimitMaxFailures`（默认 `5`）与 `rateLimitWindowSeconds`（默认 `60`）对连续失败请求触发临时锁定。
- **GitHub Actions CI 与中文 Release 工作流**：新增 `ubuntu-latest` / `windows-latest` 双平台类型检查、测试、构建与 tarball 内容校验流水线，以及基于 `v*` 标签自动校验版本与中文发布说明并打包上传 `.tgz` 的 GitHub Release 工作流。

### Security & Compatibility

- **最小权限边界**：首次设置密码与清除密码仅允许本机执行，远程修改密码必须先验证当前密码。
- **反代兼容性**：登录页采用 `same-origin` Referrer 策略，避免浏览器提交表单时发送 `Origin: null` 导致 `403`；`cookieSecure: auto` 自动识别 HTTPS 或 `X-Forwarded-Proto: https` 反代请求并启用 `Secure` Cookie。
- **Windows 测试兼容**：在 `win32` 平台上跳过 POSIX `0o600` 文件模式位断言，保障跨平台 CI 测试稳定通过。

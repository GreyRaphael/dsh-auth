## [0.2.3]

## 主要更新

- **修复反代域名下其他已安装插件无法使用（403）的问题**：已设置远程访问密码时，WebUI 中配置的允许远程访问地址会热同步至 DSH 的 `connection.trustedHosts`，使依赖 `connection.admit()` 或 `connection.trustedHosts` 校验的其他插件（如 `dsh-market`、`dsh-remote` 等）在 HTTPS 反代域名下开箱即用，无需额外修改 `cordis.patch.yml` 或重启；清密或卸载插件时自动还原，不 monkey-patch `connection.admit`。
- **加固远程门禁拦截顺序**：为 `webserver/request` 与 `webserver/upgrade` 启用 `prepend: true`，确保远程未登录访问先于宿主原生 `/?token=` 与升级监听器被拦截，并补充请求取消/断开与大小写不敏感请求头处理。
- **优化产物与文档**：精简 `lib/index.d.ts` 类型导出，在 README 补充 Nginx 非标准端口反代（`proxy_set_header Host $http_host;`）说明。

## 安装方式

```sh
dsh plugin --profile web add https://github.com/GreyRaphael/dsh-auth/releases/latest/download/dsh-auth.tgz
```

也可在 `dsh-market` 中直接点击更新，或从本页附件下载 `dsh-auth-0.2.3.tgz`。

## 验证结果

- `pnpm run typecheck` 通过
- `pnpm run build` 通过
- `vitest` **3 个测试文件、19 项测试全部通过**
- 基于 DSH `0.3.0-rc.4` 真实 `WebServer` / `HostConnectionService` 与 `dsh-market` / `dsh-remote` 实测通过

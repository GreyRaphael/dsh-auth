## [0.2.2]

## 主要更新

- **统一示例 IP 占位符**：将 WebUI「允许的远程访问地址」输入框占位符、测试夹具与文档中的示例 IP 统一替换为 RFC 5737 示例地址 `203.0.113.10`（占位符端口统一为 `3080`）。
- **新增界面预览截图**：补充 WebUI 远程访问设置面板与浅色/深色远程单密码登录页 3 张预览图、仓库根 `screenshots.json` 声明及 README「界面预览」章节，适配 `dsh-market` 详情页展示。

## 安装方式

```sh
dsh plugin --profile web add https://github.com/GreyRaphael/dsh-auth/releases/latest/download/dsh-auth.tgz
```

也可从本页附件下载 `dsh-auth-0.2.2.tgz` 或克隆源码本地构建安装。

## 验证结果

- `pnpm run typecheck` 通过
- `pnpm run build` 通过
- `vitest` **3 个测试文件、17 项测试全部通过**

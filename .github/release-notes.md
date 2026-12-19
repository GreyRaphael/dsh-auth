## [0.2.1]

## 主要更新

- **适配 dsh-market 一键安装与自动更新**：Release 产物在保留 `dsh-auth-0.2.1.tgz` 的同时额外附带固定文件名 `dsh-auth.tgz`，支持通过 `releases/latest/download/dsh-auth.tgz` 免构建安装并在 `dsh-market` 中自动检测后续版本、点击一键更新（不依赖 npm，也不与同名 npm 包冲突）。
- **更新安装说明**：`README.md` 补充 `dsh-market` 与 GitHub Release 预构建包安装命令，并移除源码安装示例中的本机绝对路径。

## 安装方式

```sh
dsh plugin --profile web add https://github.com/GreyRaphael/dsh-auth/releases/latest/download/dsh-auth.tgz
```

也可从本页附件下载 `dsh-auth-0.2.1.tgz` 或克隆源码本地构建安装。

## 验证结果

- `pnpm run typecheck` 通过
- `pnpm run build` 通过
- `vitest` **3 个测试文件、17 项测试全部通过**

/** Locale namespace registered by dsh-auth. */
export const AUTH_NS = 'dshAuth'

/** Simplified Chinese dictionary for the remote access settings panel. */
export const zh = {
  navLabel: '远程访问',
  title: '远程访问密码',
  description: '通过反代（如 wstunnel、frp）从远程地址访问时使用单个固定密码登录；本机 localhost 访问不弹出此密码页。',
  loading: '正在读取远程访问状态…',
  loadError: '读取远程访问状态失败',
  retry: '重试',
  statusConfigured: '已启用',
  statusUnconfigured: '未设置',
  sourceLabel: '当前访问来源',
  sourceLoopback: '本机（localhost）',
  sourceRemote: '远程反代',
  updatedLabel: '最近更新时间',
  ttlLabel: '登录态保持时长',
  ttlDays: '{days} 天（免重复输密码；密码本身永久有效，重启 DSH 也不失效）',
  trustedHostsTitle: '尚未配置 trustedHosts',
  trustedHostsBody: '当前 DSH 未允许非回环地址访问。请在 ~/.dsh/profiles/web/cordis.patch.yml 中加入你的远程访问地址并重启 DSH：',
  copySnippet: '复制配置片段',
  copied: '已复制',
  formTitleSet: '设置远程访问密码',
  formTitleChange: '修改远程访问密码',
  remoteSetupBlocked: '首次设置远程密码必须在本机（localhost）打开 WebUI 完成。',
  currentPassword: '当前密码',
  newPassword: '新密码',
  confirmPassword: '确认新密码',
  passwordRule: '至少 {min} 位，必须同时包含大写字母、小写字母和数字。',
  submitSet: '保存密码',
  submitChange: '更新密码',
  submitting: '提交中…',
  errMismatch: '两次输入的密码不一致。',
  errMinLength: '密码长度至少为 {min} 位。',
  errMaxLength: '密码长度不能超过 128 位。',
  errUppercase: '密码需包含至少一个大写字母。',
  errLowercase: '密码需包含至少一个小写字母。',
  errDigit: '密码需包含至少一个数字。',
  errCurrentRequired: '请输入当前密码。',
  errInvalidCurrent: '当前密码不正确。',
  errLoopbackRequired: '此操作仅允许在本机（localhost）执行。',
  errGeneric: '操作失败，请稍后重试。',
  okSaved: '远程访问密码已保存，旧的远程会话已失效。',
  okRevoked: '已下线全部远程会话。',
  okCleared: '已清除密码，远程访问现已关闭。',
  actionsTitle: '会话与开关',
  revokeSessions: '下线全部远程会话',
  clearPassword: '清除密码并关闭远程访问',
  clearConfirmHint: '确认清除密码？清除后所有远程设备将立即断开且无法访问。',
  confirmClear: '确认清除',
  cancel: '取消',
  logout: '退出当前远程登录',
} as const

/** Locale keys shared by the Chinese and English dictionaries. */
export type AuthLocaleKey = keyof typeof zh

/** English dictionary for the remote access settings panel. */
export const en: Record<AuthLocaleKey, string> = {
  navLabel: 'Remote access',
  title: 'Remote access password',
  description: 'Protect remote reverse-proxy access (such as wstunnel or frp) with one fixed password. Localhost access never shows this password prompt.',
  loading: 'Loading remote access status…',
  loadError: 'Failed to load remote access status',
  retry: 'Retry',
  statusConfigured: 'Enabled',
  statusUnconfigured: 'Not set',
  sourceLabel: 'Current origin',
  sourceLoopback: 'Localhost',
  sourceRemote: 'Remote proxy',
  updatedLabel: 'Last updated',
  ttlLabel: 'Session duration',
  ttlDays: '{days} days (skip re-entering password; the password itself never expires)',
  trustedHostsTitle: 'trustedHosts is not configured',
  trustedHostsBody: 'DSH currently rejects non-loopback hosts. Add your remote host to ~/.dsh/profiles/web/cordis.patch.yml and restart DSH:',
  copySnippet: 'Copy snippet',
  copied: 'Copied',
  formTitleSet: 'Set remote access password',
  formTitleChange: 'Change remote access password',
  remoteSetupBlocked: 'The initial remote password must be set locally from localhost.',
  currentPassword: 'Current password',
  newPassword: 'New password',
  confirmPassword: 'Confirm new password',
  passwordRule: 'At least {min} characters, including uppercase, lowercase, and a digit.',
  submitSet: 'Save password',
  submitChange: 'Update password',
  submitting: 'Saving…',
  errMismatch: 'The two passwords do not match.',
  errMinLength: 'Password must be at least {min} characters.',
  errMaxLength: 'Password must be at most 128 characters.',
  errUppercase: 'Password must include an uppercase letter.',
  errLowercase: 'Password must include a lowercase letter.',
  errDigit: 'Password must include a digit.',
  errCurrentRequired: 'Enter your current password.',
  errInvalidCurrent: 'Current password is incorrect.',
  errLoopbackRequired: 'This action is only allowed from localhost.',
  errGeneric: 'Operation failed. Please try again.',
  okSaved: 'Remote password saved. Previous remote sessions have been revoked.',
  okRevoked: 'All remote sessions have been revoked.',
  okCleared: 'Password cleared. Remote access is now disabled.',
  actionsTitle: 'Sessions and access',
  revokeSessions: 'Sign out all remote sessions',
  clearPassword: 'Clear password and disable remote access',
  clearConfirmHint: 'Clear the remote password? Every remote device will be disconnected immediately.',
  confirmClear: 'Confirm clear',
  cancel: 'Cancel',
  logout: 'Sign out of this remote session',
}

/**
 * Substitute `{name}` placeholders in a localized message template.
 * @param template - Localized message string.
 * @param vars - Placeholder key-value replacements.
 * @returns Interpolated text.
 */
export function formatMessage(template: string, vars: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (_match, key: string) => String(vars[key] ?? ''))
}

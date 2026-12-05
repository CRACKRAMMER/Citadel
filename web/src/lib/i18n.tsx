import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { ApiError } from "./api";

export type LangChoice = "system" | "zh" | "en";
export type ResolvedLang = "zh" | "en";

const STORAGE_KEY = "citadel-lang";

export function detectSystemLang(): ResolvedLang {
  if (typeof navigator === "undefined") {
    return "zh";
  }
  const langs =
    Array.isArray(navigator.languages) && navigator.languages.length > 0
      ? navigator.languages
      : [navigator.language || "zh-CN"];
  for (const raw of langs) {
    const tag = String(raw).toLowerCase();
    if (tag.startsWith("zh")) return "zh";
    if (tag.startsWith("en")) return "en";
  }
  return "en";
}

function readStoredLangChoice(): LangChoice {
  try {
    const val = localStorage.getItem(STORAGE_KEY);
    if (val === "zh" || val === "en") {
      return val;
    }
  } catch {
    // Ignore storage read failures.
  }
  return "system";
}

export function getCurrentResolvedLang(): ResolvedLang {
  const stored = readStoredLangChoice();
  return stored === "system" ? detectSystemLang() : stored;
}

const ZH = {
  // Common & App Shell
  "app.connecting": "正在连接 {brand} 身份中心...",
  "app.title.console": "{brand} · 统一身份与权限中心",
  "app.title.login": "登录 {brand}",
  "app.title.register": "注册 {brand}",
  "app.title.forgot": "重置 {brand} 密码",
  "common.refresh": "刷新",
  "common.cancel": "取消",
  "common.confirm": "确认",
  "common.done": "完成",
  "common.copy": "复制",
  "common.copied": "已复制",
  "common.closeDialog": "关闭弹窗",
  "common.showPassword": "显示密码",
  "common.hidePassword": "隐藏密码",
  "common.unknown": "未知",

  // Preferences dropdowns
  "pref.appearance": "外观",
  "pref.appearanceGroup": "选择外观主题",
  "pref.themeSection": "主题模式",
  "pref.backgroundSection": "背景风格",
  "pref.backgroundGroup": "选择背景风格",
  "pref.bg.defaultBadge": "默认",
  "pref.bg.minimal": "极简纯色",
  "pref.bg.orbital": "星环几何",
  "pref.bg.aurora": "极光光晕",
  "pref.bg.dotgrid": "精密点阵",
  "pref.bg.mesh": "柔和流光",
  "pref.bg.custom": "站点壁纸",
  "pref.theme.system": "跟随系统",
  "pref.theme.light": "浅色",
  "pref.theme.dark": "深色",
  "pref.theme.lightFull": "浅色模式",
  "pref.theme.darkFull": "深色模式",
  "pref.theme.currentLight": "当前浅色",
  "pref.theme.currentDark": "当前深色",
  "pref.language": "语言",
  "pref.languageGroup": "选择界面语言",
  "pref.lang.system": "跟随系统",
  "pref.lang.zh": "简体中文",
  "pref.lang.en": "English",
  "pref.lang.shortZh": "中文",
  "pref.lang.shortEn": "EN",

  // Navigation & Layout
  "nav.mainAria": "主导航",
  "nav.toggleMenu": "切换导航菜单",
  "nav.launcher": "应用入口",
  "nav.security": "安全中心",
  "nav.users": "用户与授权",
  "nav.apps": "应用矩阵",
  "nav.audit": "审计日志",
  "nav.totpOn": "TOTP 已启用",
  "nav.totpOff": "TOTP 未开启",
  "nav.logout": "退出当前会话",
  "nav.loggingOut": "正在退出...",

  // Login Page
  "login.title": "登录 {brand}",
  "login.redirectNotice": "登录后前往",
  "login.emailLabel": "电子邮箱",
  "login.passwordLabel": "登录密码",
  "login.passwordPlaceholder": "输入登录密码",
  "login.forgotPassword": "忘记密码？",
  "login.submit": "登录 {brand}",
  "login.submitting": "正在验证...",
  "login.orPasskey": "或无密码通行密钥",
  "login.passkeyBtn": "使用 Passkey 通行密钥登录",
  "login.passkeyBusy": "正在调用 Passkey...",
  "login.mfaTitle": "二次验证（TOTP / 恢复码）",
  "login.mfaDesc": "请输入验证器应用中的 6 位动态口令，或任意一条一次性恢复码。",
  "login.mfaLabel": "动态验证码或恢复码",
  "login.mfaPlaceholder": "6 位数字或 xxxx-xxxx",
  "login.mfaBack": "返回密码登录",
  "login.mfaConfirm": "确认进入",
  "login.noAccount": "还没有 {brand} 账号？",
  "login.registerLink": "注册 {brand}",
  "login.cookieNotice": "会话 Cookie 仅对 {host} 签发，敏感操作受 CSRF 与审计保护。",
  "login.err.failed": "登录失败，请检查账号或密码",
  "login.err.mfaFailed": "验证码校验失败，请重试",
  "login.err.passkeyEmpty": "未获取到 Passkey 凭据",
  "login.err.passkeyCancelled": "已取消 Passkey 验证",
  "login.err.passkeyFailed": "Passkey 登录失败",

  // Register Page
  "register.title": "注册 {brand}",
  "register.subtitleApp": "完成邮箱验证后将进入 {app}。",
  "register.subtitleDefault": "创建一个统一身份凭证，用于访问已授权的 {brand} 应用。",
  "register.loading": "正在检查注册配置...",
  "register.disabledTitle": "当前未开放自助注册",
  "register.disabledFallback": "管理员暂未开放公开注册，请联系管理员开通账号。",
  "register.backToLogin": "返回登录 {brand}",
  "register.mailerNotice": "当前环境尚未配置发信服务，验证码发送暂不可用。",
  "register.emailLabel": "电子邮箱",
  "register.emailHint": "我们将发送 6 位数字验证码至该邮箱以确认本人所有权。",
  "register.turnstileLabel": "人机安全验证",
  "register.sendCode": "发送邮箱验证码",
  "register.sendingCode": "正在发送验证码...",
  "register.cooldownWait": "请 {sec} 秒后重试",
  "register.codeSentNotice": "验证码已发送至 {email}，请查收邮箱（包含垃圾邮件箱），{minutes} 分钟内有效。",
  "register.changeEmail": "更换邮箱",
  "register.otpLabel": "6 位邮箱验证码",
  "register.otpHint": "请输入收到的 6 位纯数字一次性验证码。",
  "register.nameLabel": "显示名称",
  "register.namePlaceholder": "例如：Alex",
  "register.passwordLabel": "设置登录密码",
  "register.passwordHint": "长度 8 至 128 位字符，支持粘贴密码管理器生成的随机密码。",
  "register.passwordPlaceholder": "不少于 8 位字符",
  "register.submit": "注册 {brand} 并登录",
  "register.submitting": "正在完成注册...",
  "register.resendWait": "如需重发验证码，请等待 {sec} 秒",
  "register.resendLink": "未收到邮件？返回重新发送验证码",
  "register.hasAccount": "已有 {brand} 账号？",
  "register.loginLink": "登录 {brand}",
  "register.err.emailRequired": "请输入有效的电子邮箱地址。",
  "register.err.turnstileRequired": "请先完成上方人机安全验证。",
  "register.err.sendFailed": "发送验证码失败，请稍后重试。",
  "register.err.invalidCode": "请输入完整的 6 位数字验证码。",
  "register.err.invalidName": "请输入显示名称。",
  "register.err.weakPassword": "密码长度须为 8 至 128 位字符。",
  "register.err.verifyFailed": "完成注册失败，请核对验证码后重试。",

  // Forgot Password Page
  "forgot.title": "重置 {brand} 密码",
  "forgot.subtitle": "通过邮箱验证码重置普通用户密码。管理员与已开启 TOTP 的账号受额外保护，请使用服务器 CLI 重置。",
  "forgot.emailLabel": "账号邮箱",
  "forgot.emailHint": "输入注册时绑定的邮箱地址接收一次性验证码。",
  "forgot.sendCode": "发送密码重置验证码",
  "forgot.sending": "正在处理...",
  "forgot.sentNotice": "如果该邮箱属于符合条件的普通账号，我们已发送 6 位重置验证码，请查收邮件。",
  "forgot.otpLabel": "6 位数字验证码",
  "forgot.otpHint": "输入发送至 {email} 的 6 位验证码。",
  "forgot.newPasswordLabel": "新密码",
  "forgot.newPasswordHint": "长度 8 至 128 位字符，重置成功后将自动注销该账号全部旧会话。",
  "forgot.newPasswordPlaceholder": "输入新密码（不少于 8 位）",
  "forgot.resendBack": "返回重发",
  "forgot.confirmBtn": "确认重置密码",
  "forgot.submitting": "正在提交...",
  "forgot.doneTitle": "密码已更新",
  "forgot.doneDesc": "旧登录会话已全部吊销，请使用新密码重新登录。",
  "forgot.goLogin": "登录 {brand}",
  "forgot.backLogin": "返回登录 {brand}",
  "forgot.err.sendFailed": "请求失败，请稍后重试。",
  "forgot.err.confirmFailed": "重置失败，请核对验证码后重试。",

  // Turnstile
  "turnstile.loadScriptError": "无法加载 Cloudflare Turnstile 验证组件",
  "turnstile.loadError": "人机验证加载失败",

  // Forbidden Page
  "forbidden.title": "403 · 权限不足，无法访问目标应用",
  "forbidden.desc": "你已通过 {brand} 身份验证，但当前账号未被授予访问该管理路径或资源的权限。如需开通，请联系 super_admin 在「用户与授权」页面为对应应用开启授权。",
  "forbidden.currentAccount": "当前登录账号",
  "forbidden.globalRole": "全局角色",
  "forbidden.backHome": "返回统一应用入口",
  "forbidden.switchAccount": "退出并切换账号",

  // Launcher Page
  "launcher.title": "统一应用入口",
  "launcher.subtitle": "基于当前角色与单应用授权策略实时计算你在 {brand} 生态中的可访问入口。",
  "launcher.refresh": "刷新状态",
  "launcher.loadError": "加载应用列表失败",
  "launcher.health.healthy": "运行正常",
  "launcher.health.unhealthy": "不可达",
  "launcher.health.unknown": "未知",
  "launcher.mfaReminderTitle": "建议完善多因素安全凭据",
  "launcher.mfaNoTotp": "尚未开启 TOTP 双因素认证。",
  "launcher.mfaLegacyPasskey": "从旧站点迁移后，原有仅绑定旧域名的 Passkey 需在 {brand} 重新注册以覆盖所有子应用。",
  "launcher.mfaNoPasskey": "尚未注册 Passkey 通行密钥，可在安全中心绑定硬件密钥或生物识别。",
  "launcher.goSecurity": "前往安全中心",
  "launcher.currentRole": "当前权限角色",
  "launcher.unauthorized": "未授权访问",
  "launcher.loginPolicy": "准入策略",
  "launcher.enterAdmin": "进入管理后台",
  "launcher.openApp": "打开应用",
  "launcher.noAdminAccess": "无管理后台权限",
  "launcher.visitPublic": "访问公开站点",
  "launcher.footerInfo": "ForwardAuth 网关与 OAuth2 + PKCE 签发服务正在运行，所有跨子域管理请求由 {brand} 校验签名头。",
  "launcher.manageSecurity": "管理个人会话、Passkey 与 PAT",

  // Security Page
  "sec.title": "个人安全中心",
  "sec.subtitle": "管理登录密码、TOTP 动态验证码、WebAuthn Passkey、活跃会话与跨应用个人访问令牌（PAT）。",
  "sec.err.load": "加载安全中心数据失败",
  "sec.pw.title": "修改登录密码",
  "sec.pw.current": "当前密码",
  "sec.pw.new": "新密码（至少 10 位）",
  "sec.pw.submit": "更新密码",
  "sec.pw.saving": "更新中...",
  "sec.pw.updated": "登录密码已更新",
  "sec.pw.err": "修改密码失败",
  "sec.totp.title": "TOTP 双因素认证",
  "sec.totp.enabled": "已开启",
  "sec.totp.disabled": "未开启",
  "sec.totp.setupDesc": "使用 Google Authenticator、1Password 或 Bitwarden 扫码绑定，登录时需额外提供 6 位动态口令。",
  "sec.totp.generate": "生成绑定二维码与恢复码",
  "sec.totp.generating": "生成中...",
  "sec.totp.qrAlt": "{brand} TOTP 绑定二维码",
  "sec.totp.manualSecret": "手动密钥：",
  "sec.totp.saveRecovery": "请立即保存一次性恢复码：",
  "sec.totp.activateLabel": "输入验证器生成的 6 位动态码以激活",
  "sec.totp.activateBtn": "激活",
  "sec.totp.freshRecovery": "新恢复码（仅展示一次）：",
  "sec.totp.regenLabel": "重新生成恢复码（输入当前密码或 6 位 TOTP）",
  "sec.totp.regenBtn": "重置恢复码",
  "sec.totp.disableLabel": "停用 TOTP（输入当前密码或 6 位 TOTP）",
  "sec.totp.disableBtn": "停用 TOTP",
  "sec.totp.verifyPlaceholder": "当前密码 或 6 位验证码",
  "sec.totp.errSetup": "生成 TOTP 二维码失败",
  "sec.totp.enabledNotice": "TOTP 双因素认证已启用",
  "sec.totp.errEnable": "启用 TOTP 失败，请核对 6 位验证码",
  "sec.totp.regenNotice": "已生成全新恢复码，旧恢复码已失效",
  "sec.totp.errRegen": "重新生成恢复码失败",
  "sec.totp.disabledNotice": "已停用 TOTP 双因素认证",
  "sec.totp.errDisable": "停用 TOTP 失败",
  "sec.pk.title": "WebAuthn Passkeys（通行密钥）",
  "sec.pk.migrationNote": "由于 WebAuthn 同源绑定安全策略，旧站点域名下注册的 Passkey 无法在 {host} 自动复用；在此注册的新 Passkey 将统一覆盖所有 {brand} 受保护子应用。",
  "sec.pk.label": "设备备注名称",
  "sec.pk.placeholder": "例如：MacBook Touch ID / YubiKey",
  "sec.pk.defaultLabel": "本机 Passkey",
  "sec.pk.registerBtn": "注册新 Passkey",
  "sec.pk.registering": "正在注册...",
  "sec.pk.unsupported": "当前浏览器环境不支持 WebAuthn Passkey（需要 HTTPS 安全上下文与现代浏览器）。",
  "sec.pk.empty": "尚未绑定 Passkey。",
  "sec.pk.unnamed": "未命名 Passkey",
  "sec.pk.createdAt": "创建于 {time}",
  "sec.pk.remove": "移除",
  "sec.pk.createdNotice": "已成功注册 Passkey 通行密钥",
  "sec.pk.errIncomplete": "未完成 Passkey 创建",
  "sec.pk.errCancelled": "已取消 Passkey 注册",
  "sec.pk.errFailed": "Passkey 注册失败",
  "sec.pk.deletedNotice": "已删除指定 Passkey",
  "sec.pk.errDelete": "删除 Passkey 失败",
  "sec.sess.title": "活跃会话列表",
  "sec.sess.revokeOthers": "踢出所有其他会话",
  "sec.sess.colUA": "客户端 User-Agent",
  "sec.sess.colIP": "IP 哈希",
  "sec.sess.colMFA": "MFA 状态",
  "sec.sess.colActivity": "最近活跃 / 过期",
  "sec.sess.colAction": "操作",
  "sec.sess.labelIP": "IP 摘要",
  "sec.sess.labelLastSeen": "最近活跃",
  "sec.sess.current": "当前会话",
  "sec.sess.mfaYes": "已通过",
  "sec.sess.mfaNo": "未触发",
  "sec.sess.expiresAt": "至 {date}",
  "sec.sess.inUse": "当前使用",
  "sec.sess.revoke": "下线",
  "sec.sess.revokedNotice": "已吊销指定会话",
  "sec.sess.errRevoke": "吊销会话失败",
  "sec.sess.revokedOthersNotice": "已踢出其他所有活跃会话",
  "sec.sess.errRevokeOthers": "批量吊销会话失败",
  "sec.pat.title": "个人访问令牌（Personal Access Tokens · cit_pat_*）",
  "sec.pat.createdBanner": "新令牌已签发（明文仅展示这一次，请立即复制保存）：",
  "sec.pat.nameLabel": "令牌用途名称",
  "sec.pat.namePlaceholder": "例如：API Automation CLI",
  "sec.pat.daysLabel": "有效期（天，留空为不过期）",
  "sec.pat.appsLabel": "允许访问的应用（allowed_apps）",
  "sec.pat.allApps": "* (全部授权应用)",
  "sec.pat.scopesLabel": "权限范围（scopes）",
  "sec.pat.createBtn": "创建 PAT",
  "sec.pat.creating": "签发中...",
  "sec.pat.colName": "名称",
  "sec.pat.colPrefix": "前缀",
  "sec.pat.colApps": "允许应用",
  "sec.pat.colScopes": "Scopes",
  "sec.pat.colStatus": "状态 / 有效期",
  "sec.pat.colAction": "操作",
  "sec.pat.labelApps": "应用范围",
  "sec.pat.labelStatus": "状态",
  "sec.pat.empty": "暂无已创建的 PAT",
  "sec.pat.revoked": "已吊销",
  "sec.pat.neverExpires": "长期有效",
  "sec.pat.revokeBtn": "吊销",
  "sec.pat.errNoScope": "请至少选择一个 PAT 权限范围",
  "sec.pat.createdNotice": "已签发个人访问令牌 (PAT)",
  "sec.pat.errCreate": "创建 PAT 失败",
  "sec.pat.revokedNotice": "已吊销个人访问令牌",
  "sec.pat.errRevoke": "吊销 PAT 失败",

  // Users Page
  "users.title": "用户与单应用授权矩阵",
  "users.subtitle": "管理全局身份账号，并按应用配置可登录权限（allow_login）、管理后台权限（allow_admin）与细粒度角色。",
  "users.createBtn": "新建用户",
  "users.errLoad": "加载用户列表失败",
  "users.createdNotice": "已创建新用户",
  "users.errCreate": "创建用户失败",
  "users.enabledNotice": "已启用账号 {email}",
  "users.disabledNotice": "已禁用账号 {email}",
  "users.errStatus": "更新用户状态失败",
  "users.roleUpdatedNotice": "已将 {email} 全局角色调整为 {role}",
  "users.errRole": "更新全局角色失败",
  "users.pwResetNotice": "已重置 {email} 的登录密码",
  "users.errReset": "重置密码失败",
  "users.grantSavedNotice": "已保存 {email} 在 {app} 的授权配置",
  "users.errGrant": "保存应用授权失败",
  "users.colUser": "用户",
  "users.colGlobalRole": "全局角色",
  "users.colCreds": "认证凭据",
  "users.colGrants": "应用授权摘要",
  "users.colStatus": "状态",
  "users.colActions": "操作",
  "users.labelAuth": "认证状态",
  "users.labelStatus": "账号状态",
  "users.loading": "正在加载用户与授权矩阵...",
  "users.empty": "暂无用户记录",
  "users.roleAria": "{email} 全局角色",
  "users.noTotp": "无 TOTP",
  "users.superAllApps": "全应用超级权限",
  "users.statusDisabled": "已禁用",
  "users.statusActive": "正常",
  "users.actionGrants": "授权矩阵",
  "users.actionResetPw": "改密",
  "users.actionEnable": "启用",
  "users.actionDisable": "禁用",
  "users.createDialogTitle": "新建 {brand} 用户",
  "users.createDialogSubtitle": "新用户初始采用 Argon2id 哈希存储密码，创建后可在授权矩阵中分配各应用权限。",
  "users.fieldEmail": "邮箱地址",
  "users.fieldName": "显示名称",
  "users.fieldNamePlaceholder": "例如：Editor",
  "users.fieldInitPw": "初始密码（至少 10 位）",
  "users.fieldRole": "全局角色",
  "users.roleOptUser": "user（普通成员，按应用矩阵授权）",
  "users.roleOptAdmin": "admin（可管理 {brand} 与非超管用户）",
  "users.roleOptSuper": "super_admin（全生态最高权限）",
  "users.createSubmit": "确认创建",
  "users.creating": "创建中...",
  "users.resetDialogTitle": "重置密码 · {email}",
  "users.resetDialogSubtitle": "留空将由服务端生成高强度临时随机密码并踢出该用户的既有会话。",
  "users.resetTempLead": "临时密码已生成（仅展示一次），请通过安全渠道交给用户：",
  "users.resetInputLabel": "指定新密码（可选，留空自动生成随机临时密码）",
  "users.resetInputPlaceholder": "至少 10 位，或留空自动生成",
  "users.resetSubmit": "执行重置",
  "users.resetting": "正在重置...",
  "users.grantDialogTitle": "应用授权矩阵 · {name}",
  "users.grantDialogSubtitle": "为该用户在各独立应用设置 allow_login（OAuth/站点准入）、allow_admin（管理后台路径放行）及应用内角色。",
  "users.grantSuperNote": "注意：当前账号全局角色为 super_admin，运行时自动拥有所有应用完整管理权限；下方矩阵仍可用于记录显式授权。",
  "users.grantDefaultPolicy": "默认策略：",
  "users.grantAdminPath": "管理路径：",
  "users.grantSave": "保存该应用授权",
  "users.grantSaving": "保存中...",
  "users.grantAllowLogin": "允许登录 (allow_login)",
  "users.grantAllowAdmin": "允许管理后台 (allow_admin)",
  "users.grantAppRole": "应用角色 (app_role)",
  "users.grantPresetPerms": "角色预设权限：",
  "users.grantCustomPermsLabel": "追加自定义权限（逗号分隔，例如 posts:publish, media:upload）",
  "users.grantCustomPermsPlaceholder": "留空则仅使用所选角色权限",

  // Apps Page
  "apps.title": "应用矩阵",
  "apps.subtitle": "查看已接入应用的 OAuth2 客户端、ForwardAuth 路径、角色定义与实时准入策略开关。",
  "apps.refresh": "刷新矩阵",
  "apps.errLoad": "加载应用矩阵失败",
  "apps.errUpdate": "更新准入策略失败",
  "apps.updatedBoth": "已更新 {appId} 的登录与注册策略",
  "apps.updatedReg": "已更新 {appId} 的自助注册策略为 {policy}",
  "apps.updatedLogin": "已更新 {appId} 的登录准入策略为 {policy}",
  "apps.legacyPassthrough": "Legacy Token 兼容过渡",
  "apps.gatewayTitle": "网关与 OAuth2 参数",
  "apps.publicUrl": "公开站点",
  "apps.adminPath": "ForwardAuth 路径",
  "apps.upstreamUrl": "上游地址",
  "apps.redirectUris": "回调 URI：",
  "apps.rolesTitle": "应用内置角色（Defined Roles）",
  "apps.loginPolicyTitle": "登录准入策略（实时生效）",
  "apps.regPolicyTitle": "自助注册策略（Registration Policy，实时生效）",
  "apps.policy.openLabel": "Open（自动开放）",
  "apps.policy.openDesc": "所有未禁用用户默认可登录，无需单独授权（admin 仍受角色控制）。",
  "apps.policy.grantLabel": "Grant Required（需显式授权）",
  "apps.policy.grantDesc": "仅 super_admin 与拥有显式 allow_login 授权的用户可登录。",
  "apps.policy.disabledLabel": "Disabled（维护禁用）",
  "apps.policy.disabledDesc": "除紧急排障外阻断所有 OAuth / ForwardAuth 登录请求。",
  "apps.reg.openLabel": "Open（开放自助注册）",
  "apps.reg.openDesc": "允许新用户通过该应用的 OAuth 注册引导页或内部 API 注册 {brand} 普通账号。",
  "apps.reg.disabledLabel": "Disabled（关闭公开注册）",
  "apps.reg.disabledDesc": "阻止从该应用公开注册新账号，仅允许管理员手动建号或既有账号登录。",
  "apps.portalTitle": "公开门户展示配置（Waypost / 公开目录）",
  "apps.portalSubtitle": "控制该应用在公开门户中的显隐、排序权重、主题色板以及中英文展示信息（子应用重启注册不会覆盖此处修改）。",
  "apps.portalVisible": "在公开门户展示",
  "apps.portalHiddenBadge": "已隐藏",
  "apps.portalSortOrder": "排序权重（越小越靠前）",
  "apps.portalAccent": "主题色板",
  "apps.portalAccentAuto": "自动分配",
  "apps.portalAccentBlue": "晴空蓝 (blue)",
  "apps.portalAccentViolet": "星云紫 (violet)",
  "apps.portalAccentTeal": "青碧色 (teal)",
  "apps.portalAccentSlate": "石板灰 (slate)",
  "apps.portalTitleZh": "中文显示标题（可选）",
  "apps.portalTitleEn": "英文显示标题（可选）",
  "apps.portalTagZh": "中文分类标签",
  "apps.portalTagEn": "英文分类标签",
  "apps.portalDescZh": "中文简介",
  "apps.portalDescEn": "英文简介",
  "apps.portalSave": "保存门户配置",
  "apps.portalSaving": "保存中...",
  "apps.portalUpdated": "已保存 {appId} 的公开门户展示配置",
  "apps.portalErrUpdate": "保存门户展示配置失败",

  // Audit Page
  "audit.title": "安全审计日志",
  "audit.subtitle": "记录认证成功/失败、授权矩阵变更、OAuth2 换取、PAT 创建与管理员代访问等关键事件。",
  "audit.errLoad": "加载审计日志失败",
  "audit.filterAction": "事件动作 (action)",
  "audit.filterActionPlaceholder": "例如 auth.login_success",
  "audit.filterApp": "关联应用 (app_id)",
  "audit.filterAppPlaceholder": "blog / app",
  "audit.filterQuery": "操作者或目标关键字",
  "audit.filterQueryPlaceholder": "邮箱或 target_id",
  "audit.filterSubmit": "筛选日志",
  "audit.colAction": "动作",
  "audit.colActor": "操作者",
  "audit.colApp": "应用",
  "audit.colTarget": "目标对象",
  "audit.colTime": "时间",
  "audit.colMeta": "元数据",
  "audit.labelDetails": "详情",
  "audit.loading": "正在查询审计日志...",
  "audit.empty": "没有匹配的审计记录",
  "audit.viewJson": "查看 JSON",
  "audit.pagination": "共 {total} 条 · 第 {page} / {pages} 页",
  "audit.prev": "上一页",
  "audit.next": "下一页",
  "audit.dialogTitle": "审计事件 #{id} · {action}",

  // API Error Code Localization
  "err.invalid_credentials": "邮箱或密码错误，请重新输入。",
  "err.invalid_mfa_code": "动态验证码或恢复码无效，请核对后重试。",
  "err.rate_limited": "请求过于频繁，请稍后再试。",
  "err.turnstile_required": "请先完成人机安全验证。",
  "err.turnstile_failed": "人机安全验证未通过，请刷新验证后重试。",
  "err.email_exists": "该邮箱已注册 {brand} 统一账号，请直接登录。",
  "err.code_cooldown": "发送验证码过于频繁，请 60 秒后重试。",
  "err.invalid_code": "邮箱验证码无效、已过期或尝试次数过多。",
  "err.registration_disabled": "该应用暂未开放自助注册，请联系管理员开通账号。",
  "err.mailer_not_configured": "系统邮件服务尚未配置完成，暂时无法发送验证码。",
  "err.mail_send_failed": "验证码邮件发送失败，请稍后重试。",
  "err.weak_password": "密码强度不足，请使用更长的密码。",
  "err.invalid_email": "请输入有效的电子邮箱地址。",
  "err.invalid_name": "请输入有效的显示名称（1-80 字符）。",
  "err.passkey_failed": "Passkey 验证失败或该凭据已失效。",
  "err.csrf_failed": "安全令牌已失效，请刷新页面后重试。",
  "err.unauthorized": "登录状态已失效，请重新登录。",
  "err.forbidden": "当前账号无权执行此操作。",
  "err.totp_already_enabled": "当前账号已启用双因素认证，请先关闭现有 TOTP 再重新绑定。"
} as const;

export type I18nKey = keyof typeof ZH;

const EN: Record<I18nKey, string> = {
  // Common & App Shell
  "app.connecting": "Connecting to {brand} Identity...",
  "app.title.console": "{brand} · Identity & Access",
  "app.title.login": "Sign in to {brand}",
  "app.title.register": "Create {brand} Account",
  "app.title.forgot": "Reset {brand} Password",
  "common.refresh": "Refresh",
  "common.cancel": "Cancel",
  "common.confirm": "Confirm",
  "common.done": "Done",
  "common.copy": "Copy",
  "common.copied": "Copied",
  "common.closeDialog": "Close dialog",
  "common.showPassword": "Show password",
  "common.hidePassword": "Hide password",
  "common.unknown": "Unknown",

  // Preferences dropdowns
  "pref.appearance": "Theme",
  "pref.appearanceGroup": "Choose appearance theme",
  "pref.themeSection": "Theme",
  "pref.backgroundSection": "Background",
  "pref.backgroundGroup": "Choose background style",
  "pref.bg.defaultBadge": "Default",
  "pref.bg.minimal": "Minimal",
  "pref.bg.orbital": "Orbital",
  "pref.bg.aurora": "Aurora",
  "pref.bg.dotgrid": "Dot Grid",
  "pref.bg.mesh": "Soft Mesh",
  "pref.bg.custom": "Wallpaper",
  "pref.theme.system": "System",
  "pref.theme.light": "Light",
  "pref.theme.dark": "Dark",
  "pref.theme.lightFull": "Light",
  "pref.theme.darkFull": "Dark",
  "pref.theme.currentLight": "Currently light",
  "pref.theme.currentDark": "Currently dark",
  "pref.language": "Language",
  "pref.languageGroup": "Choose interface language",
  "pref.lang.system": "System",
  "pref.lang.zh": "简体中文",
  "pref.lang.en": "English",
  "pref.lang.shortZh": "中文",
  "pref.lang.shortEn": "EN",

  // Navigation & Layout
  "nav.mainAria": "Main navigation",
  "nav.toggleMenu": "Toggle navigation menu",
  "nav.launcher": "Apps",
  "nav.security": "Security",
  "nav.users": "Users & Grants",
  "nav.apps": "App Matrix",
  "nav.audit": "Audit Logs",
  "nav.totpOn": "TOTP On",
  "nav.totpOff": "TOTP Off",
  "nav.logout": "Sign out",
  "nav.loggingOut": "Signing out...",

  // Login Page
  "login.title": "Sign in to {brand}",
  "login.redirectNotice": "Continue to",
  "login.emailLabel": "Email address",
  "login.passwordLabel": "Password",
  "login.passwordPlaceholder": "Enter your password",
  "login.forgotPassword": "Forgot password?",
  "login.submit": "Sign in to {brand}",
  "login.submitting": "Signing in...",
  "login.orPasskey": "Or continue passwordless",
  "login.passkeyBtn": "Sign in with a Passkey",
  "login.passkeyBusy": "Waiting for Passkey...",
  "login.mfaTitle": "Two-factor verification (TOTP / Recovery code)",
  "login.mfaDesc": "Enter the 6-digit code from your authenticator app or a single-use recovery code.",
  "login.mfaLabel": "Verification or recovery code",
  "login.mfaPlaceholder": "6-digit code or xxxx-xxxx",
  "login.mfaBack": "Back to password",
  "login.mfaConfirm": "Verify & continue",
  "login.noAccount": "New to {brand}?",
  "login.registerLink": "Sign up for {brand}",
  "login.cookieNotice": "Session cookies are scoped exclusively to {host} with CSRF and audit protection.",
  "login.err.failed": "Sign-in failed. Please check your email and password.",
  "login.err.mfaFailed": "Verification code is invalid. Please try again.",
  "login.err.passkeyEmpty": "No Passkey credential was returned.",
  "login.err.passkeyCancelled": "Passkey verification was cancelled.",
  "login.err.passkeyFailed": "Passkey sign-in failed.",

  // Register Page
  "register.title": "Sign up for {brand}",
  "register.subtitleApp": "Verify your email to continue to {app}.",
  "register.subtitleDefault": "Create a unified account to access authorized {brand} applications.",
  "register.loading": "Loading registration settings...",
  "register.disabledTitle": "Self-registration is currently disabled",
  "register.disabledFallback": "Public sign-up is disabled for this application. Please contact an administrator.",
  "register.backToLogin": "Back to sign in",
  "register.mailerNotice": "Email delivery is not configured yet, so verification codes cannot be sent.",
  "register.emailLabel": "Email address",
  "register.emailHint": "We'll send a 6-digit verification code to confirm ownership of this address.",
  "register.turnstileLabel": "Security check",
  "register.sendCode": "Send verification code",
  "register.sendingCode": "Sending code...",
  "register.cooldownWait": "Try again in {sec}s",
  "register.codeSentNotice": "Code sent to {email}. Check your inbox (and spam folder); valid for {minutes} minutes.",
  "register.changeEmail": "Change email",
  "register.otpLabel": "6-digit verification code",
  "register.otpHint": "Enter the 6-digit one-time code sent to your email.",
  "register.nameLabel": "Display name",
  "register.namePlaceholder": "e.g. Alex",
  "register.passwordLabel": "Create password",
  "register.passwordHint": "8 to 128 characters. Pasting from a password manager is supported.",
  "register.passwordPlaceholder": "At least 8 characters",
  "register.submit": "Sign up for {brand}",
  "register.submitting": "Creating account...",
  "register.resendWait": "Wait {sec}s before requesting another code",
  "register.resendLink": "Didn't receive the email? Send again",
  "register.hasAccount": "Already have a {brand} account?",
  "register.loginLink": "Sign in to {brand}",
  "register.err.emailRequired": "Please enter a valid email address.",
  "register.err.turnstileRequired": "Please complete the security check above.",
  "register.err.sendFailed": "Failed to send verification code. Please try again.",
  "register.err.invalidCode": "Please enter the full 6-digit verification code.",
  "register.err.invalidName": "Please enter your display name.",
  "register.err.weakPassword": "Password must be between 8 and 128 characters.",
  "register.err.verifyFailed": "Registration failed. Please check your code and try again.",

  // Forgot Password Page
  "forgot.title": "Reset {brand} password",
  "forgot.subtitle": "Reset a standard user password via email OTP. Admin and TOTP-protected accounts require server CLI recovery.",
  "forgot.emailLabel": "Account email",
  "forgot.emailHint": "Enter the email associated with your account to receive a one-time code.",
  "forgot.sendCode": "Send reset code",
  "forgot.sending": "Processing...",
  "forgot.sentNotice": "If this email belongs to an eligible standard account, a 6-digit reset code has been sent.",
  "forgot.otpLabel": "6-digit verification code",
  "forgot.otpHint": "Enter the 6-digit code sent to {email}.",
  "forgot.newPasswordLabel": "New password",
  "forgot.newPasswordHint": "8 to 128 characters. All active sessions will be signed out after reset.",
  "forgot.newPasswordPlaceholder": "Enter new password (min 8 chars)",
  "forgot.resendBack": "Back to resend",
  "forgot.confirmBtn": "Reset password",
  "forgot.submitting": "Resetting...",
  "forgot.doneTitle": "Password updated",
  "forgot.doneDesc": "All previous sessions have been revoked. You can now sign in with your new password.",
  "forgot.goLogin": "Sign in to {brand}",
  "forgot.backLogin": "Back to sign in",
  "forgot.err.sendFailed": "Request failed. Please try again.",
  "forgot.err.confirmFailed": "Password reset failed. Please verify your code.",

  // Turnstile
  "turnstile.loadScriptError": "Unable to load Cloudflare Turnstile widget",
  "turnstile.loadError": "Security check failed to load",

  // Forbidden Page
  "forbidden.title": "403 · Access Denied",
  "forbidden.desc": "You are signed in to {brand}, but your account does not have permission to access this resource. Contact a super_admin to grant access under Users & Grants.",
  "forbidden.currentAccount": "Signed in as",
  "forbidden.globalRole": "Global role",
  "forbidden.backHome": "Back to App Launcher",
  "forbidden.switchAccount": "Sign out & switch account",

  // Launcher Page
  "launcher.title": "Application Launcher",
  "launcher.subtitle": "Available applications across the {brand} ecosystem based on your role and per-app grants.",
  "launcher.refresh": "Refresh",
  "launcher.loadError": "Failed to load applications",
  "launcher.health.healthy": "Healthy",
  "launcher.health.unhealthy": "Unreachable",
  "launcher.health.unknown": "Unknown",
  "launcher.mfaReminderTitle": "Strengthen account security",
  "launcher.mfaNoTotp": "TOTP two-factor authentication is not enabled yet.",
  "launcher.mfaLegacyPasskey": "After migrating from a legacy domain, register a new Passkey in {brand} to cover all protected apps.",
  "launcher.mfaNoPasskey": "No Passkey registered yet. Add a security key or biometric Passkey in Security.",
  "launcher.goSecurity": "Open Security",
  "launcher.currentRole": "Assigned role",
  "launcher.unauthorized": "Not granted",
  "launcher.loginPolicy": "Login policy",
  "launcher.enterAdmin": "Open Admin",
  "launcher.openApp": "Open App",
  "launcher.noAdminAccess": "No admin access",
  "launcher.visitPublic": "Visit site",
  "launcher.footerInfo": "ForwardAuth gateway and OAuth2 + PKCE issuer are active. Cross-subdomain admin requests are verified by {brand}.",
  "launcher.manageSecurity": "Manage sessions, Passkeys & PATs",

  // Security Page
  "sec.title": "Personal Security Center",
  "sec.subtitle": "Manage your password, TOTP authenticator, WebAuthn Passkeys, active sessions, and Personal Access Tokens (PATs).",
  "sec.err.load": "Failed to load security data",
  "sec.pw.title": "Change Password",
  "sec.pw.current": "Current password",
  "sec.pw.new": "New password (min 10 chars)",
  "sec.pw.submit": "Update password",
  "sec.pw.saving": "Updating...",
  "sec.pw.updated": "Password updated",
  "sec.pw.err": "Failed to update password",
  "sec.totp.title": "TOTP Two-Factor Authentication",
  "sec.totp.enabled": "Enabled",
  "sec.totp.disabled": "Disabled",
  "sec.totp.setupDesc": "Scan the QR code with Google Authenticator, 1Password, or Bitwarden to require a 6-digit code at sign-in.",
  "sec.totp.generate": "Generate QR code & recovery codes",
  "sec.totp.generating": "Generating...",
  "sec.totp.qrAlt": "{brand} TOTP setup QR code",
  "sec.totp.manualSecret": "Manual key:",
  "sec.totp.saveRecovery": "Save these one-time recovery codes now:",
  "sec.totp.activateLabel": "Enter the 6-digit authenticator code to activate",
  "sec.totp.activateBtn": "Activate",
  "sec.totp.freshRecovery": "New recovery codes (shown once):",
  "sec.totp.regenLabel": "Regenerate recovery codes (current password or 6-digit TOTP)",
  "sec.totp.regenBtn": "Regenerate",
  "sec.totp.disableLabel": "Disable TOTP (current password or 6-digit TOTP)",
  "sec.totp.disableBtn": "Disable TOTP",
  "sec.totp.verifyPlaceholder": "Current password or 6-digit code",
  "sec.totp.errSetup": "Failed to generate TOTP QR code",
  "sec.totp.enabledNotice": "TOTP two-factor authentication enabled",
  "sec.totp.errEnable": "Failed to enable TOTP. Please verify the 6-digit code.",
  "sec.totp.regenNotice": "New recovery codes generated; previous codes invalidated",
  "sec.totp.errRegen": "Failed to regenerate recovery codes",
  "sec.totp.disabledNotice": "TOTP two-factor authentication disabled",
  "sec.totp.errDisable": "Failed to disable TOTP",
  "sec.pk.title": "WebAuthn Passkeys",
  "sec.pk.migrationNote": "Due to WebAuthn origin binding, Passkeys registered on legacy domains cannot be reused on {host}. New Passkeys registered here cover all {brand} protected apps.",
  "sec.pk.label": "Device label",
  "sec.pk.placeholder": "e.g. MacBook Touch ID / YubiKey",
  "sec.pk.defaultLabel": "This device Passkey",
  "sec.pk.registerBtn": "Register Passkey",
  "sec.pk.registering": "Registering...",
  "sec.pk.unsupported": "WebAuthn Passkeys are not supported in this browser context (requires HTTPS and a modern browser).",
  "sec.pk.empty": "No Passkeys registered yet.",
  "sec.pk.unnamed": "Unnamed Passkey",
  "sec.pk.createdAt": "Created {time}",
  "sec.pk.remove": "Remove",
  "sec.pk.createdNotice": "Passkey registered successfully",
  "sec.pk.errIncomplete": "Passkey creation was not completed",
  "sec.pk.errCancelled": "Passkey registration was cancelled",
  "sec.pk.errFailed": "Passkey registration failed",
  "sec.pk.deletedNotice": "Passkey removed",
  "sec.pk.errDelete": "Failed to remove Passkey",
  "sec.sess.title": "Active Sessions",
  "sec.sess.revokeOthers": "Revoke all other sessions",
  "sec.sess.colUA": "User-Agent",
  "sec.sess.colIP": "IP Hash",
  "sec.sess.colMFA": "MFA",
  "sec.sess.colActivity": "Last Seen / Expires",
  "sec.sess.colAction": "Action",
  "sec.sess.labelIP": "IP Hash",
  "sec.sess.labelLastSeen": "Last Seen",
  "sec.sess.current": "Current",
  "sec.sess.mfaYes": "Verified",
  "sec.sess.mfaNo": "None",
  "sec.sess.expiresAt": "Until {date}",
  "sec.sess.inUse": "Active",
  "sec.sess.revoke": "Revoke",
  "sec.sess.revokedNotice": "Session revoked",
  "sec.sess.errRevoke": "Failed to revoke session",
  "sec.sess.revokedOthersNotice": "All other active sessions revoked",
  "sec.sess.errRevokeOthers": "Failed to revoke other sessions",
  "sec.pat.title": "Personal Access Tokens (cit_pat_*)",
  "sec.pat.createdBanner": "Token issued (shown only once — copy and store it securely now):",
  "sec.pat.nameLabel": "Token name",
  "sec.pat.namePlaceholder": "e.g. API Automation CLI",
  "sec.pat.daysLabel": "Expiration (days, blank for never)",
  "sec.pat.appsLabel": "Allowed apps (allowed_apps)",
  "sec.pat.allApps": "* (All authorized apps)",
  "sec.pat.scopesLabel": "Scopes",
  "sec.pat.createBtn": "Create PAT",
  "sec.pat.creating": "Issuing...",
  "sec.pat.colName": "Name",
  "sec.pat.colPrefix": "Prefix",
  "sec.pat.colApps": "Allowed Apps",
  "sec.pat.colScopes": "Scopes",
  "sec.pat.colStatus": "Status / Expires",
  "sec.pat.colAction": "Action",
  "sec.pat.labelApps": "Apps",
  "sec.pat.labelStatus": "Status",
  "sec.pat.empty": "No Personal Access Tokens created yet",
  "sec.pat.revoked": "Revoked",
  "sec.pat.neverExpires": "Never expires",
  "sec.pat.revokeBtn": "Revoke",
  "sec.pat.errNoScope": "Select at least one PAT scope",
  "sec.pat.createdNotice": "Personal Access Token issued",
  "sec.pat.errCreate": "Failed to create PAT",
  "sec.pat.revokedNotice": "Personal Access Token revoked",
  "sec.pat.errRevoke": "Failed to revoke PAT",

  // Users Page
  "users.title": "Users & Per-App Grants",
  "users.subtitle": "Manage global identities and configure per-app allow_login, allow_admin, and granular roles.",
  "users.createBtn": "New User",
  "users.errLoad": "Failed to load users",
  "users.createdNotice": "User created",
  "users.errCreate": "Failed to create user",
  "users.enabledNotice": "Enabled account {email}",
  "users.disabledNotice": "Disabled account {email}",
  "users.errStatus": "Failed to update account status",
  "users.roleUpdatedNotice": "Updated {email} global role to {role}",
  "users.errRole": "Failed to update global role",
  "users.pwResetNotice": "Password reset for {email}",
  "users.errReset": "Failed to reset password",
  "users.grantSavedNotice": "Saved {app} grants for {email}",
  "users.errGrant": "Failed to save application grants",
  "users.colUser": "User",
  "users.colGlobalRole": "Global Role",
  "users.colCreds": "Credentials",
  "users.colGrants": "App Grants",
  "users.colStatus": "Status",
  "users.colActions": "Actions",
  "users.labelAuth": "Credentials",
  "users.labelStatus": "Status",
  "users.loading": "Loading users and grants...",
  "users.empty": "No users found",
  "users.roleAria": "Global role for {email}",
  "users.noTotp": "No TOTP",
  "users.superAllApps": "All apps (super_admin)",
  "users.statusDisabled": "Disabled",
  "users.statusActive": "Active",
  "users.actionGrants": "Grants",
  "users.actionResetPw": "Reset PW",
  "users.actionEnable": "Enable",
  "users.actionDisable": "Disable",
  "users.createDialogTitle": "Create {brand} User",
  "users.createDialogSubtitle": "Passwords are hashed with Argon2id. Assign per-app permissions in the grant matrix afterwards.",
  "users.fieldEmail": "Email address",
  "users.fieldName": "Display name",
  "users.fieldNamePlaceholder": "e.g. Editor",
  "users.fieldInitPw": "Initial password (min 10 chars)",
  "users.fieldRole": "Global role",
  "users.roleOptUser": "user (standard member, per-app grants)",
  "users.roleOptAdmin": "admin (manages {brand} & non-super users)",
  "users.roleOptSuper": "super_admin (full ecosystem access)",
  "users.createSubmit": "Create user",
  "users.creating": "Creating...",
  "users.resetDialogTitle": "Reset Password · {email}",
  "users.resetDialogSubtitle": "Leave blank to generate a strong temporary password and revoke all existing sessions.",
  "users.resetTempLead": "Temporary password generated (shown once) — share securely with the user:",
  "users.resetInputLabel": "Custom password (optional; leave blank to auto-generate)",
  "users.resetInputPlaceholder": "Min 10 chars, or leave blank",
  "users.resetSubmit": "Reset password",
  "users.resetting": "Resetting...",
  "users.grantDialogTitle": "App Grant Matrix · {name}",
  "users.grantDialogSubtitle": "Configure allow_login (OAuth/site access), allow_admin (admin gateway), and in-app roles per application.",
  "users.grantSuperNote": "Note: super_admin automatically has full admin access to all apps at runtime; explicit rows below are still stored for reference.",
  "users.grantDefaultPolicy": "Default policy: ",
  "users.grantAdminPath": "Admin path: ",
  "users.grantSave": "Save app grant",
  "users.grantSaving": "Saving...",
  "users.grantAllowLogin": "Allow login (allow_login)",
  "users.grantAllowAdmin": "Allow admin (allow_admin)",
  "users.grantAppRole": "App role (app_role)",
  "users.grantPresetPerms": "Preset permissions:",
  "users.grantCustomPermsLabel": "Extra custom permissions (comma-separated, e.g. posts:publish, media:upload)",
  "users.grantCustomPermsPlaceholder": "Leave blank to use preset role permissions only",

  // Apps Page
  "apps.title": "Application Matrix",
  "apps.subtitle": "Inspect OAuth2 clients, ForwardAuth paths, defined roles, and live login/registration policies.",
  "apps.refresh": "Refresh",
  "apps.errLoad": "Failed to load applications",
  "apps.errUpdate": "Failed to update policy",
  "apps.updatedBoth": "Updated login and registration policies for {appId}",
  "apps.updatedReg": "Updated {appId} registration policy to {policy}",
  "apps.updatedLogin": "Updated {appId} login policy to {policy}",
  "apps.legacyPassthrough": "Legacy Token Passthrough",
  "apps.gatewayTitle": "Gateway & OAuth2 Settings",
  "apps.publicUrl": "Public URL",
  "apps.adminPath": "ForwardAuth Path",
  "apps.upstreamUrl": "Upstream URL",
  "apps.redirectUris": "Redirect URIs:",
  "apps.rolesTitle": "Defined Roles",
  "apps.loginPolicyTitle": "Login Policy (Live)",
  "apps.regPolicyTitle": "Registration Policy (Live)",
  "apps.policy.openLabel": "Open",
  "apps.policy.openDesc": "All active users can sign in by default (admin access remains role-gated).",
  "apps.policy.grantLabel": "Grant Required",
  "apps.policy.grantDesc": "Only super_admin and users with explicit allow_login grants can sign in.",
  "apps.policy.disabledLabel": "Disabled",
  "apps.policy.disabledDesc": "Blocks all OAuth and ForwardAuth sign-ins during maintenance.",
  "apps.reg.openLabel": "Open",
  "apps.reg.openDesc": "Allows new users to register standard {brand} accounts via OAuth signup or internal API.",
  "apps.reg.disabledLabel": "Disabled",
  "apps.reg.disabledDesc": "Disables public sign-up from this app; only admin-created or existing accounts may sign in.",
  "apps.portalTitle": "Public Portal Display (Waypost / Public Catalog)",
  "apps.portalSubtitle": "Controls public visibility, sort order, accent color, and bilingual title/tag/description (preserved across app restarts).",
  "apps.portalVisible": "Show on public portal",
  "apps.portalHiddenBadge": "Hidden",
  "apps.portalSortOrder": "Sort order (ascending)",
  "apps.portalAccent": "Accent color",
  "apps.portalAccentAuto": "Auto",
  "apps.portalAccentBlue": "Blue",
  "apps.portalAccentViolet": "Violet",
  "apps.portalAccentTeal": "Teal",
  "apps.portalAccentSlate": "Slate",
  "apps.portalTitleZh": "Chinese Display Title (optional)",
  "apps.portalTitleEn": "English Display Title (optional)",
  "apps.portalTagZh": "Chinese Category Tag",
  "apps.portalTagEn": "English Category Tag",
  "apps.portalDescZh": "Chinese Description",
  "apps.portalDescEn": "English Description",
  "apps.portalSave": "Save portal settings",
  "apps.portalSaving": "Saving...",
  "apps.portalUpdated": "Saved public portal settings for {appId}",
  "apps.portalErrUpdate": "Failed to save public portal settings",

  // Audit Page
  "audit.title": "Security Audit Logs",
  "audit.subtitle": "Tracks authentication events, grant changes, OAuth2 exchanges, PAT issuance, and admin actions.",
  "audit.errLoad": "Failed to load audit logs",
  "audit.filterAction": "Action",
  "audit.filterActionPlaceholder": "e.g. auth.login_success",
  "audit.filterApp": "App ID",
  "audit.filterAppPlaceholder": "blog / app",
  "audit.filterQuery": "Actor or target query",
  "audit.filterQueryPlaceholder": "Email or target_id",
  "audit.filterSubmit": "Filter logs",
  "audit.colAction": "Action",
  "audit.colActor": "Actor",
  "audit.colApp": "App",
  "audit.colTarget": "Target",
  "audit.colTime": "Timestamp",
  "audit.colMeta": "Metadata",
  "audit.labelDetails": "Details",
  "audit.loading": "Querying audit logs...",
  "audit.empty": "No matching audit records",
  "audit.viewJson": "View JSON",
  "audit.pagination": "{total} total · Page {page} of {pages}",
  "audit.prev": "Previous",
  "audit.next": "Next",
  "audit.dialogTitle": "Audit Event #{id} · {action}",

  // API Error Code Localization
  "err.invalid_credentials": "Invalid email or password.",
  "err.invalid_mfa_code": "Invalid verification or recovery code.",
  "err.rate_limited": "Too many requests. Please try again later.",
  "err.turnstile_required": "Please complete the security check first.",
  "err.turnstile_failed": "Security verification failed. Please refresh and try again.",
  "err.email_exists": "This email already has a {brand} account. Please sign in instead.",
  "err.code_cooldown": "Verification code requested too recently. Please wait 60 seconds.",
  "err.invalid_code": "Verification code is invalid, expired, or has exceeded attempts.",
  "err.registration_disabled": "Self-registration is not enabled for this application.",
  "err.mailer_not_configured": "Email delivery is not configured yet.",
  "err.mail_send_failed": "Failed to send verification email. Please try again later.",
  "err.weak_password": "Password does not meet minimum length requirements.",
  "err.invalid_email": "Please enter a valid email address.",
  "err.invalid_name": "Please enter a valid display name (1-80 characters).",
  "err.passkey_failed": "Passkey verification failed or credential is no longer valid.",
  "err.csrf_failed": "Security token expired. Please refresh the page and try again.",
  "err.unauthorized": "Your session has expired. Please sign in again.",
  "err.forbidden": "You do not have permission to perform this action.",
  "err.totp_already_enabled": "Two-factor authentication is already enabled. Disable your current TOTP before setting up a new one."
};

const ERROR_CODE_MAP: Record<string, I18nKey> = {
  invalid_credentials: "err.invalid_credentials",
  invalid_mfa_code: "err.invalid_mfa_code",
  rate_limited: "err.rate_limited",
  turnstile_required: "err.turnstile_required",
  turnstile_failed: "err.turnstile_failed",
  email_exists: "err.email_exists",
  code_cooldown: "err.code_cooldown",
  invalid_code: "err.invalid_code",
  registration_disabled: "err.registration_disabled",
  mailer_not_configured: "err.mailer_not_configured",
  mail_send_failed: "err.mail_send_failed",
  weak_password: "err.weak_password",
  invalid_email: "err.invalid_email",
  invalid_name: "err.invalid_name",
  passkey_failed: "err.passkey_failed",
  csrf_failed: "err.csrf_failed",
  unauthorized: "err.unauthorized",
  forbidden: "err.forbidden",
  totp_already_enabled: "err.totp_already_enabled"
};

function interpolate(template: string, vars?: Record<string, string | number>): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (_, k: string) =>
    vars[k] !== undefined ? String(vars[k]) : `{${k}}`
  );
}

interface I18nContextValue {
  choice: LangChoice;
  lang: ResolvedLang;
  systemLang: ResolvedLang;
  setChoice: (next: LangChoice) => void;
  t: (key: I18nKey, vars?: Record<string, string | number>) => string;
  localizeError: (err: unknown, fallbackKey: I18nKey, vars?: Record<string, string | number>) => string;
  formatDateTime: (iso: string) => string;
  formatDate: (iso: string) => string;
}

const I18nContext = createContext<I18nContextValue>({
  choice: "system",
  lang: "zh",
  systemLang: "zh",
  setChoice: () => {},
  t: (k) => ZH[k],
  localizeError: (_e, fk) => ZH[fk],
  formatDateTime: (s) => s,
  formatDate: (s) => s
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [choice, setChoiceState] = useState<LangChoice>(() => readStoredLangChoice());
  const [systemLang, setSystemLang] = useState<ResolvedLang>(() => detectSystemLang());

  const lang: ResolvedLang = choice === "system" ? systemLang : choice;

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.lang = lang === "en" ? "en" : "zh-CN";
    }
  }, [lang]);

  useEffect(() => {
    const onLangChange = () => setSystemLang(detectSystemLang());
    const onStorage = (event: StorageEvent) => {
      if (event.key === STORAGE_KEY || event.key === null) {
        setChoiceState(readStoredLangChoice());
      }
    };
    window.addEventListener("languagechange", onLangChange);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener("languagechange", onLangChange);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const setChoice = useCallback((next: LangChoice) => {
    try {
      if (next === "system") {
        localStorage.removeItem(STORAGE_KEY);
      } else {
        localStorage.setItem(STORAGE_KEY, next);
      }
    } catch {
      // Apply in-memory even if storage is blocked.
    }
    setChoiceState(next);
  }, []);

  const t = useCallback(
    (key: I18nKey, vars?: Record<string, string | number>) => {
      const dict = lang === "en" ? EN : ZH;
      return interpolate(dict[key], vars);
    },
    [lang]
  );

  const localizeError = useCallback(
    (err: unknown, fallbackKey: I18nKey, vars?: Record<string, string | number>) => {
      if (err instanceof ApiError) {
        const mapped = ERROR_CODE_MAP[err.code];
        if (mapped) {
          return t(mapped, vars);
        }
        if (lang === "zh" && err.message) {
          return err.message;
        }
        if (lang === "en" && err.message && !/[\u4e00-\u9fff]/.test(err.message)) {
          return err.message;
        }
        return t(fallbackKey, vars);
      }
      if (err instanceof Error && err.message) {
        if (lang === "zh" || !/[\u4e00-\u9fff]/.test(err.message)) {
          return err.message;
        }
      }
      return t(fallbackKey, vars);
    },
    [lang, t]
  );

  const localeTag = lang === "en" ? "en-US" : "zh-CN";
  const formatDateTime = useCallback(
    (iso: string) => new Date(iso).toLocaleString(localeTag),
    [localeTag]
  );
  const formatDate = useCallback(
    (iso: string) => new Date(iso).toLocaleDateString(localeTag),
    [localeTag]
  );

  return (
    <I18nContext.Provider
      value={{ choice, lang, systemLang, setChoice, t, localizeError, formatDateTime, formatDate }}
    >
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}

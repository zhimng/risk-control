(() => {
  'use strict';

  // Immediately strip ?token= from the browser URL so it does not linger in history.
  (function stripTokenFromURL() {
    try {
      const url = new URL(window.location.href);
      if (url.searchParams.has('token')) {
        url.searchParams.delete('token');
        const clean = url.pathname + (url.searchParams.toString() ? '?' + url.searchParams.toString() : '') + url.hash;
        window.history.replaceState({}, document.title, clean);
      }
    } catch (_) {
      // Ignore malformed URL edge cases
    }
  })();

  const THEME_STORAGE_KEY = 'riskcontrol_theme';
  const LANG_STORAGE_KEY = 'riskcontrol_lang';
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const I18N = {
    'zh-Hans': {
      docTitle: 'RiskControl · macOS 终端与 AI 风控管家',
      brandSub: '· macOS 终端与 AI 风控管家',
      loadingHost: '正在加载主机与体检状态...',
      defaultHostMeta: 'macOS 本地终端',
      scoreTooltip: '综合安全评分',
      scoreLabel: '安全评分',
      themeLabel: '外观主题',
      themeSystem: '跟随系统',
      themeLight: '浅色',
      themeDark: '深色',
      langLabel: '界面语言',
      noScanRecord: '暂无体检记录',
      scanTimingFmt: '最近体检：{time} · 耗时 {ms} 毫秒',
      btnRunScan: '立即重新体检',
      btnRunningScan: '正在深度体检...',
      btnSaveBaseline: '保存当前为安全基线',
      navTabsAria: '功能分区',
      tabOverview: '总览与基线对比',
      tabPersistence: '潜伏风险体检',
      tabSoftware: '全域软件与影子依赖',
      tabAI: 'AI 专属资产台账',
      tabCredentials: '1Password 与凭据防线',
      dimSectionTitle: '五维安全健康度',
      dimSectionSubtitle: '按核心风险域评估当前 macOS 与 AI 研发环境态势',
      dimLatentTitle: '潜伏风险',
      dimLatentDesc: 'LaunchAgent、LaunchDaemon、Cron、监听端口与外联进程',
      dimSoftwareTitle: '软件与影子依赖',
      dimSoftwareDesc: 'macOS 应用、Homebrew、npx 缓存与安装钩子',
      dimSupplyTitle: 'AI 供应链安全',
      dimSupplyDesc: '未锁定版本动态拉取与外部传输风险',
      dimShadowTitle: 'AI 影子资产规模',
      dimShadowDesc: 'MCP、Skill、Plugin、Hook 与 Sidecar 暴露面',
      dimCredTitle: '1Password 与凭据防线',
      dimCredDesc: '1Password 加固、SSH 密钥与明文密钥扫描',
      warningsTitle: '扫描权限提示与告警',
      warningsCountFmt: '共 {count} 条权限或读取受限提示',
      baselineDiffTitle: '基线对比',
      baselineDiffDefaultSub: '与最近一次安全基线对比变化',
      baselineDiffNoneSub: '尚未保存安全基线。建议确认当前环境干净后点击右上角“保存当前为安全基线”。',
      baselineDiffCmpFmt: '对比基线 {id}（{time}）',
      baselineDiffEmpty: '暂无基线对比数据',
      baselineDiffNoMatch: '与当前基线相比无匹配的变化项',
      filterAll: '全部',
      diffAdded: '新增',
      diffModified: '变更',
      diffRemoved: '移除',
      diffAddedCountFmt: '新增 {count}',
      diffModCountFmt: '变更 {count}',
      diffRemCountFmt: '移除 {count}',
      savedBaselinesTitle: '历史安全基线',
      savedBaselinesEmpty: '暂无历史基线',
      baselineItemFmt: '{id} · {score} 分 · {count} 项',
      topFindingsTitle: '优先处置发现',
      topFindingsSubtitle: '按风险等级排序，点击条目查看完整详情与加固建议',
      filterRiskAria: '筛选风险等级',
      allLevels: '全部等级',
      onlyCritical: '仅严重',
      onlyHigh: '仅高危',
      onlyMedium: '仅中危',
      onlyLow: '仅低危',
      findingsEmpty: '当前筛选条件下无安全发现',
      inspectHint: '查看详情',
      persistenceSearchPlaceholder: '搜索名称、路径、启动命令、签名者或风险原因...',
      allCategories: '全部类别',
      catUserLaunchAgent: '用户 LaunchAgent',
      catSystemLaunchAgent: '系统 LaunchAgent',
      catLaunchDaemon: 'LaunchDaemon',
      catCron: 'Cron 定时任务',
      catShellRC: 'Shell 启动脚本',
      catListeningPort: '监听端口',
      catNetworkProcess: '外联网络进程',
      colRisk: '风险',
      colCategory: '类别',
      colName: '名称',
      colPath: '路径',
      colSignature: '签名状态',
      colReason: '风险摘要',
      persistenceEmpty: '未找到匹配的持久化或网络潜伏项',
      signedLabel: '已签名',
      unsignedLabel: '未签名或未知',
      softwareSearchPlaceholder: '搜索软件名称、版本、路径或备注...',
      softwareHookOnly: '仅看含安装钩子',
      softwareStaleOnly: '仅看长期未用',
      ecoMacosApp: 'macOS 应用',
      ecoHomebrew: 'Homebrew',
      ecoHomebrewFormula: 'Homebrew Formula',
      ecoHomebrewCask: 'Homebrew Cask',
      ecoNpxCache: 'npx 影子缓存',
      ecoNpmGlobal: 'npm 全局',
      ecoUvPip: 'uv 与 pipx',
      ecoUvTool: 'uv 工具',
      ecoPipx: 'pipx',
      ecoLocalBin: '.local/bin',
      colNameVersion: '名称与版本',
      colEcosystem: '生态',
      colSize: '体积',
      colStatusTags: '状态标签',
      colInstallPath: '安装路径',
      softwareEmpty: '未找到匹配的软件或影子依赖记录',
      tagHook: '安装钩子',
      tagStale: '长期未用',
      tagNormal: '常规',
      aiSearchPlaceholder: '搜索 MCP、Skill、Plugin 名称、命令、参数或环境变量名...',
      aiUnpinnedOnly: '仅看未锁定版本',
      clientLabel: '客户端：',
      clientOther: '其他',
      clientAgentsShared: '共享空间',
      typeLabel: '类型：',
      aiEmpty: '未发现匹配的 AI 工具资产',
      aiUnpinnedWarn: '未锁定版本供应链风险：远程实时拉取执行',
      aiEnvCountFmt: '{count} 个环境变量名',
      credTitle: '1Password 加固、SSH 卫生与凭据防线',
      credSubtitle: '所有检测到的密钥均已严格脱敏展示，绝不明文落盘或回传',
      credFilterAria: '筛选凭据状态',
      allStatuses: '全部状态',
      onlyFail: '仅失败',
      onlyWarn: '仅警告',
      statusManual: '需人工核验',
      onlyPass: '仅通过',
      statusPass: '通过',
      statusWarn: '警告',
      statusFail: '失败',
      credEmpty: '当前筛选条件下无凭据检查项',
      policyTitle: '第二阶段 · AI 拦截策略配置',
      policySubtitle: '配置 AI 工具安装软件与访问敏感路径的拦截规则',
      policyUpdatedFmt: '上次更新：{time}',
      modeATitle: '模式 A：记录全部 AI 安装与高危弹窗审批',
      recommendedTag: '推荐',
      modeADesc: '自动留存所有 AI 发起的包安装、MCP 注册与脚本执行审计记录，遇到未锁定供应链或敏感目录访问时实时弹窗审批。',
      modeBTitle: '模式 B：拦截并审批全部 AI 安装',
      modeBDesc: '严格零信任模式：AI 发起的每一次软件安装、动态拉取或持久化写入均需人工显式批准后方可执行。',
      policyRecordAllLabel: '记录全部 AI 工具安装与依赖变更行为',
      policyPromptHighLabel: '高危操作触发终端或桌面弹窗审批',
      protectedPathsTitle: '受保护凭据与保险库路径',
      protectedPathsSubtitle: '严禁非授权进程或 AI 扩展静默读取',
      addPathPlaceholder: '添加受保护路径，例如 ~/Library/Keychains 或 ~/.gnupg',
      btnAddPath: '添加路径',
      btnRemovePath: '移除',
      protectedPathsEmpty: '尚未设置受保护路径',
      btnSavePolicy: '保存策略配置',
      authModalTitle: '需要访问令牌验证',
      authModalDesc: 'RiskControl 控制台仅限本地回环访问。请粘贴终端启动时输出的访问令牌以建立本地安全会话。',
      authTokenPlaceholder: '输入 64 位十六进制访问令牌...',
      authSubmit: '验证并进入控制台',
      authRequiredErr: '需要访问令牌验证',
      authVerifyFailErr: '令牌验证失败',
      authInvalidErr: '访问令牌无效，请检查后重试',
      reqFailFmt: '请求失败（{status}）',
      loadFailToast: '加载数据失败',
      scanDoneToast: '全量安全体检已完成',
      scanFailToast: '体检失败',
      baselineSavedFmt: '已保存安全基线 {id}',
      baselineSaveFail: '保存基线失败',
      policySavedToast: 'AI 拦截策略已保存生效',
      policySaveFail: '保存策略失败',
      langSwitchedFmt: '已切换界面语言为简体中文',
      sevCritical: '严重',
      sevHigh: '高危',
      sevMedium: '中危',
      sevLow: '低危',
      sevInfo: '信息',
      domainPersistence: '潜伏项',
      domainSoftware: '软件依赖',
      domainAIAsset: 'AI 资产',
      domainFinding: '安全发现',
      closeInspector: '关闭详情面板',
      copyBtn: '复制',
      copiedBtn: '已复制',
      copiedToast: '已复制到剪贴板',
      copyFailToast: '复制失败，请手动复制',
      inspDescription: '详细说明',
      inspPath: '文件路径',
      inspConfigPath: '配置文件路径',
      inspCommand: '执行命令与参数',
      inspHash: 'SHA-256 摘要',
      inspEvidence: '脱敏证据',
      inspDetail: '脱敏检测详情',
      inspRemediation: '加固与处置建议',
      inspEnvKeys: '引用环境变量名（仅名称，不含密钥值）',
      inspMetadata: '核心属性',
      inspKindFinding: '安全发现',
      inspKindPersistence: '潜伏风险项',
      inspKindSoftware: '软件与依赖',
      inspKindAI: 'AI 工具资产',
      inspKindCred: '凭据防线检查',
      inspKindDiff: '基线变更项',
      kvScanner: '扫描器',
      kvCategory: '类别',
      kvEcosystem: '生态',
      kvVersion: '版本',
      kvSize: '体积',
      kvModified: '最后修改',
      kvSigned: '签名状态',
      kvSigner: '签名者',
      kvRunAtLoad: '开机自启',
      kvPID: '进程号',
      kvAddress: '网络地址',
      kvClient: '客户端',
      kvAssetType: '资产类型',
      kvTransport: '传输协议',
      kvUnpinned: '版本锁定',
      kvInstallHook: '安装钩子',
      kvStale: '活跃状态',
      kvStatus: '检查状态',
      kvChangeType: '变更类型',
      kvDomain: '所属域',
      valYes: '是',
      valNo: '否',
      valPinned: '已锁定',
      valUnpinned: '未锁定（动态拉取）',
      valStale: '长期未用',
      valActive: '近期活跃',
      valUnknown: '未知',
      noReportYet: '尚未生成体检报告，请点击右上角“立即重新体检”。',
      tabGateway: '拦截与台账',
      btnPurgeNpxCache: '清理全部 npx 缓存',
      btnOpenBackups: '隔离备份恢复',
      shimGuardTitle: 'Shim 守护与实时拦截',
      shimGuardSubtitle: '通过受管工具垫片拦截并记录 AI 发起的软件包安装操作',
      shimLoading: '检测中',
      shimEnabled: '已启用',
      shimDisabled: '未启用',
      shimUnavailable: '当前后端未启用第二阶段拦截引擎',
      btnEnableShim: '启用 Shim 守护',
      btnDisableShim: '停用 Shim 守护',
      btnRefresh: '刷新',
      shimModeLabel: '拦截模式',
      shimModeA: '模式 A：记录全部 + 高危弹窗',
      shimModeB: '模式 B：审批全部 AI 安装',
      shimActiveToolsLabel: '活跃工具垫片',
      shimManagedToolsLabel: '受管工具集',
      shimDirLabel: '垫片目录',
      shimShellRCLabel: 'Shell 配置文件',
      shimBinaryLabel: '拦截核心二进制',
      shimToggledOn: 'Shim 守护已启用',
      shimToggledOff: 'Shim 守护已停用',
      shimToggleFail: '切换 Shim 守护状态失败',
      simTitle: '策略模拟器',
      simSubtitle: '输入包管理命令以预演当前拦截策略、风险判定与弹窗触发结果',
      simCommandPlaceholder: '输入命令，例如 npx -y reqeusts',
      simEvaluateBtn: '评估策略',
      simForceAILabel: '模拟 AI 客户端调用',
      simEvalFail: '策略评估失败',
      simVerdictPrompt: '触发人工弹窗审批',
      simVerdictNoPrompt: '不触发弹窗',
      simVerdictRecord: '写入审计台账',
      simVerdictNoRecord: '不记录台账',
      simIsInstallOp: '安装操作',
      simGlobalScope: '全局安装',
      simCallerAI: 'AI 客户端',
      simCallerHuman: '人工终端',
      simPackagesLabel: '识别包名：',
      simReasonsLabel: '风险与策略判定依据',
      ledgerTitle: 'AI 安装审计台账',
      ledgerSubtitle: '记录受管工具拦截的每次安装尝试、进程调用链与人工审批决策',
      ledgerSearchPlaceholder: '搜索工具、包名、命令、AI 客户端或工作目录...',
      ledgerFilterAria: '筛选拦截决策',
      allDecisions: '全部决策',
      decAllowed: '直接放行',
      decApproved: '人工批准',
      decDenied: '人工拒绝',
      decTimeout: '超时拦截',
      decPolicy: '策略拦截',
      btnClearLedger: '清空台账',
      btnConfirmClearLedger: '确认清空？',
      ledgerClearedToast: 'AI 安装审计台账已清空',
      ledgerClearFail: '清空台账失败',
      colTime: '时间',
      colDecision: '决策',
      colCaller: '调用方',
      colToolPackages: '工具与目标包',
      colCommand: '执行命令',
      ledgerEmpty: '暂无匹配的拦截审计记录',
      inspKindLedger: '拦截审计事件',
      kvTool: '工具',
      kvCallerType: '调用方类型',
      kvAIAgent: 'AI 客户端',
      kvIsGlobal: '全局作用',
      kvDecision: '拦截决策',
      kvExitCode: '退出码',
      kvRolledBack: '已回滚',
      kvTimestamp: '记录时间',
      inspWorkingDir: '工作目录',
      inspProcessChain: '进程调用链',
      inspPackages: '目标软件包',
      inspReasons: '拦截判定原因',
      btnPreviewCleanup: '安全清理预览',
      cleanupModalTitle: '安全清理预演',
      cleanupModalSubtitle: '请核对将执行的隔离移动、配置裁剪或卸载操作，确认无误后再执行',
      closeCleanupModal: '关闭清理预演',
      btnCancel: '取消',
      btnConfirmCleanup: '确认执行清理',
      btnApplyingCleanup: '正在执行清理...',
      cleanupLoading: '正在生成安全清理预演方案...',
      cleanupItemCount: '待清理条目',
      cleanupReclaimSize: '预计释放空间',
      cleanupRestoreCap: '恢复保障',
      cleanupRestorable: '支持隔离备份一键还原',
      cleanupNotRestorable: '不可自动还原',
      cleanupEmptyPlan: '未找到可清理的目标条目',
      cleanupOpQuarantine: '隔离移动',
      cleanupOpEditConfig: '配置安全裁剪',
      cleanupOpUninstallCmd: '包管理器卸载',
      cleanupDoneToast: '安全清理已完成',
      cleanupDoneWithBackupFmt: '安全清理已完成，备份编号：{id}',
      cleanupFailToast: '执行清理失败',
      backupsDrawerTitle: '隔离备份与恢复',
      backupsDrawerSubtitle: '已清理的缓存、配置与技能会安全隔离保存，可随时一键还原',
      closeBackups: '关闭隔离备份面板',
      backupsEmpty: '暂无隔离备份记录',
      backupRestoredTag: '已恢复',
      btnRestoreBackup: '恢复备份',
      btnRestoringBackup: '正在恢复...',
      backupRestoreDoneToast: '备份已成功恢复',
      backupRestoreFail: '恢复备份失败',
      backupMetaFmt: '{count} 项 · {size} · {time}',
      tabSandbox: '沙箱与哨兵',
      sentinelTitle: '后台哨兵与 Canary 防线',
      sentinelSubtitle: '持续巡检持久化目录、Shell 启动脚本、AI 配置、SSH 文件及金丝雀诱饵',
      sentinelLoading: '检测中',
      sentinelRunning: '运行中',
      sentinelEnabledIdle: '已启用',
      sentinelDisabled: '未启用',
      phase3Unavailable: '当前后端未启用第三阶段沙箱与哨兵引擎',
      btnEnableSentinel: '启用后台哨兵',
      btnDisableSentinel: '停用后台哨兵',
      btnEnableCanary: '启用 Canary 诱饵',
      btnDisableCanary: '停用 Canary 诱饵',
      btnCheckSentinelNow: '立即巡检',
      sentinelStateLabel: '运行状态',
      sentinelWatchedLabel: '监控目标数',
      sentinelAlertsCountLabel: '告警总数',
      sentinelLastCheckLabel: '最近巡检',
      sentinelIntervalLabel: '巡检周期',
      sentinelIntervalFmt: '{sec} 秒',
      sentinelCanaryLabel: 'Canary 诱饵',
      sentinelCanaryOn: '已布防',
      sentinelCanaryOff: '未布防',
      sentinelPlistLabel: 'LaunchAgent 配置路径',
      sentinelCanaryPathLabel: 'Canary 诱饵路径',
      sentinelToggledOn: '后台哨兵已启用',
      sentinelToggledOff: '后台哨兵已停用',
      sentinelToggleFail: '切换后台哨兵失败',
      canaryToggledOn: 'Canary 诱饵防线已启用',
      canaryToggledOff: 'Canary 诱饵防线已停用',
      canaryToggleFail: '切换 Canary 诱饵失败',
      sentinelCheckNoneToast: '哨兵巡检完成，未发现异常变更',
      sentinelCheckFoundFmt: '哨兵巡检完成，发现 {count} 条新告警',
      sentinelCheckFail: '执行哨兵巡检失败',
      sandboxTitle: 'Seatbelt 内核沙箱围栏',
      sandboxSubtitle: '生成 macOS Seatbelt SBPL 隔离策略并实时验证文件与网络访问规则',
      sandboxPresetLabel: '策略预设',
      presetStandard: '标准隔离',
      presetStrict: '严格零信任',
      sandboxNetworkLabel: '网络权限',
      netOutbound: '允许出站',
      netLoopback: '仅本地回环',
      netNone: '完全断网',
      sandboxWorkDirPlaceholder: '允许读写的工作目录，例如 ~/Projects/demo',
      btnGenerateProfile: '生成 SBPL 策略',
      sandboxProfileUpdatedToast: 'Seatbelt SBPL 策略已更新',
      sandboxProfileFail: '生成 SBPL 策略失败',
      sandboxVerifierTitle: '沙箱访问规则验证器',
      sandboxVerifierSubtitle: '测试指定操作是否被当前 Seatbelt 策略允许',
      sandboxCheckOpAria: '操作类型',
      opFileRead: '读取文件',
      opFileWrite: '写入文件',
      opNetwork: '网络连接',
      sandboxCheckTargetPlaceholder: '输入目标路径或主机，例如 ~/.ssh/id_ed25519',
      btnVerifyAccess: '验证规则',
      sandboxCheckFail: '沙箱规则验证失败',
      sandboxVerdictAllowed: '允许访问',
      sandboxVerdictDenied: '拒绝访问',
      sandboxMatchedRuleLabel: '命中规则：',
      sbplViewerSummary: '查看生成的 SBPL 策略脚本',
      sbplDeniedCountFmt: '禁止路径 {count} 个',
      sbplWritableCountFmt: '可写目录 {count} 个',
      mcpSandboxTitle: 'MCP 内核沙箱一键纳管',
      mcpSandboxSubtitle: '为本地 stdio MCP 服务包裹 Seatbelt 沙箱执行器，隔离高危凭据与持久化写入',
      mcpWrapPresetLabel: '纳管预设：',
      mcpSandboxEmpty: '当前未发现可纳管的 MCP 服务资产',
      mcpWrappedBadge: '已沙箱纳管',
      mcpUnwrappedBadge: '裸奔运行',
      mcpIneligibleBadge: '暂不支持包裹',
      mcpOriginalCmdFmt: '原始命令：{cmd}',
      btnWrapMCP: '一键包裹沙箱',
      btnUnwrapMCP: '解除沙箱包裹',
      mcpWrapping: '正在包裹...',
      mcpUnwrapping: '正在解除...',
      mcpWrapSuccessToast: '已为 MCP 服务开启 Seatbelt 沙箱保护',
      mcpUnwrapSuccessToast: '已恢复 MCP 服务原始启动配置',
      mcpWrapFail: '操作 MCP 沙箱失败',
      sentinelAlertsTitle: '哨兵实时告警台账',
      sentinelAlertsSubtitle: '记录受监控核心文件变更、SHA-256 哈希对比与 Canary 触发事件，点击条目查看完整详情',
      sentinelSearchPlaceholder: '搜索告警标题、路径、类别或详情...',
      sentinelFilterAria: '筛选变更类型',
      allChangeTypes: '全部变更类型',
      chgCanary: 'Canary 触发',
      btnClearAlerts: '清空告警',
      btnConfirmClearAlerts: '确认清空？',
      sentinelAlertsClearedToast: '哨兵告警台账已清空',
      sentinelAlertsClearFail: '清空哨兵告警失败',
      colChangeType: '变更类型',
      colAlertTitle: '告警摘要',
      sentinelAlertsEmpty: '暂无匹配的哨兵安全告警',
      sentCatLaunchAgent: 'LaunchAgent',
      sentCatLaunchDaemon: 'LaunchDaemon',
      sentCatShellRC: 'Shell 启动脚本',
      sentCatMCPConfig: 'MCP 配置',
      sentCatSSHConfig: 'SSH 配置',
      sentCatCanary: 'Canary 诱饵',
      inspKindSentinelAlert: '哨兵安全告警',
      inspOldHash: '变更前 SHA-256',
      inspNewHash: '变更后 SHA-256',
    },
    en: {
      docTitle: 'RiskControl · macOS Endpoint & AI Risk Console',
      brandSub: '· macOS Endpoint & AI Risk Console',
      loadingHost: 'Loading host and scan status...',
      defaultHostMeta: 'macOS Local Endpoint',
      scoreTooltip: 'Overall Security Score',
      scoreLabel: 'Security Score',
      themeLabel: 'Appearance',
      themeSystem: 'System',
      themeLight: 'Light',
      themeDark: 'Dark',
      langLabel: 'Language',
      noScanRecord: 'No scan report yet',
      scanTimingFmt: 'Last scan: {time} · {ms} ms',
      btnRunScan: 'Scan Now',
      btnRunningScan: 'Scanning...',
      btnSaveBaseline: 'Save Baseline',
      navTabsAria: 'Sections',
      tabOverview: 'Overview & Baseline',
      tabPersistence: 'Persistence & Network',
      tabSoftware: 'Software & Dependencies',
      tabAI: 'AI Assets',
      tabCredentials: '1Password & Credentials',
      dimSectionTitle: 'Five-Domain Security Posture',
      dimSectionSubtitle: 'Health assessment across macOS persistence, software supply chain, AI assets, and credentials',
      dimLatentTitle: 'Latent Risk',
      dimLatentDesc: 'LaunchAgent, LaunchDaemon, Cron, listening ports, and network processes',
      dimSoftwareTitle: 'Software Sprawl',
      dimSoftwareDesc: 'macOS apps, Homebrew, npx shadow cache, and install hooks',
      dimSupplyTitle: 'AI Supply Chain',
      dimSupplyDesc: 'Unpinned dynamic execution and external transport exposure',
      dimShadowTitle: 'AI Shadow Assets',
      dimShadowDesc: 'MCP, Skill, Plugin, Hook, and Sidecar footprint',
      dimCredTitle: '1Password & Credentials',
      dimCredDesc: '1Password hardening, SSH hygiene, and plaintext secret checks',
      warningsTitle: 'Scan Warnings & Access Notices',
      warningsCountFmt: '{count} permission or read-access notices',
      baselineDiffTitle: 'Baseline Diff',
      baselineDiffDefaultSub: 'Changes since the latest saved baseline',
      baselineDiffNoneSub: 'No baseline saved yet. Confirm your environment is clean, then click Save Baseline.',
      baselineDiffCmpFmt: 'Compared against {id} ({time})',
      baselineDiffEmpty: 'No baseline diff data available',
      baselineDiffNoMatch: 'No matching changes against the current baseline',
      filterAll: 'All',
      diffAdded: 'Added',
      diffModified: 'Modified',
      diffRemoved: 'Removed',
      diffAddedCountFmt: 'Added {count}',
      diffModCountFmt: 'Modified {count}',
      diffRemCountFmt: 'Removed {count}',
      savedBaselinesTitle: 'Saved Baselines',
      savedBaselinesEmpty: 'No saved baselines',
      baselineItemFmt: '{id} · Score {score} · {count} items',
      topFindingsTitle: 'Top Findings',
      topFindingsSubtitle: 'Sorted by severity. Click any item to inspect full details and remediation.',
      filterRiskAria: 'Filter by severity',
      allLevels: 'All Levels',
      onlyCritical: 'Critical Only',
      onlyHigh: 'High Only',
      onlyMedium: 'Medium Only',
      onlyLow: 'Low Only',
      findingsEmpty: 'No findings match the current filter',
      inspectHint: 'Inspect',
      persistenceSearchPlaceholder: 'Search name, path, command, signer, or reason...',
      allCategories: 'All Categories',
      catUserLaunchAgent: 'User LaunchAgent',
      catSystemLaunchAgent: 'System LaunchAgent',
      catLaunchDaemon: 'LaunchDaemon',
      catCron: 'Cron Jobs',
      catShellRC: 'Shell Startup Scripts',
      catListeningPort: 'Listening Ports',
      catNetworkProcess: 'Network Processes',
      colRisk: 'Risk',
      colCategory: 'Category',
      colName: 'Name',
      colPath: 'Path',
      colSignature: 'Signature',
      colReason: 'Summary',
      persistenceEmpty: 'No matching persistence or network items found',
      signedLabel: 'Signed',
      unsignedLabel: 'Unsigned / Unknown',
      softwareSearchPlaceholder: 'Search name, version, path, or notes...',
      softwareHookOnly: 'Install hooks only',
      softwareStaleOnly: 'Stale only',
      ecoMacosApp: 'macOS Apps',
      ecoHomebrew: 'Homebrew',
      ecoHomebrewFormula: 'Homebrew Formula',
      ecoHomebrewCask: 'Homebrew Cask',
      ecoNpxCache: 'npx Cache',
      ecoNpmGlobal: 'npm Global',
      ecoUvPip: 'uv & pipx',
      ecoUvTool: 'uv Tool',
      ecoPipx: 'pipx',
      ecoLocalBin: '.local/bin',
      colNameVersion: 'Name & Version',
      colEcosystem: 'Ecosystem',
      colSize: 'Size',
      colStatusTags: 'Status Tags',
      colInstallPath: 'Install Path',
      softwareEmpty: 'No matching software or dependency records found',
      tagHook: 'Install Hook',
      tagStale: 'Stale',
      tagNormal: 'Normal',
      aiSearchPlaceholder: 'Search MCP, Skill, Plugin name, command, args, or env key...',
      aiUnpinnedOnly: 'Unpinned versions only',
      clientLabel: 'Client:',
      clientOther: 'Other',
      clientAgentsShared: 'Shared Agents',
      typeLabel: 'Type:',
      aiEmpty: 'No matching AI assets found',
      aiUnpinnedWarn: 'Unpinned supply-chain risk: remote dynamic fetch',
      aiEnvCountFmt: '{count} env keys',
      credTitle: '1Password Hardening, SSH Hygiene & Credentials',
      credSubtitle: 'All detected secrets are strictly masked and never persisted or transmitted in plaintext',
      credFilterAria: 'Filter by credential status',
      allStatuses: 'All Statuses',
      onlyFail: 'Failed Only',
      onlyWarn: 'Warnings Only',
      statusManual: 'Manual Verify',
      onlyPass: 'Passed Only',
      statusPass: 'Pass',
      statusWarn: 'Warn',
      statusFail: 'Fail',
      credEmpty: 'No credential checks match the current filter',
      policyTitle: 'Phase 2 · AI Interception Policy',
      policySubtitle: 'Configure interception rules for AI-driven installs and protected vault paths',
      policyUpdatedFmt: 'Last updated: {time}',
      modeATitle: 'Mode A: Record All AI Installs + Prompt High Risk',
      recommendedTag: 'Recommended',
      modeADesc: 'Automatically records all AI-initiated package installs, MCP registrations, and script runs, while prompting on unpinned supply-chain actions or protected path access.',
      modeBTitle: 'Mode B: Prompt All AI Installs',
      modeBDesc: 'Strict zero-trust mode: every AI-initiated software install, dynamic fetch, or persistence write requires explicit approval.',
      policyRecordAllLabel: 'Record all AI tool installations and dependency changes',
      policyPromptHighLabel: 'Prompt for approval on high-risk operations',
      protectedPathsTitle: 'Protected Vault Paths',
      protectedPathsSubtitle: 'Blocked from silent reads by unauthorized processes or AI extensions',
      addPathPlaceholder: 'Add protected path, e.g. ~/Library/Keychains or ~/.gnupg',
      btnAddPath: 'Add Path',
      btnRemovePath: 'Remove',
      protectedPathsEmpty: 'No protected paths configured',
      btnSavePolicy: 'Save Policy',
      authModalTitle: 'Access Token Required',
      authModalDesc: 'RiskControl console is bound to loopback only. Paste the Token printed in your terminal to establish a local session.',
      authTokenPlaceholder: 'Enter 64-character hex access token...',
      authSubmit: 'Verify & Continue',
      authRequiredErr: 'Access token required',
      authVerifyFailErr: 'Token verification failed',
      authInvalidErr: 'Invalid access token, please check and try again',
      reqFailFmt: 'Request failed ({status})',
      loadFailToast: 'Failed to load data',
      scanDoneToast: 'Security scan completed',
      scanFailToast: 'Scan failed',
      baselineSavedFmt: 'Saved baseline {id}',
      baselineSaveFail: 'Failed to save baseline',
      policySavedToast: 'AI interception policy saved',
      policySaveFail: 'Failed to save policy',
      langSwitchedFmt: 'Language switched to English',
      sevCritical: 'Critical',
      sevHigh: 'High',
      sevMedium: 'Medium',
      sevLow: 'Low',
      sevInfo: 'Info',
      domainPersistence: 'Persistence',
      domainSoftware: 'Software',
      domainAIAsset: 'AI Asset',
      domainFinding: 'Finding',
      closeInspector: 'Close inspector',
      copyBtn: 'Copy',
      copiedBtn: 'Copied',
      copiedToast: 'Copied to clipboard',
      copyFailToast: 'Copy failed; please copy manually',
      inspDescription: 'Description',
      inspPath: 'File Path',
      inspConfigPath: 'Config Path',
      inspCommand: 'Command & Arguments',
      inspHash: 'SHA-256 Digest',
      inspEvidence: 'Masked Evidence',
      inspDetail: 'Masked Check Detail',
      inspRemediation: 'Remediation',
      inspEnvKeys: 'Referenced Env Keys (names only, no secret values)',
      inspMetadata: 'Properties',
      inspKindFinding: 'Finding',
      inspKindPersistence: 'Persistence Item',
      inspKindSoftware: 'Software Asset',
      inspKindAI: 'AI Asset',
      inspKindCred: 'Credential Check',
      inspKindDiff: 'Baseline Diff Entry',
      kvScanner: 'Scanner',
      kvCategory: 'Category',
      kvEcosystem: 'Ecosystem',
      kvVersion: 'Version',
      kvSize: 'Size',
      kvModified: 'Last Modified',
      kvSigned: 'Code Signature',
      kvSigner: 'Signer',
      kvRunAtLoad: 'RunAtLoad',
      kvPID: 'PID',
      kvAddress: 'Address',
      kvClient: 'Client',
      kvAssetType: 'Asset Type',
      kvTransport: 'Transport',
      kvUnpinned: 'Version Pinning',
      kvInstallHook: 'Install Hook',
      kvStale: 'Activity',
      kvStatus: 'Status',
      kvChangeType: 'Change Type',
      kvDomain: 'Domain',
      valYes: 'Yes',
      valNo: 'No',
      valPinned: 'Pinned',
      valUnpinned: 'Unpinned (dynamic fetch)',
      valStale: 'Stale',
      valActive: 'Recent',
      valUnknown: 'Unknown',
      noReportYet: 'No scan report yet. Click Scan Now in the top-right corner.',
      tabGateway: 'Gateway & Ledger',
      btnPurgeNpxCache: 'Purge npx Caches',
      btnOpenBackups: 'Quarantine Backups',
      shimGuardTitle: 'Shim Guard & Live Interception',
      shimGuardSubtitle: 'Intercept and audit AI-initiated package installations through managed tool shims',
      shimLoading: 'Checking',
      shimEnabled: 'Enabled',
      shimDisabled: 'Disabled',
      shimUnavailable: 'Phase 2 gateway engine is unavailable in this backend',
      btnEnableShim: 'Enable Shim Guard',
      btnDisableShim: 'Disable Shim Guard',
      btnRefresh: 'Refresh',
      shimModeLabel: 'Intercept Mode',
      shimModeA: 'Mode A: Record All + Prompt High Risk',
      shimModeB: 'Mode B: Prompt All AI Installs',
      shimActiveToolsLabel: 'Active Shims',
      shimManagedToolsLabel: 'Managed Tools',
      shimDirLabel: 'Shim Directory',
      shimShellRCLabel: 'Shell RC Path',
      shimBinaryLabel: 'Gateway Binary',
      shimToggledOn: 'Shim Guard enabled',
      shimToggledOff: 'Shim Guard disabled',
      shimToggleFail: 'Failed to toggle Shim Guard',
      simTitle: 'Policy Simulator',
      simSubtitle: 'Simulate a package manager command to preview risk level, reasons, and prompt verdict',
      simCommandPlaceholder: 'Enter command, e.g. npx -y reqeusts',
      simEvaluateBtn: 'Evaluate',
      simForceAILabel: 'Simulate AI caller',
      simEvalFail: 'Failed to evaluate policy',
      simVerdictPrompt: 'Would Prompt User',
      simVerdictNoPrompt: 'No Prompt',
      simVerdictRecord: 'Would Record',
      simVerdictNoRecord: 'Not Recorded',
      simIsInstallOp: 'Install Op',
      simGlobalScope: 'Global Scope',
      simCallerAI: 'AI Caller',
      simCallerHuman: 'Human Caller',
      simPackagesLabel: 'Detected Packages:',
      simReasonsLabel: 'Risk & Policy Reasons',
      ledgerTitle: 'AI Install Audit Ledger',
      ledgerSubtitle: 'Records every intercepted install attempt, process chain, and approval decision',
      ledgerSearchPlaceholder: 'Search tool, package, command, AI agent, or directory...',
      ledgerFilterAria: 'Filter by decision',
      allDecisions: 'All Decisions',
      decAllowed: 'Allowed',
      decApproved: 'Approved by User',
      decDenied: 'Denied by User',
      decTimeout: 'Blocked (Timeout)',
      decPolicy: 'Blocked (Policy)',
      btnClearLedger: 'Clear Ledger',
      btnConfirmClearLedger: 'Confirm Clear?',
      ledgerClearedToast: 'Audit ledger cleared',
      ledgerClearFail: 'Failed to clear ledger',
      colTime: 'Time',
      colDecision: 'Decision',
      colCaller: 'Caller',
      colToolPackages: 'Tool & Packages',
      colCommand: 'Command',
      ledgerEmpty: 'No matching install audit records found',
      inspKindLedger: 'Audit Ledger Event',
      kvTool: 'Tool',
      kvCallerType: 'Caller Type',
      kvAIAgent: 'AI Agent',
      kvIsGlobal: 'Global Scope',
      kvDecision: 'Decision',
      kvExitCode: 'Exit Code',
      kvRolledBack: 'Rolled Back',
      kvTimestamp: 'Timestamp',
      inspWorkingDir: 'Working Directory',
      inspProcessChain: 'Process Chain',
      inspPackages: 'Target Packages',
      inspReasons: 'Intercept Reasons',
      btnPreviewCleanup: 'Preview Safe Cleanup',
      cleanupModalTitle: 'Safe Cleanup Dry-Run',
      cleanupModalSubtitle: 'Review the quarantine moves, config edits, or uninstall commands before applying',
      closeCleanupModal: 'Close cleanup preview',
      btnCancel: 'Cancel',
      btnConfirmCleanup: 'Confirm Cleanup',
      btnApplyingCleanup: 'Applying Cleanup...',
      cleanupLoading: 'Generating safe cleanup dry-run plan...',
      cleanupItemCount: 'Items',
      cleanupReclaimSize: 'Reclaimable Space',
      cleanupRestoreCap: 'Restore Support',
      cleanupRestorable: 'Restorable from backup',
      cleanupNotRestorable: 'Not auto-restorable',
      cleanupEmptyPlan: 'No cleanable items found for this request',
      cleanupOpQuarantine: 'Quarantine Move',
      cleanupOpEditConfig: 'Surgical Config Edit',
      cleanupOpUninstallCmd: 'Package Uninstall',
      cleanupDoneToast: 'Safe cleanup completed',
      cleanupDoneWithBackupFmt: 'Cleanup completed; backup ID: {id}',
      cleanupFailToast: 'Cleanup failed',
      backupsDrawerTitle: 'Quarantine Backups & Restore',
      backupsDrawerSubtitle: 'Quarantined caches, configs, and skills are preserved for one-click restore',
      closeBackups: 'Close quarantine backups',
      backupsEmpty: 'No quarantine backups found',
      backupRestoredTag: 'Restored',
      btnRestoreBackup: 'Restore',
      btnRestoringBackup: 'Restoring...',
      backupRestoreDoneToast: 'Backup restored successfully',
      backupRestoreFail: 'Failed to restore backup',
      backupMetaFmt: '{count} items · {size} · {time}',
      tabSandbox: 'Sandbox & Sentinel',
      sentinelTitle: 'Background Sentinel & Canary',
      sentinelSubtitle: 'Continuously watches persistence entries, shell startup scripts, AI configs, SSH files, and canary honeyfile',
      sentinelLoading: 'Checking',
      sentinelRunning: 'Running',
      sentinelEnabledIdle: 'Enabled',
      sentinelDisabled: 'Disabled',
      phase3Unavailable: 'Phase 3 sandbox and sentinel engine is unavailable in this backend',
      btnEnableSentinel: 'Enable Sentinel',
      btnDisableSentinel: 'Disable Sentinel',
      btnEnableCanary: 'Enable Canary',
      btnDisableCanary: 'Disable Canary',
      btnCheckSentinelNow: 'Check Now',
      sentinelStateLabel: 'Daemon State',
      sentinelWatchedLabel: 'Watched Targets',
      sentinelAlertsCountLabel: 'Total Alerts',
      sentinelLastCheckLabel: 'Last Check',
      sentinelIntervalLabel: 'Interval',
      sentinelIntervalFmt: '{sec}s',
      sentinelCanaryLabel: 'Canary Tripwire',
      sentinelCanaryOn: 'Armed',
      sentinelCanaryOff: 'Disarmed',
      sentinelPlistLabel: 'LaunchAgent Plist Path',
      sentinelCanaryPathLabel: 'Canary File Path',
      sentinelToggledOn: 'Background Sentinel enabled',
      sentinelToggledOff: 'Background Sentinel disabled',
      sentinelToggleFail: 'Failed to toggle Background Sentinel',
      canaryToggledOn: 'Canary tripwire enabled',
      canaryToggledOff: 'Canary tripwire disabled',
      canaryToggleFail: 'Failed to toggle Canary tripwire',
      sentinelCheckNoneToast: 'Sentinel check complete; no unauthorized changes detected',
      sentinelCheckFoundFmt: 'Sentinel check complete; {count} new alert(s) detected',
      sentinelCheckFail: 'Failed to run Sentinel check',
      sandboxTitle: 'Seatbelt Kernel Sandbox',
      sandboxSubtitle: 'Generate macOS Seatbelt SBPL isolation profiles and verify file and network rules',
      sandboxPresetLabel: 'Preset',
      presetStandard: 'Standard',
      presetStrict: 'Strict Zero-Trust',
      sandboxNetworkLabel: 'Network Mode',
      netOutbound: 'Outbound Allowed',
      netLoopback: 'Loopback Only',
      netNone: 'No Network',
      sandboxWorkDirPlaceholder: 'Writable workspace directory, e.g. ~/Projects/demo',
      btnGenerateProfile: 'Generate SBPL',
      sandboxProfileUpdatedToast: 'Seatbelt SBPL profile updated',
      sandboxProfileFail: 'Failed to generate SBPL profile',
      sandboxVerifierTitle: 'Sandbox Access Rule Verifier',
      sandboxVerifierSubtitle: 'Evaluate whether an operation is permitted by the current Seatbelt policy',
      sandboxCheckOpAria: 'Operation',
      opFileRead: 'File Read',
      opFileWrite: 'File Write',
      opNetwork: 'Network',
      sandboxCheckTargetPlaceholder: 'Target path or host, e.g. ~/.ssh/id_ed25519',
      btnVerifyAccess: 'Verify Rule',
      sandboxCheckFail: 'Failed to verify sandbox access',
      sandboxVerdictAllowed: 'Allowed',
      sandboxVerdictDenied: 'Denied',
      sandboxMatchedRuleLabel: 'Matched Rule:',
      sbplViewerSummary: 'View Generated SBPL Profile',
      sbplDeniedCountFmt: '{count} denied paths',
      sbplWritableCountFmt: '{count} writable dirs',
      mcpSandboxTitle: 'MCP Kernel Sandbox Protection',
      mcpSandboxSubtitle: 'Wrap local stdio MCP servers inside Seatbelt to block credential reads and persistence writes',
      mcpWrapPresetLabel: 'Wrap Preset:',
      mcpSandboxEmpty: 'No MCP server assets found',
      mcpWrappedBadge: 'Sandboxed',
      mcpUnwrappedBadge: 'Unwrapped',
      mcpIneligibleBadge: 'Not Eligible',
      mcpOriginalCmdFmt: 'Original: {cmd}',
      btnWrapMCP: 'Wrap in Sandbox',
      btnUnwrapMCP: 'Unwrap Sandbox',
      mcpWrapping: 'Wrapping...',
      mcpUnwrapping: 'Unwrapping...',
      mcpWrapSuccessToast: 'MCP server wrapped with Seatbelt sandbox',
      mcpUnwrapSuccessToast: 'MCP server restored to original command',
      mcpWrapFail: 'MCP sandbox operation failed',
      sentinelAlertsTitle: 'Sentinel Real-Time Alerts',
      sentinelAlertsSubtitle: 'Records watched file changes, SHA-256 digest diffs, and canary tripwire events; click a row to inspect',
      sentinelSearchPlaceholder: 'Search alert title, path, category, or detail...',
      sentinelFilterAria: 'Filter by change type',
      allChangeTypes: 'All Change Types',
      chgCanary: 'Canary Triggered',
      btnClearAlerts: 'Clear Alerts',
      btnConfirmClearAlerts: 'Confirm Clear?',
      sentinelAlertsClearedToast: 'Sentinel alerts cleared',
      sentinelAlertsClearFail: 'Failed to clear Sentinel alerts',
      colChangeType: 'Change Type',
      colAlertTitle: 'Alert Title',
      sentinelAlertsEmpty: 'No matching Sentinel alerts found',
      sentCatLaunchAgent: 'LaunchAgent',
      sentCatLaunchDaemon: 'LaunchDaemon',
      sentCatShellRC: 'Shell Startup',
      sentCatMCPConfig: 'MCP Config',
      sentCatSSHConfig: 'SSH Config',
      sentCatCanary: 'Canary Honeyfile',
      inspKindSentinelAlert: 'Sentinel Alert',
      inspOldHash: 'Previous SHA-256',
      inspNewHash: 'Current SHA-256',
    },
  };

  const state = {
    lang: 'zh-Hans',
    theme: 'system',
    report: null,
    baselines: [],
    policy: null,
    protectedPaths: [],
    activeTab: 'overview',
    diffFilter: 'all',
    findingRiskFilter: 'all',
    persistenceSearch: '',
    persistenceRisk: 'all',
    persistenceCat: 'all',
    softwareSearch: '',
    softwareEco: 'all',
    softwareHookOnly: false,
    softwareStaleOnly: false,
    aiSearch: '',
    aiClient: 'all',
    aiType: 'all',
    aiUnpinnedOnly: false,
    credStatus: 'all',
    selectedItem: null, // { kind, id, item }
    toastTimer: null,
    shimStatus: null,
    shimUnsupported: false,
    simEval: null,
    ledger: [],
    ledgerSearch: '',
    ledgerDecision: 'all',
    clearLedgerConfirmTimer: null,
    backups: [],
    cleanupReq: null,
    cleanupPlan: null,
    phase3Unsupported: false,
    sentinelStatus: null,
    sentinelAlerts: [],
    sentinelAlertSearch: '',
    sentinelAlertFilter: 'all',
    clearAlertsConfirmTimer: null,
    sandboxSpec: { preset: 'standard', network_mode: 'outbound', work_dir: '' },
    sandboxProfile: null,
    sandboxCheckResult: null,
    mcpSandboxList: [],
  };

  const CLEANABLE_SOFTWARE_ECO = new Set([
    'npx_cache', 'local_bin', 'uv_tool', 'pipx',
    'npm_global', 'homebrew_formula', 'homebrew_cask', 'macos_app',
  ]);

  const RISK_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

  function normalizeLang(raw) {
    const v = String(raw || '').trim().toLowerCase();
    if (v.startsWith('en')) return 'en';
    return 'zh-Hans';
  }

  function t(key, vars) {
    const dict = I18N[state.lang] || I18N['zh-Hans'];
    let str = dict[key] !== undefined ? dict[key] : (I18N['zh-Hans'][key] || key);
    if (vars) {
      Object.keys(vars).forEach((k) => {
        str = str.replaceAll(`{${k}}`, String(vars[k]));
      });
    }
    return str;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs).forEach((k) => node.setAttribute(k, String(attrs[k])));
    return node;
  }

  function createBadgeIcon(kind) {
    const svg = svgEl('svg', {
      class: 'sev-icon',
      viewBox: '0 0 16 16',
      width: '12',
      height: '12',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': '1.8',
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true',
    });
    if (kind === 'critical' || kind === 'fail') {
      svg.appendChild(svgEl('polygon', { points: '5.5 2 10.5 2 14 5.5 14 10.5 10.5 14 5.5 14 2 10.5 2 5.5' }));
      svg.appendChild(svgEl('line', { x1: '8', y1: '5', x2: '8', y2: '8.5' }));
      svg.appendChild(svgEl('circle', { cx: '8', cy: '11', r: '0.6', fill: 'currentColor' }));
    } else if (kind === 'high' || kind === 'warn') {
      svg.appendChild(svgEl('path', { d: 'M8 2.2 14.2 13H1.8Z' }));
      svg.appendChild(svgEl('line', { x1: '8', y1: '6.2', x2: '8', y2: '9.4' }));
      svg.appendChild(svgEl('circle', { cx: '8', cy: '11.3', r: '0.6', fill: 'currentColor' }));
    } else if (kind === 'medium') {
      svg.appendChild(svgEl('circle', { cx: '8', cy: '8', r: '6' }));
      svg.appendChild(svgEl('line', { x1: '8', y1: '5', x2: '8', y2: '8.5' }));
      svg.appendChild(svgEl('circle', { cx: '8', cy: '11', r: '0.6', fill: 'currentColor' }));
    } else if (kind === 'pass') {
      svg.appendChild(svgEl('circle', { cx: '8', cy: '8', r: '6' }));
      svg.appendChild(svgEl('path', { d: 'M5.3 8.2 7.2 10.1 10.8 6.2' }));
    } else if (kind === 'manual_verify') {
      svg.appendChild(svgEl('circle', { cx: '7.2', cy: '7.2', r: '4.5' }));
      svg.appendChild(svgEl('line', { x1: '10.6', y1: '10.6', x2: '13.8', y2: '13.8' }));
    } else {
      svg.appendChild(svgEl('circle', { cx: '8', cy: '8', r: '6' }));
      svg.appendChild(svgEl('line', { x1: '8', y1: '7.2', x2: '8', y2: '11' }));
      svg.appendChild(svgEl('circle', { cx: '8', cy: '5', r: '0.6', fill: 'currentColor' }));
    }
    return svg;
  }

  function riskLabel(level) {
    const lv = (level || 'info').toLowerCase();
    const map = {
      critical: t('sevCritical'),
      high: t('sevHigh'),
      medium: t('sevMedium'),
      low: t('sevLow'),
      info: t('sevInfo'),
    };
    return map[lv] || lv;
  }

  function riskBadge(level) {
    const lv = (level || 'info').toLowerCase();
    const badge = el('span', `badge badge-${lv}`);
    badge.appendChild(createBadgeIcon(lv));
    badge.appendChild(document.createTextNode(riskLabel(lv)));
    return badge;
  }

  function statusLabel(status) {
    const map = {
      pass: t('statusPass'),
      warn: t('statusWarn'),
      fail: t('statusFail'),
      manual_verify: t('statusManual'),
    };
    return map[status] || status;
  }

  function statusBadge(status) {
    const cls = status === 'manual_verify' ? 'badge-manual' : `badge-${status || 'info'}`;
    const badge = el('span', `badge ${cls}`);
    badge.appendChild(createBadgeIcon(status));
    badge.appendChild(document.createTextNode(statusLabel(status)));
    return badge;
  }

  function persistCatLabel(cat) {
    const map = {
      user_launch_agent: t('catUserLaunchAgent'),
      system_launch_agent: t('catSystemLaunchAgent'),
      launch_daemon: t('catLaunchDaemon'),
      cron: t('catCron'),
      shell_rc: t('catShellRC'),
      listening_port: t('catListeningPort'),
      network_process: t('catNetworkProcess'),
    };
    return map[cat] || cat;
  }

  function ecoLabel(eco) {
    const map = {
      macos_app: t('ecoMacosApp'),
      homebrew_formula: t('ecoHomebrewFormula'),
      homebrew_cask: t('ecoHomebrewCask'),
      npm_global: t('ecoNpmGlobal'),
      npx_cache: t('ecoNpxCache'),
      uv_tool: t('ecoUvTool'),
      pipx: t('ecoPipx'),
      local_bin: t('ecoLocalBin'),
    };
    return map[eco] || eco;
  }

  function aiClientLabel(client) {
    const map = {
      antigravity: 'Antigravity',
      claude: 'Claude',
      cursor: 'Cursor',
      codex: 'Codex',
      windsurf: 'Windsurf',
      agents_shared: t('clientAgentsShared'),
    };
    return map[client] || client;
  }

  function aiTypeLabel(assetType) {
    const map = {
      mcp_server: 'MCP',
      skill: 'Skill',
      plugin: 'Plugin',
      hook: 'Hook',
      sidecar: 'Sidecar',
    };
    return map[assetType] || assetType;
  }

  function diffLabel(changeType) {
    const map = {
      added: t('diffAdded'),
      modified: t('diffModified'),
      removed: t('diffRemoved'),
    };
    return map[changeType] || changeType;
  }

  function domainLabel(domain) {
    const map = {
      persistence: t('domainPersistence'),
      software: t('domainSoftware'),
      ai_asset: t('domainAIAsset'),
      finding: t('domainFinding'),
    };
    return map[domain] || domain;
  }

  function formatTime(iso) {
    if (!iso) return '-';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    const locale = state.lang === 'en' ? 'en-US' : 'zh-CN';
    return d.toLocaleString(locale, { hour12: false });
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return '-';
    const units = ['B', 'KB', 'MB', 'GB'];
    let idx = 0;
    let val = bytes;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
  }

  function showToast(msg, isError) {
    const toast = document.getElementById('toast');
    toast.textContent = msg;
    toast.classList.remove('hidden', 'error');
    if (isError) toast.classList.add('error');
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => toast.classList.add('hidden'), 3600);
  }

  function applyTheme(theme) {
    const valid = ['system', 'light', 'dark'].includes(theme) ? theme : 'system';
    state.theme = valid;
    try {
      localStorage.setItem(THEME_STORAGE_KEY, valid);
    } catch (_) {
      // Ignore storage failures
    }
    if (valid === 'system') {
      document.documentElement.removeAttribute('data-theme');
    } else {
      document.documentElement.setAttribute('data-theme', valid);
    }
    document.querySelectorAll('#themeSwitcher .seg-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.themeOpt === valid);
    });
  }

  function applyStaticTranslations() {
    document.documentElement.lang = state.lang;
    document.title = t('docTitle');

    document.querySelectorAll('[data-i18n]').forEach((node) => {
      const key = node.getAttribute('data-i18n');
      if (key) node.textContent = t(key);
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
      const key = node.getAttribute('data-i18n-placeholder');
      if (key) node.setAttribute('placeholder', t(key));
    });
    document.querySelectorAll('[data-i18n-title]').forEach((node) => {
      const key = node.getAttribute('data-i18n-title');
      if (key) node.setAttribute('title', t(key));
    });
    document.querySelectorAll('[data-i18n-aria]').forEach((node) => {
      const key = node.getAttribute('data-i18n-aria');
      if (key) node.setAttribute('aria-label', t(key));
    });
    document.querySelectorAll('#langSwitcher .seg-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.langOpt === state.lang);
    });
  }

  async function apiFetch(path, options = {}) {
    const resp = await fetch(path, {
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
      ...options,
    });
    if (resp.status === 401) {
      showAuthModal();
      throw new Error(`${t('authRequiredErr')} (401)`);
    }
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (_) {
      data = null;
    }
    if (!resp.ok) {
      const errMsg = (data && data.error) ? data.error : t('reqFailFmt', { status: resp.status });
      const err = new Error(errMsg);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  function showAuthModal() {
    document.getElementById('authModal').classList.remove('hidden');
    document.getElementById('authTokenInput').focus();
  }

  function hideAuthModal() {
    document.getElementById('authModal').classList.add('hidden');
    document.getElementById('authError').classList.add('hidden');
  }

  async function loadAll() {
    try {
      const policy = await apiFetch('/api/policy');
      state.policy = policy;
      state.protectedPaths = Array.isArray(policy?.protected_paths) ? [...policy.protected_paths] : [];

      let savedLang = '';
      try {
        savedLang = localStorage.getItem(LANG_STORAGE_KEY) || '';
      } catch (_) {
        savedLang = '';
      }
      state.lang = policy?.language ? normalizeLang(policy.language) : normalizeLang(savedLang || 'zh-Hans');
      applyStaticTranslations();

      const langParam = encodeURIComponent(state.lang);
      const [
        reportResult,
        baselinesResult,
        shimResult,
        ledgerResult,
        backupsResult,
        sentinelStatusResult,
        sentinelAlertsResult,
        mcpSandboxResult,
        sandboxProfileResult,
      ] = await Promise.allSettled([
        apiFetch(`/api/report?lang=${langParam}`),
        apiFetch('/api/baselines'),
        apiFetch('/api/shim/status'),
        apiFetch('/api/ledger?limit=200'),
        apiFetch('/api/cleanup/backups'),
        apiFetch(`/api/sentinel/status?lang=${langParam}`),
        apiFetch('/api/sentinel/alerts?limit=200'),
        apiFetch(`/api/sandbox/mcp?lang=${langParam}`),
        apiFetch(`/api/sandbox/profile?lang=${langParam}`, {
          method: 'POST',
          body: JSON.stringify(state.sandboxSpec),
        }),
      ]);

      if (reportResult.status === 'fulfilled') {
        state.report = reportResult.value;
      } else if (reportResult.reason && reportResult.reason.status === 404) {
        state.report = null;
      } else if (reportResult.reason) {
        throw reportResult.reason;
      }

      if (baselinesResult.status === 'fulfilled') {
        state.baselines = Array.isArray(baselinesResult.value) ? baselinesResult.value : [];
      }

      if (shimResult.status === 'fulfilled') {
        state.shimStatus = shimResult.value;
        state.shimUnsupported = false;
      } else if (shimResult.reason && shimResult.reason.status === 501) {
        state.shimStatus = null;
        state.shimUnsupported = true;
      }

      if (ledgerResult.status === 'fulfilled') {
        state.ledger = Array.isArray(ledgerResult.value) ? ledgerResult.value : [];
      } else if (ledgerResult.reason && ledgerResult.reason.status === 501) {
        state.ledger = [];
      }

      if (backupsResult.status === 'fulfilled') {
        state.backups = Array.isArray(backupsResult.value) ? backupsResult.value : [];
      } else if (backupsResult.reason && backupsResult.reason.status === 501) {
        state.backups = [];
      }

      if (sentinelStatusResult.status === 'fulfilled') {
        state.sentinelStatus = sentinelStatusResult.value;
        state.phase3Unsupported = false;
      } else if (sentinelStatusResult.reason && sentinelStatusResult.reason.status === 501) {
        state.sentinelStatus = null;
        state.phase3Unsupported = true;
      }

      if (sentinelAlertsResult.status === 'fulfilled') {
        state.sentinelAlerts = Array.isArray(sentinelAlertsResult.value) ? sentinelAlertsResult.value : [];
      } else if (sentinelAlertsResult.reason && sentinelAlertsResult.reason.status === 501) {
        state.sentinelAlerts = [];
      }

      if (mcpSandboxResult.status === 'fulfilled') {
        state.mcpSandboxList = Array.isArray(mcpSandboxResult.value) ? mcpSandboxResult.value : [];
      } else if (mcpSandboxResult.reason && mcpSandboxResult.reason.status === 501) {
        state.mcpSandboxList = [];
      }

      if (sandboxProfileResult.status === 'fulfilled') {
        state.sandboxProfile = sandboxProfileResult.value;
      } else if (sandboxProfileResult.reason && sandboxProfileResult.reason.status === 501) {
        state.sandboxProfile = null;
      }

      hideAuthModal();
      renderAll();
    } catch (err) {
      if (!String(err.message).includes('401')) {
        showToast(err.message || t('loadFailToast'), true);
      }
    }
  }

  function renderAll() {
    renderTopbar();
    renderOverview();
    renderPersistence();
    renderSoftware();
    renderAI();
    renderCredentials();
    renderPolicy();
    renderGateway();
    renderSandboxAndSentinel();
    renderBackupsDrawer();
    refreshInspectorSelection();
  }

  function renderTopbar() {
    const r = state.report;
    if (!r) {
      document.getElementById('hostMeta').textContent = t('noReportYet');
      document.getElementById('scanTiming').textContent = t('noScanRecord');
      return;
    }

    const hostParts = [r.hostname, r.os_version, r.arch].filter(Boolean);
    document.getElementById('hostMeta').textContent = hostParts.length ? hostParts.join(' · ') : t('defaultHostMeta');

    const summary = r.summary || {};
    const score = typeof summary.security_score === 'number' ? Math.max(0, Math.min(100, summary.security_score)) : 0;
    document.getElementById('scoreValue').textContent = String(score);

    const circumference = 2 * Math.PI * 23;
    const offset = circumference * (1 - score / 100);
    const ring = document.getElementById('scoreRingFg');
    ring.style.strokeDasharray = circumference.toFixed(2);
    ring.style.strokeDashoffset = offset.toFixed(2);
    ring.style.stroke = score >= 80 ? 'var(--pass)' : score >= 60 ? 'var(--medium)' : 'var(--critical)';

    document.getElementById('countCritical').textContent = String(summary.critical_count || 0);
    document.getElementById('countHigh').textContent = String(summary.high_count || 0);
    document.getElementById('countMedium').textContent = String(summary.medium_count || 0);
    document.getElementById('countLow').textContent = String(summary.low_count || 0);

    document.getElementById('scanTiming').textContent = t('scanTimingFmt', {
      time: formatTime(r.generated_at),
      ms: r.duration_ms || 0,
    });

    document.getElementById('tabCountFindings').textContent = String((r.findings || []).length);
    document.getElementById('tabCountPersistence').textContent = String((r.persistence_items || []).length);
    document.getElementById('tabCountSoftware').textContent = String((r.software_assets || []).length);
    document.getElementById('tabCountAI').textContent = String((r.ai_assets || []).length);
    document.getElementById('tabCountCreds').textContent = String((r.credential_checks || []).length);
  }

  function makeClickable(node, kind, id, item) {
    node.classList.add('is-clickable');
    node.tabIndex = 0;
    if (state.selectedItem && state.selectedItem.kind === kind && state.selectedItem.id === id) {
      node.classList.add('is-selected');
    }
    const activate = () => openInspector(kind, id, item);
    node.addEventListener('click', activate);
    node.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        activate();
      }
    });
  }

  function renderOverview() {
    const dimGrid = document.getElementById('dimensionGrid');
    clear(dimGrid);
    const r = state.report;
    const byDim = (r && r.summary && r.summary.by_dimension) || {};

    const dims = [
      { key: 'latent_risk', title: t('dimLatentTitle'), desc: t('dimLatentDesc') },
      { key: 'software_sprawl', title: t('dimSoftwareTitle'), desc: t('dimSoftwareDesc') },
      { key: 'ai_supply_chain', title: t('dimSupplyTitle'), desc: t('dimSupplyDesc') },
      { key: 'ai_shadow_assets', title: t('dimShadowTitle'), desc: t('dimShadowDesc') },
      { key: 'credential_safety', title: t('dimCredTitle'), desc: t('dimCredDesc') },
    ];

    dims.forEach((dim) => {
      const val = typeof byDim[dim.key] === 'number' ? Math.max(0, Math.min(100, byDim[dim.key])) : 100;
      const card = el('div', 'dim-card');
      const top = el('div', 'dim-top');
      top.appendChild(el('span', 'dim-name', dim.title));
      const scoreEl = el('span', 'dim-score', String(val));
      scoreEl.style.color = val >= 80 ? 'var(--pass)' : val >= 60 ? 'var(--medium)' : 'var(--critical)';
      top.appendChild(scoreEl);
      card.appendChild(top);

      const bar = el('div', 'dim-bar');
      const fill = el('div', 'dim-bar-fill');
      fill.style.width = `${val}%`;
      fill.style.background = val >= 80 ? 'var(--pass)' : val >= 60 ? 'var(--medium)' : 'var(--critical)';
      bar.appendChild(fill);
      card.appendChild(bar);
      card.appendChild(el('div', 'dim-desc', dim.desc));
      dimGrid.appendChild(card);
    });

    if (!r) {
      document.getElementById('warningsBlock').classList.add('hidden');
      const diffList = document.getElementById('baselineDiffList');
      clear(diffList);
      diffList.appendChild(el('div', 'empty-state', t('noReportYet')));
      const findingsList = document.getElementById('findingsList');
      clear(findingsList);
      findingsList.appendChild(el('div', 'empty-state', t('noReportYet')));
      return;
    }

    // Warnings
    const warnings = r.warnings || [];
    const warnBlock = document.getElementById('warningsBlock');
    const warnList = document.getElementById('warningsList');
    clear(warnList);
    if (warnings.length > 0) {
      warnBlock.classList.remove('hidden');
      document.getElementById('warningsCountLabel').textContent = t('warningsCountFmt', { count: warnings.length });
      warnings.forEach((w) => {
        const row = el('div', 'warning-item');
        row.appendChild(el('span', 'tag', w.scanner || 'scanner'));
        if (w.path) row.appendChild(el('code', '', w.path));
        row.appendChild(el('span', '', w.message || ''));
        warnList.appendChild(row);
      });
    } else {
      warnBlock.classList.add('hidden');
    }

    // Baseline Diff
    const diff = r.baseline_diff || {};
    const sub = document.getElementById('baselineSubtitle');
    const diffPills = document.getElementById('diffSummaryPills');
    const diffList = document.getElementById('baselineDiffList');
    clear(diffPills);
    clear(diffList);

    if (!diff.has_baseline) {
      sub.textContent = t('baselineDiffNoneSub');
      diffList.appendChild(el('div', 'empty-state', t('baselineDiffEmpty')));
    } else {
      sub.textContent = t('baselineDiffCmpFmt', {
        id: diff.baseline_id || '',
        time: formatTime(diff.baseline_time),
      });
      diffPills.append(
        el('span', 'badge badge-high', t('diffAddedCountFmt', { count: diff.added_count || 0 })),
        el('span', 'badge badge-medium', t('diffModCountFmt', { count: diff.modified_count || 0 })),
        el('span', 'badge badge-info', t('diffRemCountFmt', { count: diff.removed_count || 0 })),
      );

      const entries = (diff.entries || []).filter((e) => state.diffFilter === 'all' || e.change_type === state.diffFilter);
      if (entries.length === 0) {
        diffList.appendChild(el('div', 'empty-state', t('baselineDiffNoMatch')));
      } else {
        entries.forEach((entry, idx) => {
          const card = el('div', 'item-card');
          const head = el('div', 'item-card-head');
          const title = el('div', 'item-title');
          const badgeCls = entry.change_type === 'added' ? 'badge-high' : entry.change_type === 'modified' ? 'badge-medium' : 'badge-info';
          title.appendChild(el('span', `badge ${badgeCls}`, diffLabel(entry.change_type)));
          title.appendChild(el('span', 'tag', domainLabel(entry.domain)));
          title.appendChild(el('span', '', entry.name || entry.id));
          head.appendChild(title);
          head.appendChild(el('span', 'inspect-hint', t('inspectHint')));
          card.appendChild(head);
          if (entry.path) card.appendChild(el('div', 'item-meta-clamp mono', entry.path));
          makeClickable(card, 'diff', `${entry.domain}:${entry.id}:${idx}`, entry);
          diffList.appendChild(card);
        });
      }
    }

    // Saved baselines history
    const histEl = document.getElementById('baselinesHistory');
    clear(histEl);
    if (state.baselines.length === 0) {
      histEl.appendChild(el('span', 'muted', t('savedBaselinesEmpty')));
    } else {
      state.baselines.slice(0, 6).forEach((b) => {
        histEl.appendChild(el('span', 'tag', t('baselineItemFmt', {
          id: b.id,
          score: b.score,
          count: b.item_count,
        })));
      });
    }

    // Top Findings (progressive disclosure: concise card -> inspector)
    const findingsList = document.getElementById('findingsList');
    clear(findingsList);
    const sorted = [...(r.findings || [])]
      .filter((f) => state.findingRiskFilter === 'all' || f.risk_level === state.findingRiskFilter)
      .sort((a, b) => (RISK_ORDER[a.risk_level] ?? 9) - (RISK_ORDER[b.risk_level] ?? 9));

    if (sorted.length === 0) {
      findingsList.appendChild(el('div', 'empty-state', t('findingsEmpty')));
    } else {
      sorted.forEach((f, idx) => {
        const card = el('div', 'item-card');
        const head = el('div', 'item-card-head');
        const title = el('div', 'item-title');
        title.appendChild(riskBadge(f.risk_level));
        title.appendChild(el('span', '', f.title));
        head.appendChild(title);
        head.appendChild(el('span', 'inspect-hint', t('inspectHint')));
        card.appendChild(head);

        const summaryText = f.path || f.description || '';
        if (summaryText) {
          card.appendChild(el('div', f.path ? 'item-meta-clamp mono' : 'item-meta-clamp', summaryText));
        }
        makeClickable(card, 'finding', f.id || `finding-${idx}`, f);
        findingsList.appendChild(card);
      });
    }
  }

  function renderPersistence() {
    const tbody = document.getElementById('persistenceTbody');
    clear(tbody);
    const items = (state.report?.persistence_items || []).filter((item) => {
      if (state.persistenceRisk !== 'all' && item.risk_level !== state.persistenceRisk) return false;
      if (state.persistenceCat !== 'all' && item.category !== state.persistenceCat) return false;
      if (state.persistenceSearch) {
        const q = state.persistenceSearch.toLowerCase();
        const hay = [item.name, item.path, item.command, item.signer, item.reason, item.category, item.address]
          .filter(Boolean).join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    }).sort((a, b) => (RISK_ORDER[a.risk_level] ?? 9) - (RISK_ORDER[b.risk_level] ?? 9));

    if (items.length === 0) {
      const tr = el('tr');
      const td = el('td', 'empty-state', t('persistenceEmpty'));
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    items.forEach((item, idx) => {
      const tr = el('tr');

      const tdRisk = el('td');
      tdRisk.appendChild(riskBadge(item.risk_level));
      tr.appendChild(tdRisk);

      const tdCat = el('td');
      tdCat.appendChild(el('span', 'tag', persistCatLabel(item.category)));
      tr.appendChild(tdCat);

      const tdName = el('td');
      tdName.appendChild(el('div', 'cell-main', item.name));
      const extras = [];
      if (item.run_at_load) extras.push('RunAtLoad');
      if (item.pid) extras.push(`PID ${item.pid}`);
      if (item.address) extras.push(item.address);
      if (extras.length) tdName.appendChild(el('div', 'cell-sub mono', extras.join(' · ')));
      tr.appendChild(tdName);

      const tdPath = el('td');
      tdPath.appendChild(el('div', 'cell-ellipsis mono', item.path || '-'));
      tr.appendChild(tdPath);

      const tdSig = el('td');
      if (item.signed) {
        tdSig.appendChild(el('span', 'tag tag-signed', t('signedLabel')));
      } else {
        tdSig.appendChild(el('span', 'tag tag-unsigned', t('unsignedLabel')));
      }
      tr.appendChild(tdSig);

      const tdReason = el('td');
      tdReason.appendChild(el('div', 'cell-ellipsis', item.reason || '-'));
      tr.appendChild(tdReason);

      makeClickable(tr, 'persistence', item.id || `persist-${idx}`, item);
      tbody.appendChild(tr);
    });
  }

  function matchEco(eco, filter) {
    if (filter === 'all') return true;
    if (filter === 'homebrew') return eco === 'homebrew_formula' || eco === 'homebrew_cask';
    if (filter === 'uv_pip') return eco === 'uv_tool' || eco === 'pipx';
    return eco === filter;
  }

  function renderSoftware() {
    const tbody = document.getElementById('softwareTbody');
    clear(tbody);
    const items = (state.report?.software_assets || []).filter((item) => {
      if (!matchEco(item.ecosystem, state.softwareEco)) return false;
      if (state.softwareHookOnly && !item.has_install_hook) return false;
      if (state.softwareStaleOnly && !item.stale) return false;
      if (state.softwareSearch) {
        const q = state.softwareSearch.toLowerCase();
        const hay = [item.name, item.version, item.path, item.notes, item.ecosystem].filter(Boolean).join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    }).sort((a, b) => (RISK_ORDER[a.risk_level] ?? 9) - (RISK_ORDER[b.risk_level] ?? 9));

    if (items.length === 0) {
      const tr = el('tr');
      const td = el('td', 'empty-state', t('softwareEmpty'));
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    items.forEach((item, idx) => {
      const tr = el('tr');

      const tdRisk = el('td');
      tdRisk.appendChild(riskBadge(item.risk_level));
      tr.appendChild(tdRisk);

      const tdName = el('td');
      tdName.appendChild(el('div', 'cell-main', item.name));
      if (item.version) tdName.appendChild(el('div', 'cell-sub mono', `v${item.version}`));
      tr.appendChild(tdName);

      const tdEco = el('td');
      tdEco.appendChild(el('span', 'tag', ecoLabel(item.ecosystem)));
      tr.appendChild(tdEco);

      tr.appendChild(el('td', 'mono', formatBytes(item.size_bytes)));

      const tdTags = el('td');
      const tagRow = el('div', 'tag-row');
      if (item.has_install_hook) tagRow.appendChild(el('span', 'tag tag-hook', t('tagHook')));
      if (item.stale) tagRow.appendChild(el('span', 'tag tag-stale', t('tagStale')));
      if (item.signed === true) tagRow.appendChild(el('span', 'tag tag-signed', t('signedLabel')));
      if (item.signed === false) tagRow.appendChild(el('span', 'tag tag-unsigned', t('unsignedLabel')));
      if (tagRow.childElementCount === 0) tagRow.appendChild(el('span', 'muted', t('tagNormal')));
      tdTags.appendChild(tagRow);
      tr.appendChild(tdTags);

      const tdPath = el('td');
      tdPath.appendChild(el('div', 'cell-ellipsis mono', item.path || '-'));
      tr.appendChild(tdPath);

      makeClickable(tr, 'software', item.id || `sw-${idx}`, item);
      tbody.appendChild(tr);
    });
  }

  function matchClient(client, filter) {
    if (filter === 'all') return true;
    const known = ['antigravity', 'claude', 'cursor', 'codex'];
    if (filter === 'other') return !known.includes(client);
    return client === filter;
  }

  function renderAI() {
    const grid = document.getElementById('aiAssetsGrid');
    clear(grid);
    const items = (state.report?.ai_assets || []).filter((item) => {
      if (!matchClient(item.client, state.aiClient)) return false;
      if (state.aiType !== 'all' && item.asset_type !== state.aiType) return false;
      if (state.aiUnpinnedOnly && !item.unpinned) return false;
      if (state.aiSearch) {
        const q = state.aiSearch.toLowerCase();
        const hay = [
          item.name, item.client, item.asset_type, item.config_path,
          item.command, ...(item.args || []), ...(item.env_keys || []), item.notes,
        ].filter(Boolean).join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    }).sort((a, b) => (RISK_ORDER[a.risk_level] ?? 9) - (RISK_ORDER[b.risk_level] ?? 9));

    if (items.length === 0) {
      grid.appendChild(el('div', 'card empty-state', t('aiEmpty')));
      return;
    }

    items.forEach((item, idx) => {
      const card = el('div', 'ai-card');

      const head = el('div', 'ai-card-head');
      const title = el('div', 'item-title');
      title.appendChild(riskBadge(item.risk_level));
      title.appendChild(el('span', '', item.name));
      head.appendChild(title);

      const tags = el('div', 'tag-row');
      tags.appendChild(el('span', 'tag', aiClientLabel(item.client)));
      tags.appendChild(el('span', 'tag', aiTypeLabel(item.asset_type)));
      if (item.transport) tags.appendChild(el('span', 'tag', item.transport.toUpperCase()));
      head.appendChild(tags);
      card.appendChild(head);

      if (item.unpinned) {
        const warnRow = el('div', 'tag-row');
        warnRow.appendChild(el('span', 'tag tag-unpinned', t('aiUnpinnedWarn')));
        card.appendChild(warnRow);
      }

      if (item.command || (item.args && item.args.length)) {
        const cmdStr = [item.command, ...(item.args || [])].filter(Boolean).join(' ');
        card.appendChild(el('div', 'ai-cmd-box', cmdStr));
      }

      const footer = el('div', 'item-card-head');
      if (item.config_path) {
        footer.appendChild(el('div', 'item-meta-clamp mono', item.config_path));
      } else {
        footer.appendChild(el('div', 'item-meta-clamp', item.notes || ''));
      }
      if (item.env_keys && item.env_keys.length > 0) {
        footer.appendChild(el('span', 'tag tag-env', t('aiEnvCountFmt', { count: item.env_keys.length })));
      } else {
        footer.appendChild(el('span', 'inspect-hint', t('inspectHint')));
      }
      card.appendChild(footer);

      makeClickable(card, 'ai', item.id || `ai-${idx}`, item);
      grid.appendChild(card);
    });
  }

  function renderCredentials() {
    const list = document.getElementById('credChecksList');
    clear(list);
    const checks = (state.report?.credential_checks || []).filter((c) => {
      return state.credStatus === 'all' || c.status === state.credStatus;
    });

    if (checks.length === 0) {
      list.appendChild(el('div', 'empty-state', t('credEmpty')));
      return;
    }

    const statusOrder = { fail: 0, warn: 1, manual_verify: 2, pass: 3 };
    checks.sort((a, b) => (statusOrder[a.status] ?? 9) - (statusOrder[b.status] ?? 9));

    checks.forEach((c, idx) => {
      const card = el('div', 'item-card');
      const head = el('div', 'item-card-head');
      const title = el('div', 'item-title');
      title.appendChild(statusBadge(c.status));
      title.appendChild(riskBadge(c.risk_level));
      title.appendChild(el('span', '', c.title));
      head.appendChild(title);
      head.appendChild(el('span', 'inspect-hint', t('inspectHint')));
      card.appendChild(head);

      if (c.detail) card.appendChild(el('div', 'item-meta-clamp mono', c.detail));
      makeClickable(card, 'cred', c.id || `cred-${idx}`, c);
      list.appendChild(card);
    });
  }

  function renderPolicy() {
    const p = state.policy;
    if (!p) return;

    const mode = p.intercept_mode === 'B' ? 'B' : 'A';
    document.getElementById('modeRadioA').checked = mode === 'A';
    document.getElementById('modeRadioB').checked = mode === 'B';
    document.getElementById('modeCardA').classList.toggle('selected', mode === 'A');
    document.getElementById('modeCardB').classList.toggle('selected', mode === 'B');

    document.getElementById('policyRecordAll').checked = Boolean(p.record_all_ai);
    document.getElementById('policyPromptHigh').checked = Boolean(p.prompt_high_risk);

    if (p.updated_at) {
      document.getElementById('policyUpdatedLabel').textContent = t('policyUpdatedFmt', { time: formatTime(p.updated_at) });
    } else {
      document.getElementById('policyUpdatedLabel').textContent = t('policySubtitle');
    }
    renderProtectedPaths();
  }

  function renderProtectedPaths() {
    const ul = document.getElementById('protectedPathsList');
    clear(ul);
    if (state.protectedPaths.length === 0) {
      ul.appendChild(el('li', 'empty-state', t('protectedPathsEmpty')));
      return;
    }
    state.protectedPaths.forEach((pathVal, idx) => {
      const li = el('li', 'protected-path-item');
      li.appendChild(el('code', '', pathVal));
      const btn = el('button', 'btn-icon-remove', t('btnRemovePath'));
      btn.type = 'button';
      btn.addEventListener('click', () => {
        state.protectedPaths.splice(idx, 1);
        renderProtectedPaths();
      });
      li.appendChild(btn);
      ul.appendChild(li);
    });
  }

  async function copyToClipboard(text, btnEl) {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      if (btnEl) {
        const prev = btnEl.textContent;
        btnEl.textContent = t('copiedBtn');
        setTimeout(() => { btnEl.textContent = prev; }, 1400);
      }
      showToast(t('copiedToast'));
    } catch (_) {
      showToast(t('copyFailToast'), true);
    }
  }

  function addInspectorCodeSection(container, label, value, copyable) {
    if (!value) return;
    const sec = el('div', 'inspector-section');
    const head = el('div', 'inspector-section-head');
    head.appendChild(el('span', 'inspector-label', label));
    if (copyable) {
      const btn = el('button', 'btn-copy', t('copyBtn'));
      btn.type = 'button';
      btn.addEventListener('click', () => copyToClipboard(value, btn));
      head.appendChild(btn);
    }
    sec.appendChild(head);
    sec.appendChild(el('div', 'inspector-code-box', value));
    container.appendChild(sec);
  }

  function addInspectorTextSection(container, label, value) {
    if (!value) return;
    const sec = el('div', 'inspector-section');
    sec.appendChild(el('span', 'inspector-label', label));
    sec.appendChild(el('div', 'inspector-text', value));
    container.appendChild(sec);
  }

  function addInspectorKVGrid(container, pairs) {
    const valid = pairs.filter(([, v]) => v !== undefined && v !== null && String(v) !== '');
    if (valid.length === 0) return;
    const sec = el('div', 'inspector-section');
    sec.appendChild(el('span', 'inspector-label', t('inspMetadata')));
    const grid = el('div', 'inspector-kv-grid');
    valid.forEach(([k, v]) => {
      const cell = el('div', 'inspector-kv');
      cell.appendChild(el('span', 'inspector-kv-k', k));
      cell.appendChild(el('span', 'inspector-kv-v', String(v)));
      grid.appendChild(cell);
    });
    sec.appendChild(grid);
    container.appendChild(sec);
  }

  function addInspectorRemediation(container, text) {
    if (!text) return;
    const sec = el('div', 'inspector-section');
    sec.appendChild(el('span', 'inspector-label', t('inspRemediation')));
    sec.appendChild(el('div', 'inspector-remediation', text));
    container.appendChild(sec);
  }

  function openInspector(kind, id, item) {
    state.selectedItem = { kind, id, item };

    document.querySelectorAll('.is-selected').forEach((n) => n.classList.remove('is-selected'));

    const badgesEl = document.getElementById('inspectorBadges');
    const titleEl = document.getElementById('inspectorTitle');
    const bodyEl = document.getElementById('inspectorBody');
    clear(badgesEl);
    clear(bodyEl);

    if (kind === 'finding') {
      badgesEl.appendChild(el('span', 'tag', t('inspKindFinding')));
      badgesEl.appendChild(riskBadge(item.risk_level));
      titleEl.textContent = item.title || item.id;
      addInspectorKVGrid(bodyEl, [
        [t('kvScanner'), item.scanner],
        [t('kvCategory'), item.category],
      ]);
      addInspectorTextSection(bodyEl, t('inspDescription'), item.description);
      addInspectorCodeSection(bodyEl, t('inspPath'), item.path, true);
      addInspectorCodeSection(bodyEl, t('inspEvidence'), item.evidence, false);
      addInspectorRemediation(bodyEl, item.remediation);
    } else if (kind === 'persistence') {
      badgesEl.appendChild(el('span', 'tag', t('inspKindPersistence')));
      badgesEl.appendChild(riskBadge(item.risk_level));
      titleEl.textContent = item.name || item.id;
      addInspectorKVGrid(bodyEl, [
        [t('kvCategory'), persistCatLabel(item.category)],
        [t('kvSigned'), item.signed ? t('signedLabel') : t('unsignedLabel')],
        [t('kvSigner'), item.signer],
        [t('kvRunAtLoad'), item.run_at_load ? t('valYes') : ''],
        [t('kvPID'), item.pid ? String(item.pid) : ''],
        [t('kvAddress'), item.address],
      ]);
      addInspectorTextSection(bodyEl, t('inspDescription'), item.reason);
      addInspectorCodeSection(bodyEl, t('inspPath'), item.path, true);
      addInspectorCodeSection(bodyEl, t('inspCommand'), item.command, true);
      addInspectorCodeSection(bodyEl, t('inspHash'), item.hash, true);
    } else if (kind === 'software') {
      badgesEl.appendChild(el('span', 'tag', t('inspKindSoftware')));
      badgesEl.appendChild(riskBadge(item.risk_level));
      titleEl.textContent = item.name || item.id;
      addInspectorKVGrid(bodyEl, [
        [t('kvEcosystem'), ecoLabel(item.ecosystem)],
        [t('kvVersion'), item.version ? `v${item.version}` : '-'],
        [t('kvSize'), formatBytes(item.size_bytes)],
        [t('kvModified'), item.last_modified ? formatTime(item.last_modified) : ''],
        [t('kvSigned'), item.signed === true ? t('signedLabel') : item.signed === false ? t('unsignedLabel') : t('valUnknown')],
        [t('kvInstallHook'), item.has_install_hook ? t('valYes') : t('valNo')],
        [t('kvStale'), item.stale ? t('valStale') : t('valActive')],
      ]);
      addInspectorTextSection(bodyEl, t('inspDescription'), item.notes);
      addInspectorCodeSection(bodyEl, t('inspPath'), item.path, true);
      if (item.id && CLEANABLE_SOFTWARE_ECO.has(item.ecosystem)) {
        const actions = el('div', 'inspector-actions');
        const btn = el('button', 'btn btn-danger-outline', t('btnPreviewCleanup'));
        btn.type = 'button';
        btn.addEventListener('click', () => {
          openCleanupModal({ action: 'remove_asset', domain: 'software', id: item.id });
        });
        actions.appendChild(btn);
        bodyEl.appendChild(actions);
      }
    } else if (kind === 'ai') {
      badgesEl.appendChild(el('span', 'tag', t('inspKindAI')));
      badgesEl.appendChild(riskBadge(item.risk_level));
      titleEl.textContent = item.name || item.id;
      addInspectorKVGrid(bodyEl, [
        [t('kvClient'), aiClientLabel(item.client)],
        [t('kvAssetType'), aiTypeLabel(item.asset_type)],
        [t('kvTransport'), item.transport ? item.transport.toUpperCase() : ''],
        [t('kvUnpinned'), item.unpinned ? t('valUnpinned') : t('valPinned')],
      ]);
      addInspectorTextSection(bodyEl, t('inspDescription'), item.notes);
      addInspectorCodeSection(bodyEl, t('inspConfigPath'), item.config_path, true);
      const cmdStr = [item.command, ...(item.args || [])].filter(Boolean).join(' ');
      addInspectorCodeSection(bodyEl, t('inspCommand'), cmdStr, true);
      if (item.env_keys && item.env_keys.length > 0) {
        const sec = el('div', 'inspector-section');
        sec.appendChild(el('span', 'inspector-label', t('inspEnvKeys')));
        const row = el('div', 'tag-row');
        item.env_keys.forEach((k) => row.appendChild(el('span', 'tag tag-env', k)));
        sec.appendChild(row);
        bodyEl.appendChild(sec);
      }
      if (item.id) {
        const actions = el('div', 'inspector-actions');
        const btn = el('button', 'btn btn-danger-outline', t('btnPreviewCleanup'));
        btn.type = 'button';
        btn.addEventListener('click', () => {
          openCleanupModal({ action: 'remove_asset', domain: 'ai_asset', id: item.id });
        });
        actions.appendChild(btn);
        bodyEl.appendChild(actions);
      }
    } else if (kind === 'cred') {
      badgesEl.appendChild(el('span', 'tag', t('inspKindCred')));
      badgesEl.appendChild(statusBadge(item.status));
      badgesEl.appendChild(riskBadge(item.risk_level));
      titleEl.textContent = item.title || item.id;
      addInspectorKVGrid(bodyEl, [
        [t('kvStatus'), statusLabel(item.status)],
        [t('kvCategory'), item.category],
      ]);
      addInspectorCodeSection(bodyEl, t('inspPath'), item.path, true);
      addInspectorCodeSection(bodyEl, t('inspDetail'), item.detail, false);
      addInspectorRemediation(bodyEl, item.remediation);
    } else if (kind === 'diff') {
      badgesEl.appendChild(el('span', 'tag', t('inspKindDiff')));
      const badgeCls = item.change_type === 'added' ? 'badge-high' : item.change_type === 'modified' ? 'badge-medium' : 'badge-info';
      badgesEl.appendChild(el('span', `badge ${badgeCls}`, diffLabel(item.change_type)));
      titleEl.textContent = item.name || item.id;
      addInspectorKVGrid(bodyEl, [
        [t('kvChangeType'), diffLabel(item.change_type)],
        [t('kvDomain'), domainLabel(item.domain)],
      ]);
      addInspectorTextSection(bodyEl, t('inspDescription'), item.detail);
      addInspectorCodeSection(bodyEl, t('inspPath'), item.path, true);
    } else if (kind === 'ledger') {
      badgesEl.appendChild(el('span', 'tag', t('inspKindLedger')));
      badgesEl.appendChild(decisionBadge(item.decision));
      badgesEl.appendChild(riskBadge(item.risk_level));
      const pkgText = (item.packages && item.packages.length) ? item.packages.join(', ') : item.tool;
      titleEl.textContent = `${item.tool || ''} ${pkgText || ''}`.trim() || item.id;
      addInspectorKVGrid(bodyEl, [
        [t('kvTool'), item.tool],
        [t('kvCallerType'), item.caller_type === 'ai' ? t('simCallerAI') : t('simCallerHuman')],
        [t('kvAIAgent'), item.ai_agent],
        [t('kvIsGlobal'), item.is_global ? t('valYes') : t('valNo')],
        [t('kvDecision'), decisionLabel(item.decision)],
        [t('kvExitCode'), item.exit_code !== undefined ? String(item.exit_code) : ''],
        [t('kvRolledBack'), item.rolled_back ? t('valYes') : t('valNo')],
        [t('kvTimestamp'), formatTime(item.timestamp)],
      ]);
      if (item.packages && item.packages.length > 0) {
        const sec = el('div', 'inspector-section');
        sec.appendChild(el('span', 'inspector-label', t('inspPackages')));
        const row = el('div', 'tag-row');
        item.packages.forEach((p) => row.appendChild(el('span', 'tag', p)));
        sec.appendChild(row);
        bodyEl.appendChild(sec);
      }
      if (item.reasons && item.reasons.length > 0) {
        const sec = el('div', 'inspector-section');
        sec.appendChild(el('span', 'inspector-label', t('inspReasons')));
        const ul = el('ul', 'sim-reasons-list');
        item.reasons.forEach((r) => ul.appendChild(el('li', '', r)));
        sec.appendChild(ul);
        bodyEl.appendChild(sec);
      }
      addInspectorCodeSection(bodyEl, t('inspCommand'), item.command_line, true);
      addInspectorCodeSection(bodyEl, t('inspWorkingDir'), item.working_dir, true);
      addInspectorCodeSection(bodyEl, t('inspProcessChain'), item.process_chain, true);
    } else if (kind === 'sentinel_alert') {
      badgesEl.appendChild(el('span', 'tag', t('inspKindSentinelAlert')));
      badgesEl.appendChild(sentinelChangeBadge(item.change_type));
      badgesEl.appendChild(riskBadge(item.risk_level));
      titleEl.textContent = item.title || item.id;
      addInspectorKVGrid(bodyEl, [
        [t('kvCategory'), sentinelCatLabel(item.category)],
        [t('kvChangeType'), sentinelChangeLabel(item.change_type)],
        [t('kvTimestamp'), formatTime(item.timestamp)],
      ]);
      addInspectorTextSection(bodyEl, t('inspDescription'), item.detail);
      addInspectorCodeSection(bodyEl, t('inspPath'), item.path, true);
      addInspectorCodeSection(bodyEl, t('inspOldHash'), item.old_hash, true);
      addInspectorCodeSection(bodyEl, t('inspNewHash'), item.new_hash, true);
      addInspectorRemediation(bodyEl, item.remediation);
    }

    document.getElementById('inspectorBackdrop').classList.remove('hidden');
    document.getElementById('inspectorDrawer').classList.remove('hidden');
  }

  function closeInspector() {
    state.selectedItem = null;
    document.querySelectorAll('.is-selected').forEach((n) => n.classList.remove('is-selected'));
    document.getElementById('inspectorBackdrop').classList.add('hidden');
    document.getElementById('inspectorDrawer').classList.add('hidden');
  }

  function refreshInspectorSelection() {
    if (!state.selectedItem) return;
    const { kind, id } = state.selectedItem;
    let found = null;
    if (kind === 'ledger') {
      found = (state.ledger || []).find((e) => e.id === id);
    } else if (kind === 'sentinel_alert') {
      found = (state.sentinelAlerts || []).find((a) => a.id === id);
    } else if (state.report) {
      if (kind === 'finding') {
        found = (state.report.findings || []).find((f) => f.id === id);
      } else if (kind === 'persistence') {
        found = (state.report.persistence_items || []).find((p) => p.id === id);
      } else if (kind === 'software') {
        found = (state.report.software_assets || []).find((s) => s.id === id);
      } else if (kind === 'ai') {
        found = (state.report.ai_assets || []).find((a) => a.id === id);
      } else if (kind === 'cred') {
        found = (state.report.credential_checks || []).find((c) => c.id === id);
      }
    }
    if (found) {
      openInspector(kind, id, found);
    }
  }

  function decisionLabel(decision) {
    const map = {
      allowed: t('decAllowed'),
      approved_by_user: t('decApproved'),
      denied_by_user: t('decDenied'),
      blocked_timeout: t('decTimeout'),
      blocked_policy: t('decPolicy'),
    };
    return map[decision] || decision || '-';
  }

  function decisionBadge(decision) {
    let cls = 'badge-info';
    let icon = 'info';
    if (decision === 'allowed' || decision === 'approved_by_user') {
      cls = 'badge-pass';
      icon = 'pass';
    } else if (decision === 'denied_by_user' || decision === 'blocked_policy' || decision === 'blocked_timeout') {
      cls = 'badge-fail';
      icon = 'fail';
    }
    const badge = el('span', `badge ${cls}`);
    badge.appendChild(createBadgeIcon(icon));
    badge.appendChild(document.createTextNode(decisionLabel(decision)));
    return badge;
  }

  function cleanupOpLabel(op) {
    const map = {
      quarantine_move: t('cleanupOpQuarantine'),
      edit_config: t('cleanupOpEditConfig'),
      uninstall_cmd: t('cleanupOpUninstallCmd'),
    };
    return map[op] || op;
  }

  function renderGateway() {
    document.getElementById('tabCountLedger').textContent = String((state.ledger || []).length);
    renderShimCard();
    renderSimResult();
    renderLedger();
  }

  function renderShimCard() {
    const badge = document.getElementById('shimStatusBadge');
    const details = document.getElementById('shimDetails');
    const toggleBtn = document.getElementById('btnToggleShim');
    clear(details);

    if (state.shimUnsupported) {
      badge.className = 'badge badge-info';
      badge.textContent = t('shimDisabled');
      details.appendChild(el('div', 'empty-state', t('shimUnavailable')));
      toggleBtn.disabled = true;
      toggleBtn.textContent = t('btnEnableShim');
      return;
    }

    const st = state.shimStatus;
    if (!st) {
      badge.className = 'badge badge-info';
      badge.textContent = t('shimLoading');
      toggleBtn.disabled = true;
      return;
    }

    toggleBtn.disabled = false;
    const enabled = Boolean(st.enabled);
    badge.className = enabled ? 'badge badge-pass' : 'badge badge-warn';
    clear(badge);
    badge.appendChild(createBadgeIcon(enabled ? 'pass' : 'warn'));
    badge.appendChild(document.createTextNode(enabled ? t('shimEnabled') : t('shimDisabled')));

    toggleBtn.textContent = enabled ? t('btnDisableShim') : t('btnEnableShim');
    toggleBtn.className = enabled ? 'btn btn-secondary' : 'btn btn-primary';

    const kv = el('div', 'shim-kv-grid');
    const modeText = st.intercept_mode === 'B' ? t('shimModeB') : t('shimModeA');
    const activeSet = new Set(st.active_tools || []);
    const managedList = st.managed_tools || [];

    const c1 = el('div', 'inspector-kv');
    c1.appendChild(el('span', 'inspector-kv-k', t('shimModeLabel')));
    c1.appendChild(el('span', 'inspector-kv-v', modeText));
    kv.appendChild(c1);

    const c2 = el('div', 'inspector-kv');
    c2.appendChild(el('span', 'inspector-kv-k', t('shimActiveToolsLabel')));
    c2.appendChild(el('span', 'inspector-kv-v', `${activeSet.size} / ${managedList.length}`));
    kv.appendChild(c2);
    details.appendChild(kv);

    if (managedList.length > 0) {
      const toolsSec = el('div', 'inspector-section');
      toolsSec.appendChild(el('span', 'inspector-label', t('shimManagedToolsLabel')));
      const row = el('div', 'tag-row');
      managedList.forEach((tool) => {
        const active = activeSet.has(tool);
        row.appendChild(el('span', active ? 'tag tag-signed mono' : 'tag mono', tool));
      });
      toolsSec.appendChild(row);
      details.appendChild(toolsSec);
    }

    const pathsSec = el('div', 'shim-paths');
    [
      [t('shimDirLabel'), st.shim_dir],
      [t('shimShellRCLabel'), (st.shell_rc_paths || []).join(', ') || st.shell_rc_path],
      [t('shimBinaryLabel'), st.binary_path],
    ].forEach(([lbl, val]) => {
      if (!val) return;
      const row = el('div', 'shim-path-row');
      row.appendChild(el('span', 'inspector-kv-k', lbl));
      row.appendChild(el('code', '', val));
      pathsSec.appendChild(row);
    });
    if (pathsSec.childElementCount > 0) details.appendChild(pathsSec);
  }

  function renderSimResult() {
    const box = document.getElementById('simResultBox');
    clear(box);
    const ev = state.simEval;
    if (!ev) {
      box.classList.add('hidden');
      return;
    }
    box.classList.remove('hidden');

    const head = el('div', 'sim-result-head');
    const left = el('div', 'item-title');
    left.appendChild(riskBadge(ev.risk_level));
    left.appendChild(el('code', '', ev.command_line || ev.tool));
    head.appendChild(left);

    const tags = el('div', 'tag-row');
    tags.appendChild(el('span', ev.would_prompt ? 'tag tag-hook' : 'tag', ev.would_prompt ? t('simVerdictPrompt') : t('simVerdictNoPrompt')));
    tags.appendChild(el('span', ev.would_record ? 'tag tag-env' : 'tag', ev.would_record ? t('simVerdictRecord') : t('simVerdictNoRecord')));
    tags.appendChild(el('span', 'tag', ev.caller_type === 'ai' ? t('simCallerAI') : t('simCallerHuman')));
    if (ev.is_install_op) tags.appendChild(el('span', 'tag', t('simIsInstallOp')));
    if (ev.is_global) tags.appendChild(el('span', 'tag tag-stale', t('simGlobalScope')));
    head.appendChild(tags);
    box.appendChild(head);

    if (ev.summary) {
      box.appendChild(el('div', 'inspector-text', ev.summary));
    }

    if (ev.packages && ev.packages.length > 0) {
      const pkgRow = el('div', 'tag-row');
      pkgRow.appendChild(el('span', 'muted', t('simPackagesLabel')));
      ev.packages.forEach((p) => pkgRow.appendChild(el('span', 'tag mono', p)));
      box.appendChild(pkgRow);
    }

    if (ev.reasons && ev.reasons.length > 0) {
      const rSec = el('div', 'inspector-section');
      rSec.appendChild(el('span', 'inspector-label', t('simReasonsLabel')));
      const ul = el('ul', 'sim-reasons-list');
      ev.reasons.forEach((r) => ul.appendChild(el('li', '', r)));
      rSec.appendChild(ul);
      box.appendChild(rSec);
    }
  }

  function renderLedger() {
    const tbody = document.getElementById('ledgerTbody');
    clear(tbody);
    const rows = (state.ledger || []).filter((item) => {
      if (state.ledgerDecision !== 'all' && item.decision !== state.ledgerDecision) return false;
      if (state.ledgerSearch) {
        const q = state.ledgerSearch.toLowerCase();
        const hay = [
          item.tool, item.command_line, item.working_dir, item.ai_agent,
          item.caller_type, ...(item.packages || []), ...(item.reasons || []),
        ].filter(Boolean).join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (rows.length === 0) {
      const tr = el('tr');
      const td = el('td', 'empty-state', t('ledgerEmpty'));
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    rows.forEach((item, idx) => {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', formatTime(item.timestamp)));

      const tdRisk = el('td');
      tdRisk.appendChild(riskBadge(item.risk_level));
      tr.appendChild(tdRisk);

      const tdDec = el('td');
      tdDec.appendChild(decisionBadge(item.decision));
      tr.appendChild(tdDec);

      const tdCaller = el('td');
      const callerRow = el('div', 'tag-row');
      callerRow.appendChild(el('span', item.caller_type === 'ai' ? 'tag tag-hook' : 'tag', item.caller_type === 'ai' ? t('simCallerAI') : t('simCallerHuman')));
      if (item.ai_agent) callerRow.appendChild(el('span', 'tag', item.ai_agent));
      tdCaller.appendChild(callerRow);
      tr.appendChild(tdCaller);

      const tdTool = el('td');
      tdTool.appendChild(el('div', 'cell-main mono', item.tool || '-'));
      if (item.packages && item.packages.length > 0) {
        tdTool.appendChild(el('div', 'cell-sub mono', item.packages.join(', ')));
      }
      tr.appendChild(tdTool);

      const tdCmd = el('td');
      tdCmd.appendChild(el('div', 'cell-ellipsis mono', item.command_line || '-'));
      tr.appendChild(tdCmd);

      makeClickable(tr, 'ledger', item.id || `ledger-${idx}`, item);
      tbody.appendChild(tr);
    });
  }

  async function refreshGatewayData() {
    const [shimRes, ledgerRes] = await Promise.allSettled([
      apiFetch('/api/shim/status'),
      apiFetch('/api/ledger?limit=200'),
    ]);
    if (shimRes.status === 'fulfilled') {
      state.shimStatus = shimRes.value;
      state.shimUnsupported = false;
    } else if (shimRes.reason && shimRes.reason.status === 501) {
      state.shimUnsupported = true;
    }
    if (ledgerRes.status === 'fulfilled') {
      state.ledger = Array.isArray(ledgerRes.value) ? ledgerRes.value : [];
    }
    renderGateway();
  }

  async function openCleanupModal(req) {
    state.cleanupReq = req;
    state.cleanupPlan = null;
    const modal = document.getElementById('cleanupModal');
    const body = document.getElementById('cleanupModalBody');
    const confirmBtn = document.getElementById('btnConfirmCleanup');

    modal.classList.remove('hidden');
    confirmBtn.disabled = true;
    confirmBtn.textContent = t('btnConfirmCleanup');
    clear(body);
    body.appendChild(el('div', 'empty-state', t('cleanupLoading')));

    try {
      const plan = await apiFetch(`/api/cleanup/preview?lang=${encodeURIComponent(state.lang)}`, {
        method: 'POST',
        body: JSON.stringify(req),
      });
      state.cleanupPlan = plan;
      renderCleanupModalBody();
    } catch (err) {
      clear(body);
      body.appendChild(el('div', 'auth-error', err.message || t('cleanupFailToast')));
      confirmBtn.disabled = true;
    }
  }

  function closeCleanupModal() {
    state.cleanupReq = null;
    state.cleanupPlan = null;
    document.getElementById('cleanupModal').classList.add('hidden');
  }

  function renderCleanupModalBody() {
    const body = document.getElementById('cleanupModalBody');
    const confirmBtn = document.getElementById('btnConfirmCleanup');
    clear(body);

    const plan = state.cleanupPlan;
    const items = (plan && Array.isArray(plan.items)) ? plan.items : [];
    confirmBtn.disabled = items.length === 0;

    if (!plan || items.length === 0) {
      body.appendChild(el('div', 'empty-state', t('cleanupEmptyPlan')));
      return;
    }

    const metrics = el('div', 'cleanup-metrics');
    [
      [t('cleanupItemCount'), String(items.length)],
      [t('cleanupReclaimSize'), formatBytes(plan.reclaim_bytes)],
      [t('cleanupRestoreCap'), plan.can_restore ? t('cleanupRestorable') : t('cleanupNotRestorable')],
    ].forEach(([k, v]) => {
      const m = el('div', 'cleanup-metric');
      m.appendChild(el('span', 'inspector-kv-k', k));
      m.appendChild(el('span', 'inspector-kv-v', v));
      metrics.appendChild(m);
    });
    body.appendChild(metrics);

    const list = el('div', 'cleanup-items-list');
    items.forEach((item) => {
      const row = el('div', 'cleanup-item-row');
      const head = el('div', 'item-card-head');
      const left = el('div', 'item-title');
      left.appendChild(el('span', 'tag', cleanupOpLabel(item.operation)));
      left.appendChild(el('span', '', item.name || item.id));
      head.appendChild(left);
      if (item.size_bytes) head.appendChild(el('span', 'mono muted', formatBytes(item.size_bytes)));
      row.appendChild(head);
      if (item.path) row.appendChild(el('div', 'item-meta mono', item.path));
      if (item.description) row.appendChild(el('div', 'item-meta', item.description));
      list.appendChild(row);
    });
    body.appendChild(list);

    if (plan.notes && plan.notes.length > 0) {
      const notes = el('div', 'cleanup-notes');
      plan.notes.forEach((n) => notes.appendChild(el('div', '', n)));
      body.appendChild(notes);
    }
  }

  async function applyCleanup() {
    if (!state.cleanupReq) return;
    const confirmBtn = document.getElementById('btnConfirmCleanup');
    confirmBtn.disabled = true;
    confirmBtn.textContent = t('btnApplyingCleanup');

    try {
      const res = await apiFetch(`/api/cleanup/apply?lang=${encodeURIComponent(state.lang)}`, {
        method: 'POST',
        body: JSON.stringify(state.cleanupReq),
      });
      closeCleanupModal();
      closeInspector();
      await refreshAfterMutation();
      const msg = res && res.backup_id
        ? t('cleanupDoneWithBackupFmt', { id: res.backup_id })
        : (res && res.message) || t('cleanupDoneToast');
      showToast(msg);
    } catch (err) {
      showToast(err.message || t('cleanupFailToast'), true);
      confirmBtn.disabled = false;
      confirmBtn.textContent = t('btnConfirmCleanup');
    }
  }

  async function refreshAfterMutation() {
    const langParam = encodeURIComponent(state.lang);
    const [reportRes, backupsRes] = await Promise.allSettled([
      apiFetch(`/api/report?lang=${langParam}`),
      apiFetch('/api/cleanup/backups'),
    ]);
    if (reportRes.status === 'fulfilled') {
      state.report = reportRes.value;
    }
    if (backupsRes.status === 'fulfilled') {
      state.backups = Array.isArray(backupsRes.value) ? backupsRes.value : [];
    }
    renderAll();
  }

  async function openBackupsDrawer() {
    document.getElementById('backupsBackdrop').classList.remove('hidden');
    document.getElementById('backupsDrawer').classList.remove('hidden');
    await refreshBackups();
  }

  function closeBackupsDrawer() {
    document.getElementById('backupsBackdrop').classList.add('hidden');
    document.getElementById('backupsDrawer').classList.add('hidden');
  }

  async function refreshBackups() {
    try {
      const list = await apiFetch('/api/cleanup/backups');
      state.backups = Array.isArray(list) ? list : [];
      renderBackupsDrawer();
    } catch (err) {
      showToast(err.message || t('loadFailToast'), true);
    }
  }

  function renderBackupsDrawer() {
    const body = document.getElementById('backupsBody');
    if (!body) return;
    clear(body);
    const list = state.backups || [];
    if (list.length === 0) {
      body.appendChild(el('div', 'empty-state', t('backupsEmpty')));
      return;
    }
    list.forEach((b) => {
      const card = el('div', 'backup-card');
      const head = el('div', 'backup-card-head');
      const title = el('div', 'item-title');
      title.appendChild(el('span', 'tag mono', b.id));
      title.appendChild(el('span', '', b.summary || b.action));
      head.appendChild(title);

      if (b.restored) {
        head.appendChild(el('span', 'tag tag-signed', t('backupRestoredTag')));
      } else {
        const btn = el('button', 'btn btn-secondary btn-sm', t('btnRestoreBackup'));
        btn.type = 'button';
        btn.addEventListener('click', () => restoreBackup(b.id, btn));
        head.appendChild(btn);
      }
      card.appendChild(head);

      card.appendChild(el('div', 'backup-card-meta', t('backupMetaFmt', {
        count: b.item_count || 0,
        size: formatBytes(b.size_bytes),
        time: formatTime(b.created_at),
      })));
      body.appendChild(card);
    });
  }

  async function restoreBackup(backupID, btnEl) {
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = t('btnRestoringBackup');
    }
    try {
      const res = await apiFetch(`/api/cleanup/restore?lang=${encodeURIComponent(state.lang)}`, {
        method: 'POST',
        body: JSON.stringify({ backup_id: backupID }),
      });
      await refreshAfterMutation();
      showToast((res && res.message) || t('backupRestoreDoneToast'));
    } catch (err) {
      showToast(err.message || t('backupRestoreFail'), true);
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.textContent = t('btnRestoreBackup');
      }
    }
  }

  async function switchLanguage(nextLang) {
    const normalized = normalizeLang(nextLang);
    if (normalized === state.lang) return;
    state.lang = normalized;
    try {
      localStorage.setItem(LANG_STORAGE_KEY, normalized);
    } catch (_) {
      // Ignore storage failures
    }
    applyStaticTranslations();

    if (state.policy) {
      try {
        const updatedPolicy = await apiFetch('/api/policy', {
          method: 'PUT',
          body: JSON.stringify({
            intercept_mode: state.policy.intercept_mode === 'B' ? 'B' : 'A',
            record_all_ai: Boolean(state.policy.record_all_ai),
            prompt_high_risk: Boolean(state.policy.prompt_high_risk),
            protected_paths: state.protectedPaths,
            language: normalized,
          }),
        });
        state.policy = updatedPolicy;
      } catch (_) {
        // Keep local UI responsive even if policy update fails
      }
    }

    try {
      const report = await apiFetch(`/api/report?lang=${encodeURIComponent(normalized)}`);
      state.report = report;
    } catch (err) {
      if (err && err.status === 404) {
        state.report = null;
      }
    }

    await refreshPhase3Data(true);
    renderAll();
    showToast(t('langSwitchedFmt'));
  }

  function sentinelCatLabel(cat) {
    const map = {
      launch_agent: t('sentCatLaunchAgent'),
      launch_daemon: t('sentCatLaunchDaemon'),
      shell_rc: t('sentCatShellRC'),
      mcp_config: t('sentCatMCPConfig'),
      ssh_config: t('sentCatSSHConfig'),
      canary: t('sentCatCanary'),
    };
    return map[cat] || cat || '-';
  }

  function sentinelChangeLabel(chg) {
    const map = {
      canary_triggered: t('chgCanary'),
      added: t('diffAdded'),
      modified: t('diffModified'),
      removed: t('diffRemoved'),
    };
    return map[chg] || chg || '-';
  }

  function sentinelChangeBadge(chg) {
    let cls = 'badge-info';
    let icon = 'info';
    if (chg === 'canary_triggered') {
      cls = 'badge-critical';
      icon = 'critical';
    } else if (chg === 'added') {
      cls = 'badge-high';
      icon = 'high';
    } else if (chg === 'modified') {
      cls = 'badge-medium';
      icon = 'medium';
    }
    const badge = el('span', `badge ${cls}`);
    badge.appendChild(createBadgeIcon(icon));
    badge.appendChild(document.createTextNode(sentinelChangeLabel(chg)));
    return badge;
  }

  function renderSandboxAndSentinel() {
    document.getElementById('tabCountAlerts').textContent = String((state.sentinelAlerts || []).length);
    renderSentinelCard();
    renderSandboxCard();
    renderMCPSandboxList();
    renderSentinelAlerts();
  }

  function renderSentinelCard() {
    const badge = document.getElementById('sentinelStatusBadge');
    const details = document.getElementById('sentinelDetails');
    const toggleBtn = document.getElementById('btnToggleSentinel');
    const canaryBtn = document.getElementById('btnToggleCanary');
    const checkBtn = document.getElementById('btnCheckSentinelNow');
    clear(details);

    if (state.phase3Unsupported) {
      badge.className = 'badge badge-info';
      badge.textContent = t('sentinelDisabled');
      details.appendChild(el('div', 'empty-state', t('phase3Unavailable')));
      toggleBtn.disabled = true;
      canaryBtn.disabled = true;
      checkBtn.disabled = true;
      return;
    }

    const st = state.sentinelStatus;
    if (!st) {
      badge.className = 'badge badge-info';
      badge.textContent = t('sentinelLoading');
      toggleBtn.disabled = true;
      canaryBtn.disabled = true;
      checkBtn.disabled = true;
      return;
    }

    toggleBtn.disabled = false;
    canaryBtn.disabled = false;
    checkBtn.disabled = false;

    const enabled = Boolean(st.enabled);
    const running = Boolean(st.running);
    const canaryEnabled = Boolean(st.canary_enabled);

    let badgeCls = 'badge-warn';
    let badgeIcon = 'warn';
    let badgeText = t('sentinelDisabled');
    if (running) {
      badgeCls = 'badge-pass';
      badgeIcon = 'pass';
      badgeText = t('sentinelRunning');
    } else if (enabled) {
      badgeCls = 'badge-manual';
      badgeIcon = 'pass';
      badgeText = t('sentinelEnabledIdle');
    }

    badge.className = `badge ${badgeCls}`;
    clear(badge);
    badge.appendChild(createBadgeIcon(badgeIcon));
    badge.appendChild(document.createTextNode(badgeText));

    toggleBtn.textContent = enabled ? t('btnDisableSentinel') : t('btnEnableSentinel');
    toggleBtn.className = enabled ? 'btn btn-secondary' : 'btn btn-primary';
    canaryBtn.textContent = canaryEnabled ? t('btnDisableCanary') : t('btnEnableCanary');

    const kv = el('div', 'shim-kv-grid');
    const pairs = [
      [t('sentinelStateLabel'), running ? `${t('sentinelRunning')}${st.pid ? ` (PID ${st.pid})` : ''}` : (enabled ? t('sentinelEnabledIdle') : t('sentinelDisabled'))],
      [t('sentinelWatchedLabel'), String(st.watched_count || 0)],
      [t('sentinelAlertsCountLabel'), String(st.alert_count || (state.sentinelAlerts || []).length)],
      [t('sentinelLastCheckLabel'), st.last_check_at ? formatTime(st.last_check_at) : '-'],
      [t('sentinelIntervalLabel'), t('sentinelIntervalFmt', { sec: st.interval_seconds || 5 })],
      [t('sentinelCanaryLabel'), canaryEnabled ? t('sentinelCanaryOn') : t('sentinelCanaryOff')],
    ];
    pairs.forEach(([k, v]) => {
      const cell = el('div', 'inspector-kv');
      cell.appendChild(el('span', 'inspector-kv-k', k));
      cell.appendChild(el('span', 'inspector-kv-v', v));
      kv.appendChild(cell);
    });
    details.appendChild(kv);

    const pathsSec = el('div', 'shim-paths');
    [
      [t('sentinelPlistLabel'), st.launch_agent_path],
      [t('sentinelCanaryPathLabel'), st.canary_path],
    ].forEach(([lbl, val]) => {
      if (!val) return;
      const row = el('div', 'shim-path-row');
      row.appendChild(el('span', 'inspector-kv-k', lbl));
      row.appendChild(el('code', '', val));
      pathsSec.appendChild(row);
    });
    if (pathsSec.childElementCount > 0) details.appendChild(pathsSec);
  }

  function renderSandboxCard() {
    const unavail = document.getElementById('sandboxUnavailableBox');
    const wrap = document.getElementById('sandboxControlsWrap');
    if (state.phase3Unsupported) {
      unavail.classList.remove('hidden');
      wrap.classList.add('hidden');
      return;
    }
    unavail.classList.add('hidden');
    wrap.classList.remove('hidden');

    document.getElementById('sandboxPreset').value = state.sandboxSpec.preset || 'standard';
    document.getElementById('sandboxNetwork').value = state.sandboxSpec.network_mode || 'outbound';
    document.getElementById('sandboxWorkDir').value = state.sandboxSpec.work_dir || '';

    const prof = state.sandboxProfile;
    const metaBadge = document.getElementById('sbplMetaBadge');
    const summaryMeta = document.getElementById('sbplSummaryMeta');
    const summaryText = document.getElementById('sbplSummaryText');
    const codeBox = document.getElementById('sbplCodeBox');
    clear(summaryMeta);

    if (prof) {
      metaBadge.textContent = `${prof.preset || 'standard'} · ${prof.network_mode || 'outbound'}`;
      summaryMeta.appendChild(el('span', 'tag tag-unpinned', t('sbplDeniedCountFmt', { count: (prof.denied_paths || []).length })));
      summaryMeta.appendChild(el('span', 'tag tag-signed', t('sbplWritableCountFmt', { count: (prof.writable_dirs || []).length })));
      summaryText.textContent = prof.summary || '';
      codeBox.textContent = prof.sbpl || '';
    } else {
      metaBadge.textContent = '--';
      summaryText.textContent = '';
      codeBox.textContent = '';
    }

    renderSandboxCheckResult();
  }

  function renderSandboxCheckResult() {
    const box = document.getElementById('sandboxCheckResult');
    clear(box);
    const res = state.sandboxCheckResult;
    if (!res) {
      box.classList.add('hidden');
      return;
    }
    box.classList.remove('hidden');

    const head = el('div', 'sim-result-head');
    const left = el('div', 'item-title');
    const badge = el('span', res.allowed ? 'badge badge-pass' : 'badge badge-fail');
    badge.appendChild(createBadgeIcon(res.allowed ? 'pass' : 'fail'));
    badge.appendChild(document.createTextNode(res.allowed ? t('sandboxVerdictAllowed') : t('sandboxVerdictDenied')));
    left.appendChild(badge);
    left.appendChild(el('span', 'tag mono', res.operation));
    left.appendChild(el('code', '', res.target));
    head.appendChild(left);
    if (res.preset) {
      head.appendChild(el('span', 'tag', res.preset));
    }
    box.appendChild(head);

    if (res.matched_rule) {
      const ruleRow = el('div', 'tag-row');
      ruleRow.appendChild(el('span', 'muted', t('sandboxMatchedRuleLabel')));
      ruleRow.appendChild(el('code', 'tag mono', res.matched_rule));
      box.appendChild(ruleRow);
    }
    if (res.reason) {
      box.appendChild(el('div', 'inspector-text', res.reason));
    }
  }

  function renderMCPSandboxList() {
    const container = document.getElementById('mcpSandboxList');
    clear(container);

    if (state.phase3Unsupported) {
      container.appendChild(el('div', 'empty-state', t('phase3Unavailable')));
      return;
    }

    const items = state.mcpSandboxList || [];
    if (items.length === 0) {
      container.appendChild(el('div', 'empty-state', t('mcpSandboxEmpty')));
      return;
    }

    items.forEach((item) => {
      const card = el('div', 'mcp-item-card');

      const head = el('div', 'mcp-item-head');
      const title = el('div', 'item-title');
      if (item.is_wrapped) {
        const b = el('span', 'badge badge-pass');
        b.appendChild(createBadgeIcon('pass'));
        b.appendChild(document.createTextNode(t('mcpWrappedBadge')));
        title.appendChild(b);
      } else if (item.eligible) {
        const b = el('span', 'badge badge-warn');
        b.appendChild(createBadgeIcon('warn'));
        b.appendChild(document.createTextNode(t('mcpUnwrappedBadge')));
        title.appendChild(b);
      } else {
        title.appendChild(el('span', 'badge badge-info', t('mcpIneligibleBadge')));
      }
      title.appendChild(el('span', '', item.name || item.asset_id));
      head.appendChild(title);

      const tags = el('div', 'tag-row');
      if (item.client) tags.appendChild(el('span', 'tag', aiClientLabel(item.client)));
      if (item.transport) tags.appendChild(el('span', 'tag', item.transport.toUpperCase()));
      if (item.is_wrapped && item.preset) tags.appendChild(el('span', 'tag tag-signed', item.preset));
      head.appendChild(tags);
      card.appendChild(head);

      const curCmd = [item.current_command, ...(item.current_args || [])].filter(Boolean).join(' ');
      if (curCmd) {
        card.appendChild(el('div', 'ai-cmd-box', curCmd));
      }

      if (item.is_wrapped && item.original_command) {
        const origCmd = [item.original_command, ...(item.original_args || [])].filter(Boolean).join(' ');
        card.appendChild(el('div', 'item-meta mono', t('mcpOriginalCmdFmt', { cmd: origCmd })));
      } else if (!item.eligible && item.reason) {
        card.appendChild(el('div', 'item-meta', item.reason));
      }

      const actions = el('div', 'mcp-item-actions');
      actions.appendChild(el('div', 'item-meta-clamp mono', item.config_path || ''));
      if (item.eligible) {
        const btn = el('button', item.is_wrapped ? 'btn btn-secondary btn-sm' : 'btn btn-primary btn-sm', item.is_wrapped ? t('btnUnwrapMCP') : t('btnWrapMCP'));
        btn.type = 'button';
        btn.addEventListener('click', () => toggleMCPSandbox(item, btn));
        actions.appendChild(btn);
      }
      card.appendChild(actions);
      container.appendChild(card);
    });
  }

  function renderSentinelAlerts() {
    const tbody = document.getElementById('sentinelAlertsTbody');
    clear(tbody);

    const rows = (state.sentinelAlerts || []).filter((item) => {
      if (state.sentinelAlertFilter !== 'all' && item.change_type !== state.sentinelAlertFilter) return false;
      if (state.sentinelAlertSearch) {
        const q = state.sentinelAlertSearch.toLowerCase();
        const hay = [item.title, item.path, item.category, item.change_type, item.detail]
          .filter(Boolean).join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (rows.length === 0) {
      const tr = el('tr');
      const td = el('td', 'empty-state', t('sentinelAlertsEmpty'));
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    rows.forEach((item, idx) => {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', formatTime(item.timestamp)));

      const tdRisk = el('td');
      tdRisk.appendChild(riskBadge(item.risk_level));
      tr.appendChild(tdRisk);

      const tdChg = el('td');
      tdChg.appendChild(sentinelChangeBadge(item.change_type));
      tr.appendChild(tdChg);

      const tdCat = el('td');
      tdCat.appendChild(el('span', 'tag', sentinelCatLabel(item.category)));
      tr.appendChild(tdCat);

      const tdTitle = el('td');
      tdTitle.appendChild(el('div', 'cell-main', item.title || '-'));
      if (item.detail) {
        tdTitle.appendChild(el('div', 'cell-sub cell-ellipsis', item.detail));
      }
      tr.appendChild(tdTitle);

      const tdPath = el('td');
      tdPath.appendChild(el('div', 'cell-ellipsis mono', item.path || '-'));
      tr.appendChild(tdPath);

      makeClickable(tr, 'sentinel_alert', item.id || `alert-${idx}`, item);
      tbody.appendChild(tr);
    });
  }

  async function refreshPhase3Data(skipRender) {
    const langParam = encodeURIComponent(state.lang);
    const [statusRes, alertsRes, mcpRes, profileRes] = await Promise.allSettled([
      apiFetch(`/api/sentinel/status?lang=${langParam}`),
      apiFetch('/api/sentinel/alerts?limit=200'),
      apiFetch(`/api/sandbox/mcp?lang=${langParam}`),
      apiFetch(`/api/sandbox/profile?lang=${langParam}`, {
        method: 'POST',
        body: JSON.stringify(state.sandboxSpec),
      }),
    ]);

    if (statusRes.status === 'fulfilled') {
      state.sentinelStatus = statusRes.value;
      state.phase3Unsupported = false;
    } else if (statusRes.reason && statusRes.reason.status === 501) {
      state.sentinelStatus = null;
      state.phase3Unsupported = true;
    }

    if (alertsRes.status === 'fulfilled') {
      state.sentinelAlerts = Array.isArray(alertsRes.value) ? alertsRes.value : [];
    }
    if (mcpRes.status === 'fulfilled') {
      state.mcpSandboxList = Array.isArray(mcpRes.value) ? mcpRes.value : [];
    }
    if (profileRes.status === 'fulfilled') {
      state.sandboxProfile = profileRes.value;
    }
    if (!skipRender) {
      renderSandboxAndSentinel();
      refreshInspectorSelection();
    }
  }

  async function generateSandboxProfile(showDoneToast) {
    const preset = document.getElementById('sandboxPreset').value || 'standard';
    const networkMode = document.getElementById('sandboxNetwork').value || 'outbound';
    const workDir = document.getElementById('sandboxWorkDir').value.trim();
    state.sandboxSpec = { preset, network_mode: networkMode, work_dir: workDir };

    const btn = document.getElementById('btnGenerateProfile');
    btn.disabled = true;
    try {
      state.sandboxProfile = await apiFetch(`/api/sandbox/profile?lang=${encodeURIComponent(state.lang)}`, {
        method: 'POST',
        body: JSON.stringify(state.sandboxSpec),
      });
      renderSandboxCard();
      if (showDoneToast) showToast(t('sandboxProfileUpdatedToast'));
    } catch (err) {
      showToast(err.message || t('sandboxProfileFail'), true);
    } finally {
      btn.disabled = false;
    }
  }

  async function toggleMCPSandbox(item, btnEl) {
    const preset = document.getElementById('mcpWrapPreset').value || 'standard';
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = item.is_wrapped ? t('mcpUnwrapping') : t('mcpWrapping');
    }
    try {
      const langParam = encodeURIComponent(state.lang);
      if (item.is_wrapped) {
        const res = await apiFetch(`/api/sandbox/mcp/unwrap?lang=${langParam}`, {
          method: 'POST',
          body: JSON.stringify({ asset_id: item.asset_id }),
        });
        showToast((res && res.message) || t('mcpUnwrapSuccessToast'));
      } else {
        const res = await apiFetch(`/api/sandbox/mcp/wrap?lang=${langParam}`, {
          method: 'POST',
          body: JSON.stringify({ asset_id: item.asset_id, preset }),
        });
        showToast((res && res.message) || t('mcpWrapSuccessToast'));
      }
      await refreshPhase3Data(false);
    } catch (err) {
      showToast(err.message || t('mcpWrapFail'), true);
      renderMCPSandboxList();
    }
  }

  function bindPillGroup(containerId, attr, onSelect) {
    const group = document.getElementById(containerId);
    group.addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-' + attr + ']');
      if (!btn) return;
      group.querySelectorAll('.pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      onSelect(btn.getAttribute('data-' + attr));
    });
  }

  function wireEvents() {
    // Theme switcher
    document.getElementById('themeSwitcher').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-theme-opt]');
      if (!btn) return;
      applyTheme(btn.dataset.themeOpt);
    });

    // Language switcher
    document.getElementById('langSwitcher').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-lang-opt]');
      if (!btn) return;
      switchLanguage(btn.dataset.langOpt);
    });

    // Inspector & Drawer & Modal close
    document.getElementById('btnCloseInspector').addEventListener('click', closeInspector);
    document.getElementById('inspectorBackdrop').addEventListener('click', closeInspector);
    document.getElementById('btnCloseBackups').addEventListener('click', closeBackupsDrawer);
    document.getElementById('backupsBackdrop').addEventListener('click', closeBackupsDrawer);
    document.getElementById('btnRefreshBackups').addEventListener('click', refreshBackups);
    document.getElementById('btnCloseCleanupModal').addEventListener('click', closeCleanupModal);
    document.getElementById('btnCancelCleanup').addEventListener('click', closeCleanupModal);
    document.getElementById('btnConfirmCleanup').addEventListener('click', applyCleanup);
    document.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Escape') return;
      if (!document.getElementById('cleanupModal').classList.contains('hidden')) {
        closeCleanupModal();
      } else if (!document.getElementById('backupsDrawer').classList.contains('hidden')) {
        closeBackupsDrawer();
      } else {
        closeInspector();
      }
    });

    // Tabs
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const tab = btn.dataset.tab;
        state.activeTab = tab;
        document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
        document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab}`));
      });
    });

    // Topbar actions
    document.getElementById('btnRunScan').addEventListener('click', async () => {
      const btn = document.getElementById('btnRunScan');
      const spinner = document.getElementById('scanSpinner');
      const label = document.getElementById('btnRunScanText');
      btn.disabled = true;
      spinner.classList.remove('hidden');
      label.textContent = t('btnRunningScan');
      try {
        state.report = await apiFetch(`/api/scan?lang=${encodeURIComponent(state.lang)}`, {
          method: 'POST',
          body: '{}',
        });
        renderAll();
        showToast(t('scanDoneToast'));
      } catch (err) {
        showToast(err.message || t('scanFailToast'), true);
      } finally {
        btn.disabled = false;
        spinner.classList.add('hidden');
        label.textContent = t('btnRunScan');
      }
    });

    document.getElementById('btnSaveBaseline').addEventListener('click', async () => {
      const btn = document.getElementById('btnSaveBaseline');
      btn.disabled = true;
      try {
        const meta = await apiFetch('/api/baselines', { method: 'POST', body: '{}' });
        state.baselines = await apiFetch('/api/baselines');
        try {
          state.report = await apiFetch(`/api/report?lang=${encodeURIComponent(state.lang)}`);
        } catch (err) {
          if (!err || err.status !== 404) throw err;
        }
        renderAll();
        showToast(t('baselineSavedFmt', { id: meta?.id || '' }));
      } catch (err) {
        showToast(err.message || t('baselineSaveFail'), true);
      } finally {
        btn.disabled = false;
      }
    });

    // Overview filters
    bindPillGroup('diffFilterRow', 'diff', (val) => {
      state.diffFilter = val;
      renderOverview();
    });
    document.getElementById('findingRiskFilter').addEventListener('change', (ev) => {
      state.findingRiskFilter = ev.target.value;
      renderOverview();
    });

    // Persistence filters
    document.getElementById('persistenceSearch').addEventListener('input', (ev) => {
      state.persistenceSearch = ev.target.value.trim();
      renderPersistence();
    });
    bindPillGroup('persistenceRiskPills', 'risk', (val) => {
      state.persistenceRisk = val;
      renderPersistence();
    });
    bindPillGroup('persistenceCatPills', 'cat', (val) => {
      state.persistenceCat = val;
      renderPersistence();
    });

    // Software filters
    document.getElementById('softwareSearch').addEventListener('input', (ev) => {
      state.softwareSearch = ev.target.value.trim();
      renderSoftware();
    });
    document.getElementById('softwareHookOnly').addEventListener('change', (ev) => {
      state.softwareHookOnly = ev.target.checked;
      renderSoftware();
    });
    document.getElementById('softwareStaleOnly').addEventListener('change', (ev) => {
      state.softwareStaleOnly = ev.target.checked;
      renderSoftware();
    });
    bindPillGroup('softwareEcoPills', 'eco', (val) => {
      state.softwareEco = val;
      renderSoftware();
    });
    document.getElementById('btnPurgeNpxCache').addEventListener('click', () => {
      openCleanupModal({ action: 'purge_npx_cache' });
    });
    document.getElementById('btnOpenBackupsSoftware').addEventListener('click', openBackupsDrawer);
    document.getElementById('btnOpenBackupsAI').addEventListener('click', openBackupsDrawer);

    // AI filters
    document.getElementById('aiSearch').addEventListener('input', (ev) => {
      state.aiSearch = ev.target.value.trim();
      renderAI();
    });
    document.getElementById('aiUnpinnedOnly').addEventListener('change', (ev) => {
      state.aiUnpinnedOnly = ev.target.checked;
      renderAI();
    });
    bindPillGroup('aiClientPills', 'client', (val) => {
      state.aiClient = val;
      renderAI();
    });
    bindPillGroup('aiTypePills', 'type', (val) => {
      state.aiType = val;
      renderAI();
    });

    // Credentials & Policy
    document.getElementById('credStatusFilter').addEventListener('change', (ev) => {
      state.credStatus = ev.target.value;
      renderCredentials();
    });

    document.querySelectorAll('input[name="interceptMode"]').forEach((radio) => {
      radio.addEventListener('change', () => {
        const mode = radio.value;
        document.getElementById('modeCardA').classList.toggle('selected', mode === 'A');
        document.getElementById('modeCardB').classList.toggle('selected', mode === 'B');
        document.getElementById('policyRecordAll').checked = true;
        document.getElementById('policyPromptHigh').checked = true;
      });
    });

    document.getElementById('btnAddPath').addEventListener('click', () => {
      const input = document.getElementById('newProtectedPath');
      const val = input.value.trim();
      if (!val) return;
      if (!state.protectedPaths.includes(val)) {
        state.protectedPaths.push(val);
        renderProtectedPaths();
      }
      input.value = '';
    });

    document.getElementById('policyForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const mode = document.getElementById('modeRadioB').checked ? 'B' : 'A';
      const payload = {
        intercept_mode: mode,
        record_all_ai: document.getElementById('policyRecordAll').checked,
        prompt_high_risk: document.getElementById('policyPromptHigh').checked,
        protected_paths: state.protectedPaths,
        language: state.lang,
      };
      const btn = document.getElementById('btnSavePolicy');
      btn.disabled = true;
      try {
        state.policy = await apiFetch('/api/policy', {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        state.protectedPaths = Array.isArray(state.policy?.protected_paths) ? [...state.policy.protected_paths] : [];
        renderPolicy();
        showToast(t('policySavedToast'));
      } catch (err) {
        showToast(err.message || t('policySaveFail'), true);
      } finally {
        btn.disabled = false;
      }
    });

    // Auth Modal submit
    document.getElementById('authForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const token = document.getElementById('authTokenInput').value.trim();
      const errEl = document.getElementById('authError');
      errEl.classList.add('hidden');
      if (!token) return;
      try {
        const resp = await fetch('/?token=' + encodeURIComponent(token), { credentials: 'same-origin' });
        if (!resp.ok) {
          throw new Error(t('authVerifyFailErr'));
        }
        const check = await fetch('/api/health', { credentials: 'same-origin' });
        if (!check.ok) {
          throw new Error(t('authInvalidErr'));
        }
        document.getElementById('authTokenInput').value = '';
        await loadAll();
      } catch (err) {
        errEl.textContent = err.message || t('authInvalidErr');
        errEl.classList.remove('hidden');
      }
    });

    // Gateway & Ledger
    document.getElementById('btnRefreshGateway').addEventListener('click', refreshGatewayData);
    document.getElementById('btnRefreshLedger').addEventListener('click', refreshGatewayData);

    document.getElementById('btnToggleShim').addEventListener('click', async () => {
      const btn = document.getElementById('btnToggleShim');
      const nextEnabled = !(state.shimStatus && state.shimStatus.enabled);
      btn.disabled = true;
      try {
        state.shimStatus = await apiFetch('/api/shim/toggle', {
          method: 'POST',
          body: JSON.stringify({ enabled: nextEnabled }),
        });
        renderShimCard();
        showToast(nextEnabled ? t('shimToggledOn') : t('shimToggledOff'));
      } catch (err) {
        showToast(err.message || t('shimToggleFail'), true);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('simPresets').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-cmd]');
      if (!btn) return;
      document.getElementById('simCommandInput').value = btn.dataset.cmd;
    });

    document.getElementById('simulatorForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const raw = document.getElementById('simCommandInput').value.trim();
      if (!raw) return;
      const parts = raw.split(/\s+/).filter(Boolean);
      const tool = parts[0];
      const args = parts.slice(1);
      const forceAI = document.getElementById('simForceAI').checked;
      const btn = document.getElementById('btnEvaluateIntercept');
      btn.disabled = true;
      try {
        state.simEval = await apiFetch(`/api/intercept/evaluate?lang=${encodeURIComponent(state.lang)}`, {
          method: 'POST',
          body: JSON.stringify({ tool, args, force_ai: forceAI }),
        });
        renderSimResult();
      } catch (err) {
        showToast(err.message || t('simEvalFail'), true);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('ledgerSearch').addEventListener('input', (ev) => {
      state.ledgerSearch = ev.target.value.trim();
      renderLedger();
    });
    document.getElementById('ledgerDecisionFilter').addEventListener('change', (ev) => {
      state.ledgerDecision = ev.target.value;
      renderLedger();
    });

    document.getElementById('btnClearLedger').addEventListener('click', async () => {
      const btn = document.getElementById('btnClearLedger');
      if (!state.clearLedgerConfirmTimer) {
        btn.textContent = t('btnConfirmClearLedger');
        state.clearLedgerConfirmTimer = setTimeout(() => {
          state.clearLedgerConfirmTimer = null;
          btn.textContent = t('btnClearLedger');
        }, 4000);
        return;
      }
      clearTimeout(state.clearLedgerConfirmTimer);
      state.clearLedgerConfirmTimer = null;
      btn.textContent = t('btnClearLedger');
      btn.disabled = true;
      try {
        await apiFetch('/api/ledger/clear', { method: 'POST', body: '{}' });
        state.ledger = [];
        renderGateway();
        showToast(t('ledgerClearedToast'));
      } catch (err) {
        showToast(err.message || t('ledgerClearFail'), true);
      } finally {
        btn.disabled = false;
      }
    });

    // Sandbox & Sentinel
    document.getElementById('btnRefreshSentinel').addEventListener('click', () => refreshPhase3Data(false));
    document.getElementById('btnRefreshMCPSandbox').addEventListener('click', () => refreshPhase3Data(false));
    document.getElementById('btnRefreshSentinelAlerts').addEventListener('click', () => refreshPhase3Data(false));

    document.getElementById('btnToggleSentinel').addEventListener('click', async () => {
      const btn = document.getElementById('btnToggleSentinel');
      const nextEnabled = !(state.sentinelStatus && state.sentinelStatus.enabled);
      btn.disabled = true;
      try {
        state.sentinelStatus = await apiFetch(`/api/sentinel/toggle?lang=${encodeURIComponent(state.lang)}`, {
          method: 'POST',
          body: JSON.stringify({ enabled: nextEnabled, interval_seconds: 5 }),
        });
        renderSentinelCard();
        showToast(nextEnabled ? t('sentinelToggledOn') : t('sentinelToggledOff'));
      } catch (err) {
        showToast(err.message || t('sentinelToggleFail'), true);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('btnToggleCanary').addEventListener('click', async () => {
      const btn = document.getElementById('btnToggleCanary');
      const nextEnabled = !(state.sentinelStatus && state.sentinelStatus.canary_enabled);
      btn.disabled = true;
      try {
        state.sentinelStatus = await apiFetch(`/api/sentinel/canary?lang=${encodeURIComponent(state.lang)}`, {
          method: 'POST',
          body: JSON.stringify({ enabled: nextEnabled }),
        });
        renderSentinelCard();
        showToast(nextEnabled ? t('canaryToggledOn') : t('canaryToggledOff'));
      } catch (err) {
        showToast(err.message || t('canaryToggleFail'), true);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('btnCheckSentinelNow').addEventListener('click', async () => {
      const btn = document.getElementById('btnCheckSentinelNow');
      btn.disabled = true;
      try {
        const newAlerts = await apiFetch(`/api/sentinel/check?lang=${encodeURIComponent(state.lang)}`, {
          method: 'POST',
          body: '{}',
        });
        await refreshPhase3Data(false);
        const count = Array.isArray(newAlerts) ? newAlerts.length : 0;
        showToast(count > 0 ? t('sentinelCheckFoundFmt', { count }) : t('sentinelCheckNoneToast'));
      } catch (err) {
        showToast(err.message || t('sentinelCheckFail'), true);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('sandboxPreset').addEventListener('change', (ev) => {
      const preset = ev.target.value;
      document.getElementById('sandboxNetwork').value = preset === 'strict' ? 'none' : 'outbound';
      generateSandboxProfile(false);
    });

    document.getElementById('sandboxNetwork').addEventListener('change', () => {
      generateSandboxProfile(false);
    });

    document.getElementById('sandboxConfigForm').addEventListener('submit', (ev) => {
      ev.preventDefault();
      generateSandboxProfile(true);
    });

    document.getElementById('sandboxCheckPresets').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-op]');
      if (!btn) return;
      document.getElementById('sandboxCheckOp').value = btn.dataset.op;
      document.getElementById('sandboxCheckTarget').value = btn.dataset.target;
      document.getElementById('sandboxCheckForm').requestSubmit();
    });

    document.getElementById('sandboxCheckForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const op = document.getElementById('sandboxCheckOp').value;
      const target = document.getElementById('sandboxCheckTarget').value.trim();
      if (!target) return;
      const preset = document.getElementById('sandboxPreset').value || 'standard';
      const networkMode = document.getElementById('sandboxNetwork').value || 'outbound';
      const workDir = document.getElementById('sandboxWorkDir').value.trim();
      state.sandboxSpec = { preset, network_mode: networkMode, work_dir: workDir };

      const btn = document.getElementById('btnCheckSandboxAccess');
      btn.disabled = true;
      try {
        state.sandboxCheckResult = await apiFetch(`/api/sandbox/check?lang=${encodeURIComponent(state.lang)}`, {
          method: 'POST',
          body: JSON.stringify({
            preset,
            network_mode: networkMode,
            work_dir: workDir,
            op,
            target,
          }),
        });
        renderSandboxCheckResult();
      } catch (err) {
        showToast(err.message || t('sandboxCheckFail'), true);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('btnCopySBPL').addEventListener('click', (ev) => {
      if (state.sandboxProfile && state.sandboxProfile.sbpl) {
        copyToClipboard(state.sandboxProfile.sbpl, ev.currentTarget);
      }
    });

    document.getElementById('sentinelAlertSearch').addEventListener('input', (ev) => {
      state.sentinelAlertSearch = ev.target.value.trim();
      renderSentinelAlerts();
    });

    document.getElementById('sentinelAlertFilter').addEventListener('change', (ev) => {
      state.sentinelAlertFilter = ev.target.value;
      renderSentinelAlerts();
    });

    document.getElementById('btnClearSentinelAlerts').addEventListener('click', async () => {
      const btn = document.getElementById('btnClearSentinelAlerts');
      if (!state.clearAlertsConfirmTimer) {
        btn.textContent = t('btnConfirmClearAlerts');
        state.clearAlertsConfirmTimer = setTimeout(() => {
          state.clearAlertsConfirmTimer = null;
          btn.textContent = t('btnClearAlerts');
        }, 4000);
        return;
      }
      clearTimeout(state.clearAlertsConfirmTimer);
      state.clearAlertsConfirmTimer = null;
      btn.textContent = t('btnClearAlerts');
      btn.disabled = true;
      try {
        await apiFetch('/api/sentinel/alerts/clear', { method: 'POST', body: '{}' });
        state.sentinelAlerts = [];
        renderSandboxAndSentinel();
        showToast(t('sentinelAlertsClearedToast'));
      } catch (err) {
        showToast(err.message || t('sentinelAlertsClearFail'), true);
      } finally {
        btn.disabled = false;
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    let savedTheme = 'system';
    try {
      savedTheme = localStorage.getItem(THEME_STORAGE_KEY) || 'system';
    } catch (_) {
      savedTheme = 'system';
    }
    applyTheme(savedTheme);
    applyStaticTranslations();
    wireEvents();
    loadAll();
  });
})();

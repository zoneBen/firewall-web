/* UI 工具：转义、图标、时间格式化、标签、徽章、Toast、弹窗 */
(function () {
  const FW = (window.FW = window.FW || {});
  const ui = (FW.ui = {});

  /* ---------- HTML 转义 ---------- */
  const ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  ui.esc = function (v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ESC_MAP[c]);
  };

  /* ---------- 内联 SVG 图标（stroke 风格） ---------- */
  const ICONS = {
    shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    shieldCheck: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/>',
    grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    inbound: '<path d="M12 3v12"/><path d="M7 10l5 5 5-5"/><path d="M5 21h14"/>',
    outbound: '<path d="M12 21V9"/><path d="M7 14l5-5 5 5"/><path d="M5 3h14"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    plusSquare: '<rect x="3" y="3" width="18" height="18" rx="4"/><path d="M12 8v8M8 12h8"/>',
    history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/>',
    userCog: '<circle cx="9" cy="8" r="4"/><path d="M2 21v-1a7 7 0 0 1 12-4.9"/><circle cx="18" cy="17" r="2.5"/><path d="M18 12.5v1.2M18 20.3v1.2M13.8 14.5l1 .6M21.2 19.4l1 .6M13.8 19.5l1-.6M21.2 14.6l1-.6"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.01a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
    logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="M16 17l5-5-5-5"/><path d="M21 12H9"/>',
    refresh: '<path d="M23 4v6h-6"/><path d="M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10"/><path d="M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/>',
    trash: '<path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/>',
    edit: '<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.12 2.12 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>',
    x: '<path d="M18 6L6 18M6 6l12 12"/>',
    check: '<path d="M20 6L9 17l-5-5"/>',
    alert: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/>',
    info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
    clock: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
    lock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    key: '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
    menu: '<path d="M3 12h18M3 6h18M3 18h18"/>',
    arrowLeft: '<path d="M19 12H5M12 19l-7-7 7-7"/>',
    chevronRight: '<path d="M9 18l6-6-6-6"/>',
    server: '<rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><path d="M6 6.5h.01M6 17.5h.01"/>',
    layers: '<path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/>',
    note: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5"/>',
    download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/>',
    upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M17 8l-5-5-5 5"/><path d="M12 3v12"/>',
    power: '<path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><path d="M12 2v10"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21v-1a8 8 0 0 1 16 0v1"/>',
    shieldOff: '<path d="M19.69 14a6.9 6.9 0 0 0 .31-2V5l-8-3-3.16 1.18"/><path d="M4.73 4.73L4 5v7c0 6 8 10 8 10a20.29 20.29 0 0 0 5.62-4.38"/><path d="M1 1l22 22"/>',
  };

  ui.icon = function (name, size = 18, extraClass = '') {
    const body = ICONS[name] || ICONS.info;
    const s = size || 18;
    return `<svg class="icon ${extraClass}" width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
  };

  /* ---------- 标签映射 ---------- */
  const LABELS = (ui.LABELS = {
    direction: { inbound: '入站', outbound: '出站' },
    action: { allow: '允许', reject: '拒绝', drop: '丢弃' },
    protocol: { tcp: 'TCP', udp: 'UDP', icmp: 'ICMP', all: '全部' },
    role: { admin: '管理员', operator: '操作员' },
    status: { enabled: '启用', disabled: '已禁用', expired: '已过期' },
    policy: { allow: '允许', deny: '拒绝' },
    audit: {
      create_rule: '创建规则', update_rule: '修改规则', delete_rule: '删除规则', toggle_rule: '启停规则',
      expire_rule: '规则到期', import_rules: '导入规则', export_rules: '导出规则',
      login: '登录', logout: '退出登录', login_failed: '登录失败',
      change_password: '修改密码', create_user: '创建用户', update_user: '修改用户',
      delete_user: '删除用户', update_settings: '修改设置', firewall_enable: '启用防火墙',
      firewall_disable: '停用防火墙',
      update_fail2ban: '修改防护设置', ban_ip: '封禁 IP', unban_ip: '解封 IP', forget_ip: '删除风险记录',
    },
    auditOrder: [
      'create_rule', 'update_rule', 'delete_rule', 'toggle_rule', 'expire_rule', 'import_rules', 'export_rules',
      'login', 'logout', 'login_failed', 'change_password',
      'create_user', 'update_user', 'delete_user', 'update_settings', 'firewall_enable', 'firewall_disable',
      'update_fail2ban', 'ban_ip', 'unban_ip', 'forget_ip',
    ],
  });

  ui.auditLabel = function (code) {
    return LABELS.audit[code] || code || '未知操作';
  };

  /* ---------- 时间格式化 ---------- */
  const pad = (n) => String(n).padStart(2, '0');
  ui.fmtTime = function (ts) {
    if (!ts) return '-';
    const d = new Date(ts * 1000);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  };
  ui.fmtShort = function (ts) {
    if (!ts) return '-';
    const d = new Date(ts * 1000);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  };
  ui.toLocalInput = function (ts) {
    const d = new Date(ts * 1000);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  };
  ui.remaining = function (ts) {
    const diff = ts * 1000 - Date.now();
    if (diff <= 0) return '已到期';
    const mins = Math.floor(diff / 60000);
    if (mins < 60) return `剩 ${Math.max(1, mins)} 分钟`;
    const hours = Math.floor(mins / 60);
    if (hours < 24) return `剩 ${hours} 小时 ${mins % 60} 分`;
    const days = Math.floor(hours / 24);
    return `剩 ${days} 天 ${hours % 24} 小时`;
  };
  ui.uptime = function (startedAt, now) {
    const s = Math.max(0, (now || Math.floor(Date.now() / 1000)) - startedAt);
    if (s < 60) return `${s} 秒`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m} 分钟`;
    const h = Math.floor(m / 60);
    if (h < 24) return `${h} 小时 ${m % 60} 分钟`;
    return `${Math.floor(h / 24)} 天 ${h % 24} 小时`;
  };

  /* ---------- 徽章 ---------- */
  ui.badgeAction = function (action) {
    return `<span class="badge badge-action-${ui.esc(action)}">${ui.esc(LABELS.action[action] || action)}</span>`;
  };
  ui.badgeProtocol = function (protocol) {
    return `<span class="badge badge-gray">${ui.esc(LABELS.protocol[protocol] || protocol)}</span>`;
  };
  ui.badgeDirection = function (direction) {
    return `<span class="badge badge-blue">${ui.esc(LABELS.direction[direction] || direction)}</span>`;
  };
  ui.badgeRole = function (role) {
    const cls = role === 'admin' ? 'badge-violet' : 'badge-gray';
    return `<span class="badge ${cls}">${ui.esc(LABELS.role[role] || role)}</span>`;
  };
  ui.badgeResult = function (result) {
    if (result === 'success') return '<span class="badge badge-green">成功</span>';
    if (result === 'partial') return '<span class="badge badge-amber">部分成功</span>';
    return '<span class="badge badge-red">失败</span>';
  };
  ui.badgePolicy = function (policy) {
    if (policy === 'allow') return '<span class="badge badge-green">允许</span>';
    if (policy === 'deny') return '<span class="badge badge-red">拒绝</span>';
    return '<span class="badge badge-gray">未知</span>';
  };
  ui.badgeRun = function (running) {
    return running
      ? '<span class="badge badge-green"><span class="dot"></span>运行中</span>'
      : '<span class="badge badge-red"><span class="dot"></span>未运行</span>';
  };
  ui.expiryHtml = function (rule) {
    if (!rule.expires_at) return '<span class="badge badge-gray">永久</span>';
    const expired = rule.expires_at * 1000 <= Date.now();
    const rem = ui.remaining(rule.expires_at);
    return `<span class="badge ${expired ? 'badge-red' : 'badge-blue'}" title="到期时间 ${ui.esc(ui.fmtTime(rule.expires_at))}">临时 · ${ui.esc(rem)}</span>`;
  };
  ui.ruleSentence = function (rule) {
    const dir = LABELS.direction[rule.direction] || rule.direction;
    const act = LABELS.action[rule.action] || rule.action;
    const proto = LABELS.protocol[rule.protocol] || rule.protocol;
    return `${act}${dir}${proto}流量，源 ${rule.source} → 目的 ${rule.destination}`;
  };

  /* ---------- Toast ---------- */
  ui.toast = function (msg, type = 'success') {
    const root = document.getElementById('toasts');
    if (!root) return;
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    const iconName = type === 'error' ? 'alert' : type === 'info' ? 'info' : 'check';
    el.innerHTML = `${ui.icon(iconName, 16)}<span>${ui.esc(msg)}</span>`;
    root.appendChild(el);
    requestAnimationFrame(() => el.classList.add('show'));
    setTimeout(() => {
      el.classList.remove('show');
      setTimeout(() => el.remove(), 220);
    }, type === 'error' ? 4200 : 2800);
  };

  /* ---------- 弹窗 ---------- */
  let closeCurrent = null;

  ui.openModal = function (html, opts = {}) {
    const root = document.getElementById('modal-root');
    if (closeCurrent) closeCurrent();
    root.innerHTML = `<div class="modal-overlay" data-modal-overlay><div class="modal ${opts.wide ? 'modal-wide' : ''}" role="dialog" aria-modal="true">${html}</div></div>`;
    const overlay = root.firstElementChild;
    const onKey = (e) => {
      if (e.key === 'Escape') close();
    };
    function close() {
      if (closeCurrent !== close) return;
      closeCurrent = null;
      document.removeEventListener('keydown', onKey);
      root.innerHTML = '';
      if (opts.onClose) opts.onClose();
    }
    closeCurrent = close;
    document.addEventListener('keydown', onKey);
    overlay.addEventListener('mousedown', (e) => {
      if (e.target === overlay) close();
    });
    overlay.querySelectorAll('[data-modal-close]').forEach((b) => b.addEventListener('click', close));
    return { overlay, close };
  };

  ui.closeModal = function () {
    if (closeCurrent) closeCurrent();
  };

  ui.confirm = function ({ title, html, confirmText = '确认', cancelText = '取消', danger = false }) {
    return new Promise((resolve) => {
      let done = false;
      const finish = (v) => {
        if (done) return;
        done = true;
        resolve(v);
      };
      const m = ui.openModal(
        `<div class="modal-head"><h3>${ui.esc(title || '请确认')}</h3><button class="icon-btn" data-modal-close type="button" aria-label="关闭">${ui.icon('x', 18)}</button></div>
         <div class="modal-body">${html || ''}</div>
         <div class="modal-foot"><button class="btn btn-ghost" type="button" data-act="cancel">${ui.esc(cancelText)}</button><button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" type="button" data-act="ok">${ui.esc(confirmText)}</button></div>`,
        { onClose: () => finish(false) }
      );
      m.overlay.querySelector('[data-act="cancel"]').addEventListener('click', () => {
        finish(false);
        m.close();
      });
      const okBtn = m.overlay.querySelector('[data-act="ok"]');
      okBtn.addEventListener('click', () => {
        finish(true);
        m.close();
      });
      okBtn.focus();
    });
  };

  /* ---------- 密码强度提示 ---------- */
  ui.passwordChecks = function (pw) {
    return [
      { label: '长度至少 8 位', ok: (pw || '').length >= 8 && (pw || '').length <= 128 },
      { label: '包含英文字母', ok: /[A-Za-z]/.test(pw || '') },
      { label: '包含数字', ok: /\d/.test(pw || '') },
    ];
  };
})();

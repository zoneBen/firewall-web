/* 应用入口：登录、外壳（侧边栏 + 顶栏）、哈希路由 */
(function () {
  const FW = window.FW;
  const { api, ui, pages } = FW;

  const state = (FW.state = { user: null, status: null, meta: { version: '' }, route: null, navToken: 0 });

  const NAV = [
    { key: 'dashboard', label: '仪表盘', icon: 'grid', href: '#/dashboard' },
    { key: 'inbound', label: '入站规则', icon: 'inbound', href: '#/rules/inbound' },
    { key: 'outbound', label: '出站规则', icon: 'outbound', href: '#/rules/outbound' },
    { key: 'new', label: '新建规则', icon: 'plusSquare', href: '#/rules/new' },
    { key: 'fail2ban', label: '入侵防护', icon: 'shield', href: '#/fail2ban' },
    { key: 'audit', label: '审计日志', icon: 'history', href: '#/audit' },
    { key: 'users', label: '用户设置', icon: 'userCog', href: '#/users' },
    { key: 'settings', label: '系统设置', icon: 'settings', href: '#/settings' },
  ];

  function appEl() {
    return document.getElementById('app');
  }

  /* ======================================================================
     登录页
     ====================================================================== */
  function renderLogin(notice) {
    document.body.classList.remove('nav-open');
    const ver = (state.meta && state.meta.version) || '';
    appEl().innerHTML = `
      <div class="login-page">
        <header class="login-top">
          <div class="brand-inline">
            <span class="brand-mark">${ui.icon('shieldCheck', 18)}</span>
            <span class="brand-name">FW Admin</span>
          </div>
          <span class="pill ok"><span class="dot"></span>HTTPS 已启用</span>
        </header>
        <main class="login-main">
          <section class="login-card">
            <div class="login-emblem">${ui.icon('shield', 26)}</div>
            <h1>登录防火墙管理面板</h1>
            <p class="login-sub">firewalld-web · 统一管理 ufw / firewalld / iptables</p>
            <div id="login-error" class="alert alert-danger" ${notice ? '' : 'hidden'}>${ui.icon('alert', 16)}<span>${ui.esc(notice || '')}</span></div>
            <form id="login-form" novalidate autocomplete="on">
              <div class="field">
                <label for="login-user">用户名</label>
                <input class="input" id="login-user" name="username" autocomplete="username" placeholder="请输入用户名" required>
              </div>
              <div class="field">
                <label for="login-pass">密码</label>
                <input class="input" id="login-pass" name="password" type="password" autocomplete="current-password" placeholder="请输入密码" required>
              </div>
              <button class="btn btn-primary btn-block btn-lg" type="submit" id="login-btn">登录</button>
            </form>
            <div class="login-secure">${ui.icon('lock', 14)} 默认启用 TLS 加密访问</div>
          </section>
        </main>
        <footer class="login-foot">
          <div class="foot-left">${ui.icon('shield', 16)}<span>Rust Firewall Web Console</span></div>
          <div class="foot-center">
            <div>Rust Firewall Web Console</div>
            <div class="foot-sub">ufw / firewalld · iptables / nftables</div>
          </div>
          <div class="foot-right">${ver ? 'v' + ui.esc(ver) : ''}</div>
        </footer>
      </div>`;

    const form = document.getElementById('login-form');
    const errBox = document.getElementById('login-error');
    const btn = document.getElementById('login-btn');
    const userInput = document.getElementById('login-user');
    const passInput = document.getElementById('login-pass');
    userInput.focus();

    function showError(msg) {
      errBox.hidden = false;
      errBox.querySelector('span').textContent = msg;
    }

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const username = userInput.value.trim();
      const password = passInput.value;
      if (!username || !password) {
        showError('请输入用户名和密码');
        return;
      }
      btn.disabled = true;
      btn.textContent = '登录中…';
      try {
        const data = await api.post('/api/auth/login', { username, password });
        state.user = data.user;
        errBox.hidden = true;
        if (!location.hash || location.hash === '#' || location.hash === '#/') {
          location.hash = '#/dashboard';
        }
        renderShell();
        route();
      } catch (err) {
        showError(err.message || '登录失败');
        passInput.value = '';
        passInput.focus();
      } finally {
        btn.disabled = false;
        btn.textContent = '登录';
      }
    });
  }

  /* ======================================================================
     应用外壳
     ====================================================================== */
  function renderShell() {
    const u = state.user;
    const initial = (u.username || '?').slice(0, 1).toUpperCase();
    const navHtml = NAV.map(
      (n) => `<a class="nav-item" data-nav="${n.key}" href="${n.href}">${ui.icon(n.icon, 18)}<span>${ui.esc(n.label)}</span></a>`
    ).join('');

    appEl().innerHTML = `
      <div class="app">
        <aside class="sidebar" id="sidebar" aria-label="主导航">
          <div class="sidebar-brand">
            <span class="brand-mark">${ui.icon('shieldCheck', 18)}</span>
            <div><div class="brand-name">FW Admin</div><div class="brand-sub">Firewall Console</div></div>
          </div>
          <div class="nav-label">管理</div>
          <nav class="nav">${navHtml}</nav>
          <div class="sidebar-foot">
            <div class="side-card" id="side-card">
              <span class="side-dot"></span>
              <div><div class="side-title">firewalld-web</div><div class="side-sub">正在获取后端状态…</div></div>
            </div>
          </div>
        </aside>
        <div class="sidebar-scrim" id="sidebar-scrim"></div>
        <div class="main">
          <header class="topbar">
            <div class="topbar-left">
              <button class="icon-btn menu-btn" id="menu-btn" type="button" aria-label="打开导航">${ui.icon('menu', 20)}</button>
              <div id="topbar-status" class="topbar-left"></div>
            </div>
            <div class="topbar-right">
              <div class="user-chip" title="${ui.esc(u.username)}">
                <span class="avatar">${ui.esc(initial)}</span>
                <div class="user-meta">
                  <div class="user-name">${ui.esc(u.username)}</div>
                  <div class="user-role">${ui.esc(ui.LABELS.role[u.role] || u.role)}</div>
                </div>
              </div>
              <button class="icon-btn" id="logout-btn" type="button" title="退出登录" aria-label="退出登录">${ui.icon('logout', 18)}</button>
            </div>
          </header>
          <div id="view" class="view"></div>
        </div>
      </div>`;

    document.getElementById('menu-btn').addEventListener('click', () => document.body.classList.toggle('nav-open'));
    document.getElementById('sidebar-scrim').addEventListener('click', () => document.body.classList.remove('nav-open'));
    document.getElementById('logout-btn').addEventListener('click', doLogout);
    updateChrome();
  }

  function updateChrome() {
    const s = state.status;
    if (!s) return;
    const b = s.backend || {};
    const pills = document.getElementById('topbar-status');
    if (pills) {
      pills.innerHTML = `
        <span class="pill">后端: ${ui.esc(b.name || '-')}</span>
        <span class="pill ${b.running ? 'ok' : 'bad'}"><span class="dot"></span>${b.running ? '运行中' : '未运行'}</span>
        <span class="pill ok"><span class="dot"></span>HTTPS 已启用</span>`;
    }
    const card = document.getElementById('side-card');
    if (card) {
      card.innerHTML = `
        <span class="side-dot ${b.running ? '' : 'off'}"></span>
        <div>
          <div class="side-title">${ui.esc(b.display_name || 'firewalld-web')}</div>
          <div class="side-sub">v${ui.esc(s.version || (state.meta && state.meta.version) || '')} · ${b.running ? '后端运行中' : '后端未运行'}</div>
        </div>`;
    }
  }

  async function refreshStatus() {
    try {
      state.status = await api.get('/api/status');
      if (state.status && state.status.version) state.meta.version = state.status.version;
      updateChrome();
    } catch (e) {
      /* 状态刷新失败不影响页面 */
    }
  }

  function setActiveNav(key) {
    document.querySelectorAll('.nav-item').forEach((el) => {
      el.classList.toggle('active', el.getAttribute('data-nav') === key);
    });
  }

  async function doLogout() {
    try {
      await api.post('/api/auth/logout');
    } catch (e) {
      /* 忽略：会话可能已失效 */
    }
    state.user = null;
    state.status = null;
    renderLogin();
    ui.toast('已安全退出登录', 'info');
  }

  /* ======================================================================
     路由
     ====================================================================== */
  function parseRoute() {
    const raw = (location.hash || '#/dashboard').replace(/^#\/?/, '');
    const parts = raw.split('/').filter(Boolean).map((p) => {
      try { return decodeURIComponent(p); } catch (e) { return p; }
    });
    const [a, b, c] = parts;
    if (!a || a === 'dashboard') return { key: 'dashboard', page: 'dashboard', params: {} };
    if (a === 'rules' && b === 'new') return { key: 'new', page: 'ruleForm', params: { mode: 'new' } };
    if (a === 'rules' && b && c === 'edit') return { key: '', page: 'ruleForm', params: { mode: 'edit', id: Number(b) } };
    if (a === 'rules' && (b === 'inbound' || b === 'outbound')) return { key: b, page: 'rules', params: { direction: b } };
    if (a === 'fail2ban') return { key: 'fail2ban', page: 'fail2ban', params: {} };
    if (a === 'audit') return { key: 'audit', page: 'audit', params: {} };
    if (a === 'users') return { key: 'users', page: 'users', params: {} };
    if (a === 'settings') return { key: 'settings', page: 'settings', params: {} };
    return { key: 'dashboard', page: 'dashboard', params: {} };
  }

  const PAGE_TITLES = {
    dashboard: '仪表盘', rules: '规则管理', ruleForm: '规则配置', fail2ban: '入侵防护', audit: '操作审计日志', users: '用户设置', settings: '系统设置',
  };

  async function route() {
    if (!state.user) return;
    if (!document.getElementById('view')) renderShell();
    const r = parseRoute();
    state.route = r;
    setActiveNav(r.key);
    document.body.classList.remove('nav-open');
    document.title = `${PAGE_TITLES[r.page] || 'FW Admin'} · FW Admin`;
    refreshStatus();
    const token = ++state.navToken;
    const view = document.getElementById('view');
    view.innerHTML = `<div class="loading"><span class="spinner"></span>正在加载…</div>`;
    try {
      const page = pages[r.page];
      if (!page || typeof page.render !== 'function') throw new Error('页面不存在');
      await page.render(view, r.params, token);
    } catch (e) {
      if (e && e.status === 401) return;
      if (token !== state.navToken) return;
      view.innerHTML = `
        <div class="card"><div class="empty">
          <div class="empty-icon">${ui.icon('alert', 22)}</div>
          <h3>页面加载失败</h3>
          <p>${ui.esc((e && e.message) || '未知错误')}</p>
          <button class="btn btn-ghost" type="button" id="retry-btn">${ui.icon('refresh', 16)} 重试</button>
        </div></div>`;
      const btn = document.getElementById('retry-btn');
      if (btn) btn.addEventListener('click', () => route());
    }
  }

  /* ======================================================================
     启动
     ====================================================================== */
  FW.onUnauthorized = function () {
    if (state.user) {
      state.user = null;
      state.status = null;
      renderLogin('会话已过期，请重新登录');
    }
  };

  FW.app = {
    route,
    refreshStatus,
    updateChrome,
    doLogout,
    isAdmin: () => !!(state.user && state.user.role === 'admin'),
  };

  window.addEventListener('hashchange', () => {
    if (state.user) route();
  });

  async function boot() {
    try {
      state.meta = await api.get('/api/meta');
    } catch (e) { /* ignore */ }
    try {
      const me = await api.get('/api/auth/me');
      state.user = me.user;
      renderShell();
      await route();
    } catch (e) {
      if (e && e.status === 401) {
        renderLogin();
      } else {
        appEl().innerHTML = `<div class="loading"><span class="spinner"></span>正在连接服务器…</div>`;
        setTimeout(boot, 2000);
      }
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();

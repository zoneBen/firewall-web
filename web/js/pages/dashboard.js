/* 仪表盘 */
(function () {
  const FW = window.FW;
  const { api, ui } = FW;
  FW.pages = FW.pages || {};

  function statCard(icon, tone, label, value, sub, opts) {
    opts = opts || {};
    return `<div class="card stat-card">
      <span class="stat-icon tone-${tone}">${ui.icon(icon, 20)}</span>
      <div style="min-width:0">
        <div class="stat-label">${ui.esc(label)}</div>
        <div class="stat-value ${opts.small ? 'sm' : ''}">${ui.esc(String(value))}</div>
        <div class="stat-sub ${opts.warn ? 'warn' : ''}">${ui.esc(sub)}</div>
      </div>
    </div>`;
  }

  function recentRows(items) {
    if (!items || !items.length) {
      return `<tr><td colspan="5"><div class="empty"><div class="empty-icon">${ui.icon('history', 20)}</div><h3>暂无审计记录</h3><p>所有规则变更、登录与系统设置操作都会记录在这里</p></div></td></tr>`;
    }
    return items
      .map(
        (e) => `<tr>
          <td class="cell-time mono">${ui.esc(ui.fmtShort(e.ts))}</td>
          <td class="td-strong">${ui.esc(e.user)}</td>
          <td class="cell-op">${ui.esc(ui.auditLabel(e.action))}</td>
          <td>${ui.badgeResult(e.result)}</td>
          <td><span class="cell-summary" title="${ui.esc(e.summary)}">${ui.esc(e.summary)}</span></td>
        </tr>`
      )
      .join('');
  }

  function expiringHtml(items) {
    if (!items || !items.length) {
      return `<div class="empty" style="padding:26px 10px"><div class="empty-icon">${ui.icon('clock', 20)}</div><h3>暂无临时规则</h3><p>创建规则时选择有效期，到期后会自动禁用并删除</p></div>`;
    }
    return (
      `<div class="expire-list">` +
      items
        .map((r) => {
          const soon = r.expires_at * 1000 - Date.now() < 3600 * 1000;
          return `<a class="expire-item" href="#/rules/${r.id}/edit">
            <div class="expire-top">${ui.badgeAction(r.action)}${ui.badgeDirection(r.direction)}<span class="expire-title">#${r.id} · ${ui.esc(ui.LABELS.protocol[r.protocol] || r.protocol)} ${ui.esc(r.ports_display)}</span></div>
            <div class="expire-meta"><span class="mono">${ui.esc(r.source)} → ${ui.esc(r.destination)}</span><span class="badge ${soon ? 'badge-red' : 'badge-amber'}" title="到期时间 ${ui.esc(ui.fmtTime(r.expires_at))}">${ui.esc(ui.remaining(r.expires_at))}</span></div>
          </a>`;
        })
        .join('') +
      `</div>`
    );
  }

  FW.pages.dashboard = {
    render: async function (view, params, token) {
      const d = await api.get('/api/dashboard');
      if (token !== FW.state.navToken) return;
      FW.state.status = Object.assign({}, FW.state.status || {}, {
        version: d.version, backend: d.backend, https: d.https, started_at: d.started_at,
      });
      FW.app.updateChrome();

      const c = d.counts;
      const b = d.backend;
      const policies = b.policies || {};
      const inb = policies.inbound;
      const outb = policies.outbound;

      view.innerHTML = `
        <div class="page-head">
          <div>
            <h1>仪表盘</h1>
            <p class="page-sub">防火墙运行概览与最近操作 · 更新于 ${ui.esc(ui.fmtShort(d.server_time))}</p>
          </div>
          <div class="page-actions">
            <button class="btn btn-ghost" type="button" id="dash-refresh">${ui.icon('refresh', 16)} 刷新</button>
            <a class="btn btn-primary" href="#/rules/new">${ui.icon('plus', 16)} 新建规则</a>
          </div>
        </div>

        <div class="stat-grid">
          ${statCard('layers', 'blue', '当前规则', c.total, `入站 ${c.inbound} 条 · 出站 ${c.outbound} 条`)}
          ${statCard('clock', 'amber', '临时规则', c.temporary, c.expiring_soon > 0 ? `${c.expiring_soon} 条将在 24 小时内到期` : '暂无即将到期的规则', { warn: c.expiring_soon > 0 })}
          ${statCard('history', 'violet', '今日审计', d.today_audit, `累计 ${d.total_audit} 条操作记录`)}
          ${statCard('server', b.running ? 'green' : 'red', '防火墙后端', b.display_name, b.running ? '后端运行中，规则已实时生效' : '后端未运行，请检查防火墙服务', { small: true })}
        </div>

        <div class="dash-grid">
          <div class="dash-col">
            <section class="card">
              <div class="card-head">
                <div class="card-title">后端与默认策略</div>
                ${ui.badgeRun(b.running)}
              </div>
              <div class="card-body">
                <dl class="kv">
                  <div><dt>后端引擎</dt><dd>${ui.esc(b.display_name)}</dd></div>
                  <div><dt>入站默认策略</dt><dd>${ui.badgePolicy(inb)} <span class="hint" style="display:inline;margin-left:6px">未命中规则的入站流量</span></dd></div>
                  <div><dt>出站默认策略</dt><dd>${ui.badgePolicy(outb)} <span class="hint" style="display:inline;margin-left:6px">未命中规则的出站流量</span></dd></div>
                  <div><dt>管理地址</dt><dd class="mono">${ui.esc(FW.api.baseUrl())}</dd></div>
                  <div><dt>已运行</dt><dd>${ui.esc(ui.uptime(d.started_at, d.server_time))}</dd></div>
                </dl>
                <div class="card-foot-link"><a class="link" href="#/settings">前往系统设置 ${ui.icon('chevronRight', 14)}</a></div>
              </div>
            </section>

            <section class="card">
              <div class="card-head">
                <div class="card-title">最近操作</div>
                <a class="link" href="#/audit">查看审计日志 ${ui.icon('chevronRight', 14)}</a>
              </div>
              <div class="table-wrap">
                <table class="table">
                  <thead><tr><th>时间</th><th>用户</th><th>操作</th><th>结果</th><th>详情</th></tr></thead>
                  <tbody>${recentRows(d.recent_audit)}</tbody>
                </table>
              </div>
            </section>
          </div>

          <div class="dash-col">
            <section class="card">
              <div class="card-head">
                <div class="card-title">即将到期的临时规则</div>
                <span class="badge badge-amber">${(d.expiring || []).length}</span>
              </div>
              <div class="card-body">${expiringHtml(d.expiring)}</div>
            </section>

            <section class="card">
              <div class="card-head"><div class="card-title">快捷入口</div></div>
              <div class="card-body">
                <div class="quick-grid">
                  <a class="quick-link" href="#/rules/new"><span class="quick-icon">${ui.icon('inbound', 17)}</span><span><span class="quick-text">新建入站规则</span><div class="quick-sub">控制外部访问本机</div></span></a>
                  <a class="quick-link" href="#/rules/new"><span class="quick-icon">${ui.icon('outbound', 17)}</span><span><span class="quick-text">新建出站规则</span><div class="quick-sub">控制本机访问外部</div></span></a>
                  <a class="quick-link" href="#/audit"><span class="quick-icon">${ui.icon('history', 17)}</span><span><span class="quick-text">审计日志</span><div class="quick-sub">追溯每一次操作</div></span></a>
                  <a class="quick-link" href="#/users"><span class="quick-icon">${ui.icon('lock', 17)}</span><span><span class="quick-text">修改密码</span><div class="quick-sub">账号与密码安全</div></span></a>
                </div>
              </div>
            </section>
          </div>
        </div>`;

      const btn = document.getElementById('dash-refresh');
      if (btn) btn.addEventListener('click', () => FW.app.route());
    },
  };
})();

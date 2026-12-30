/* 入站规则 / 出站规则列表 */
(function () {
  const FW = window.FW;
  const { api, ui } = FW;
  FW.pages = FW.pages || {};

  const state = {
    direction: 'inbound',
    filters: { q: '', action: 'all', protocol: 'all', status: 'all' },
    rules: [],
    counts: null,
    todayAudit: 0,
  };

  function filtered() {
    const f = state.filters;
    const kw = f.q.trim().toLowerCase();
    return state.rules.filter((r) => {
      if (f.action !== 'all' && r.action !== f.action) return false;
      if (f.protocol !== 'all' && r.protocol !== f.protocol) return false;
      if (f.status !== 'all') {
        if (f.status === 'temporary' && !r.expires_at) return false;
        if (f.status === 'permanent' && r.expires_at) return false;
        if (['enabled', 'disabled', 'expired'].includes(f.status) && r.status !== f.status) return false;
      }
      if (kw) {
        const hay = [String(r.id), r.source, r.destination, r.ports_display, r.comment || '', r.interface || '']
          .join(' ')
          .toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
  }

  function rowHtml(r) {
    const dirIcon = r.direction === 'inbound' ? 'inbound' : 'outbound';
    const disabledAttr = r.status === 'expired' ? 'disabled' : '';
    const checked = r.enabled && r.status !== 'expired' ? 'checked' : '';
    const statusLabel = ui.LABELS.status[r.status] || r.status;
    const note = r.comment
      ? `<span class="cell-note" title="${ui.esc(r.comment)}">${ui.icon('note', 13)}</span>`
      : '';
    return `<tr data-id="${r.id}">
      <td class="mono cell-id">#${r.id}${note}</td>
      <td><span class="cell-dir">${ui.icon(dirIcon, 15)}${ui.esc(ui.LABELS.direction[r.direction])}</span></td>
      <td>${ui.badgeProtocol(r.protocol)}</td>
      <td class="mono">${ui.esc(r.source)}</td>
      <td class="mono">${ui.esc(r.destination)}</td>
      <td class="mono">${ui.esc(r.ports_display)}</td>
      <td>${ui.badgeAction(r.action)}</td>
      <td>${ui.expiryHtml(r)}</td>
      <td>
        <span class="status-cell">
          <label class="switch" title="${r.status === 'expired' ? '规则已过期' : (r.enabled ? '点击禁用' : '点击启用')}">
            <input type="checkbox" data-act="toggle" ${checked} ${disabledAttr} aria-label="启用或禁用规则 #${r.id}">
            <span class="switch-track"></span>
          </label>
          <span class="status-text ${ui.esc(r.status)}">${ui.esc(statusLabel)}</span>
        </span>
      </td>
      <td class="cell-actions">
        <span class="row-actions">
          <button class="btn-link" type="button" data-act="edit">${ui.icon('edit', 13)} 编辑</button>
          <button class="btn-link danger" type="button" data-act="delete">${ui.icon('trash', 13)} 删除</button>
        </span>
      </td>
    </tr>`;
  }

  function tableRegionHtml() {
    const list = filtered();
    if (!state.rules.length) {
      const label = ui.LABELS.direction[state.direction];
      return `<div class="empty">
        <div class="empty-icon">${ui.icon(state.direction === 'inbound' ? 'inbound' : 'outbound', 22)}</div>
        <h3>还没有${label}规则</h3>
        <p>创建${label}规则来精确控制${state.direction === 'inbound' ? '外部访问本机' : '本机访问外部'}的流量，也可以为规则设置有效期用于临时调试。</p>
        <a class="btn btn-primary" href="#/rules/new">${ui.icon('plus', 16)} 新建${label}规则</a>
      </div>`;
    }
    if (!list.length) {
      return `<div class="empty">
        <div class="empty-icon">${ui.icon('search', 22)}</div>
        <h3>没有符合条件的规则</h3>
        <p>尝试调整搜索关键字或筛选条件。</p>
        <button class="btn btn-ghost" type="button" id="clear-filters">清除筛选条件</button>
      </div>`;
    }
    return `<div class="table-wrap"><table class="table">
      <thead><tr>
        <th>ID</th><th>方向</th><th>协议</th><th>源地址</th><th>目的地址</th><th>端口</th>
        <th>动作</th><th>有效期</th><th>状态</th><th>操作</th>
      </tr></thead>
      <tbody>${list.map(rowHtml).join('')}</tbody>
    </table></div>`;
  }

  function options(map, allLabel) {
    return `<option value="all">${allLabel}</option>` +
      Object.keys(map).map((k) => `<option value="${k}">${ui.esc(map[k])}</option>`).join('');
  }

  FW.pages.rules = {
    render: async function (view, params, token) {
      const direction = params.direction === 'outbound' ? 'outbound' : 'inbound';
      if (state.direction !== direction) {
        state.direction = direction;
        state.filters = { q: '', action: 'all', protocol: 'all', status: 'all' };
      }
      state.direction = direction;
      const [dash, data] = await Promise.all([
        api.get('/api/dashboard'),
        api.get('/api/rules?direction=' + direction),
      ]);
      if (token !== FW.state.navToken) return;

      state.rules = data.items || [];
      state.counts = dash.counts || null;
      state.todayAudit = dash.today_audit || 0;

      const label = ui.LABELS.direction[direction];
      const dirCount = state.counts ? state.counts[direction] : state.rules.length;
      const tempCount = state.rules.filter((r) => r.expires_at).length;

      view.innerHTML = `
        <div class="page-head">
          <div>
            <h1>${label}规则</h1>
            <p class="page-sub">${direction === 'inbound'
              ? '控制外部访问本机的流量，命中规则的请求按动作处理，未命中的走入站默认策略'
              : '控制本机访问外部的流量，命中规则的请求按动作处理，未命中的走出站默认策略'}</p>
          </div>
          <div class="rules-head-right">
            <div class="mini-stats">
              <div class="mini-stat"><div class="label">当前规则</div><div class="value">${dirCount}</div></div>
              <div class="mini-stat"><div class="label">临时规则</div><div class="value">${tempCount}</div></div>
              <div class="mini-stat"><div class="label">今日审计</div><div class="value">${state.todayAudit}</div></div>
            </div>
            <div class="page-actions">
              <button class="btn btn-ghost" type="button" id="rules-refresh">${ui.icon('refresh', 16)} 刷新</button>
              <a class="btn btn-primary" href="#/rules/new">${ui.icon('plus', 16)} 新建规则</a>
            </div>
          </div>
        </div>

        <section class="card">
          <div class="toolbar">
            <div class="search-box">
              ${ui.icon('search', 16)}
              <input id="rule-search" class="input input-sm" placeholder="搜索 IP、端口、备注或 ID" value="${ui.esc(state.filters.q)}" autocomplete="off">
            </div>
            <select id="rule-action" class="select select-sm" aria-label="按动作筛选">${options(ui.LABELS.action, '全部动作')}</select>
            <select id="rule-protocol" class="select select-sm" aria-label="按协议筛选">${options(ui.LABELS.protocol, '全部协议')}</select>
            <select id="rule-status" class="select select-sm" aria-label="按状态筛选">
              <option value="all">全部状态</option>
              <option value="enabled">已启用</option>
              <option value="disabled">已禁用</option>
              <option value="expired">已过期</option>
              <option value="temporary">临时规则</option>
              <option value="permanent">永久规则</option>
            </select>
            <span class="toolbar-spacer"></span>
            <span class="toolbar-count" id="rule-count"></span>
          </div>
          <div id="rules-region">${tableRegionHtml()}</div>
        </section>`;

      // 回填筛选控件
      const actionSel = document.getElementById('rule-action');
      const protoSel = document.getElementById('rule-protocol');
      const statusSel = document.getElementById('rule-status');
      const searchInput = document.getElementById('rule-search');
      actionSel.value = state.filters.action;
      protoSel.value = state.filters.protocol;
      statusSel.value = state.filters.status;

      function refreshRegion() {
        const region = document.getElementById('rules-region');
        if (!region) return;
        region.innerHTML = tableRegionHtml();
        const count = document.getElementById('rule-count');
        if (count) count.textContent = `显示 ${filtered().length} / ${state.rules.length} 条`;
        const clearBtn = document.getElementById('clear-filters');
        if (clearBtn) {
          clearBtn.addEventListener('click', () => {
            state.filters = { q: '', action: 'all', protocol: 'all', status: 'all' };
            searchInput.value = '';
            actionSel.value = 'all';
            protoSel.value = 'all';
            statusSel.value = 'all';
            refreshRegion();
          });
        }
      }

      actionSel.addEventListener('change', () => { state.filters.action = actionSel.value; refreshRegion(); });
      protoSel.addEventListener('change', () => { state.filters.protocol = protoSel.value; refreshRegion(); });
      statusSel.addEventListener('change', () => { state.filters.status = statusSel.value; refreshRegion(); });
      let searchTimer = null;
      searchInput.addEventListener('input', () => {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(() => { state.filters.q = searchInput.value; refreshRegion(); }, 120);
      });

      document.getElementById('rules-refresh').addEventListener('click', () => FW.app.route());

      // 表格事件委托
      const region = document.getElementById('rules-region');
      region.addEventListener('click', async (e) => {
        const btn = e.target.closest('button[data-act]');
        if (!btn) return;
        const tr = btn.closest('tr');
        if (!tr) return;
        const id = Number(tr.dataset.id);
        const act = btn.getAttribute('data-act');
        if (act === 'edit') {
          location.hash = `#/rules/${id}/edit`;
        } else if (act === 'delete') {
          const r = state.rules.find((x) => x.id === id);
          if (!r) return;
          const ok = await ui.confirm({
            title: `删除规则 #${id}`,
            html: `<p>确定要删除以下规则吗？该操作会立即从防火墙后端移除并记录审计日志，且不可恢复。</p>
                   <p style="margin-top:8px"><b>${ui.esc(ui.ruleSentence(r))}</b></p>`,
            confirmText: '删除规则',
            danger: true,
          });
          if (!ok) return;
          try {
            await api.del(`/api/rules/${id}`);
            ui.toast(`规则 #${id} 已删除`);
            FW.app.route();
          } catch (err) {
            ui.toast(err.message, 'error');
          }
        }
      });
      region.addEventListener('change', async (e) => {
        const cb = e.target.closest('input[data-act="toggle"]');
        if (!cb) return;
        const tr = cb.closest('tr');
        const id = Number(tr.dataset.id);
        const enabled = cb.checked;
        cb.disabled = true;
        try {
          await api.post(`/api/rules/${id}/toggle`, { enabled });
          ui.toast(enabled ? `规则 #${id} 已启用` : `规则 #${id} 已禁用`);
          FW.app.route();
        } catch (err) {
          cb.checked = !enabled;
          cb.disabled = false;
          ui.toast(err.message, 'error');
        }
      });

      refreshRegion();
    },
  };
})();

/* 操作审计日志 */
(function () {
  const FW = window.FW;
  const { api, ui } = FW;
  FW.pages = FW.pages || {};

  const state = {
    range: 'today',
    action: 'all',
    q: '',
    page: 1,
    pageSize: 12,
    selectedId: null,
    data: null,
    actions: null,
  };

  const RANGES = [
    { value: 'today', label: '今日' },
    { value: '7d', label: '近 7 天' },
    { value: '30d', label: '近 30 天' },
    { value: 'all', label: '全部' },
  ];

  function buildQuery() {
    const p = new URLSearchParams();
    p.set('range', state.range);
    if (state.action !== 'all') p.set('action', state.action);
    if (state.q.trim()) p.set('q', state.q.trim());
    p.set('page', String(state.page));
    p.set('page_size', String(state.pageSize));
    return p.toString();
  }

  function actionList() {
    if (state.actions && state.actions.length) return state.actions;
    return Object.keys(ui.LABELS.audit).map((code) => ({ code, label: ui.LABELS.audit[code] }));
  }

  function chipsHtml() {
    const list = actionList();
    return (
      `<button class="chip ${state.action === 'all' ? 'active' : ''}" type="button" data-action="all">全部</button>` +
      list
        .map(
          (a) =>
            `<button class="chip ${state.action === a.code ? 'active' : ''}" type="button" data-action="${ui.esc(a.code)}">${ui.esc(a.label)}</button>`
        )
        .join('')
    );
  }

  function resultsHtml() {
    const d = state.data;
    if (!d) return '';
    if (!d.items.length) {
      return `<div class="empty">
          <div class="empty-icon">${ui.icon('history', 22)}</div>
          <h3>没有符合条件的审计记录</h3>
          <p>尝试调整时间范围、操作类型或搜索关键字。</p>
        </div>
        <div class="pager"><span>共 0 条记录</span></div>`;
    }
    const rows = d.items
      .map(
        (e) => `<tr data-id="${e.id}" class="${e.id === state.selectedId ? 'selected' : ''}">
          <td class="mono cell-time">${ui.esc(ui.fmtShort(e.ts))}</td>
          <td class="td-strong">${ui.esc(e.user)}</td>
          <td class="mono">${ui.esc(e.ip)}</td>
          <td class="cell-op">${ui.esc(ui.auditLabel(e.action))}</td>
          <td>${ui.badgeResult(e.result)}</td>
          <td><span class="cell-summary" title="${ui.esc(e.summary)}">${ui.esc(e.summary)}</span></td>
        </tr>`
      )
      .join('');
    return `<div class="table-wrap"><table class="table audit-table">
        <thead><tr><th>时间</th><th>用户</th><th>客户端IP</th><th>操作</th><th>结果</th><th>详情</th></tr></thead>
        <tbody>${rows}</tbody>
      </table></div>
      <div class="pager">
        <span>共 ${d.total} 条 · 第 ${d.page} / ${d.total_pages} 页</span>
        <div class="pager-btns">
          <button class="btn btn-ghost btn-sm" type="button" data-pg="prev" ${d.page <= 1 ? 'disabled' : ''}>上一页</button>
          <button class="btn btn-ghost btn-sm" type="button" data-pg="next" ${d.page >= d.total_pages ? 'disabled' : ''}>下一页</button>
        </div>
      </div>`;
  }

  function detailHtml() {
    const d = state.data;
    const e = d && d.items.find((x) => x.id === state.selectedId);
    if (!e) {
      return `<div class="empty" style="padding:36px 12px">
          <div class="empty-icon">${ui.icon('note', 20)}</div>
          <h3>选择一条记录</h3>
          <p>点击左侧任意审计记录，在此查看完整变更详情。</p>
        </div>`;
    }
    const fields = (e.detail || [])
      .map((f) => `<div><dt>${ui.esc(f.label)}</dt><dd>${ui.esc(f.value)}</dd></div>`)
      .join('');
    return `
      <div class="detail-head">
        <span class="detail-op">${ui.esc(ui.auditLabel(e.action))}</span>
        ${ui.badgeResult(e.result)}
      </div>
      <div class="detail-summary">${ui.esc(e.summary)}</div>
      <dl class="kv kv-detail">
        <div><dt>记录编号</dt><dd>#${e.id}</dd></div>
        <div><dt>时间</dt><dd>${ui.esc(ui.fmtTime(e.ts))}</dd></div>
        <div><dt>操作用户</dt><dd>${ui.esc(e.user)}</dd></div>
        <div><dt>客户端IP</dt><dd class="mono">${ui.esc(e.ip)}</dd></div>
        <div><dt>结果</dt><dd>${e.result === 'success' ? '成功' : '失败'}</dd></div>
      </dl>
      ${fields ? `<div class="detail-section">变更详情</div><dl class="kv kv-detail">${fields}</dl>` : ''}`;
  }

  FW.pages.audit = {
    render: async function (view, params, token) {
      state.page = 1;
      state.selectedId = null;
      const me = FW.state.user || {};

      view.innerHTML = `
        <div class="page-head">
          <div>
            <h1>操作审计日志</h1>
            <p class="page-sub">记录每一次规则变更、登录、用户与系统设置操作，可追溯到人、时间与来源 IP</p>
          </div>
          <div class="page-actions">
            <span class="pill">${ui.icon('user', 14)} 用户: ${ui.esc(me.username || '-')}</span>
            <span class="pill ok"><span class="dot"></span>HTTPS 已启用</span>
            <button class="btn btn-ghost" type="button" id="audit-refresh">${ui.icon('refresh', 16)} 刷新</button>
          </div>
        </div>

        <div class="audit-layout">
          <section class="card">
            <div class="audit-toolbar">
              <div class="audit-row">
                <select id="audit-range" class="select select-sm" style="width:auto" aria-label="时间范围">
                  ${RANGES.map((r) => `<option value="${r.value}">${ui.esc(r.label)}</option>`).join('')}
                </select>
                <div class="chips" id="audit-chips">${chipsHtml()}</div>
              </div>
              <div class="audit-row">
                <div class="search-box" style="max-width:none;flex:1">
                  ${ui.icon('search', 16)}
                  <input id="audit-search" class="input input-sm" placeholder="搜索用户、摘要或详情内容" autocomplete="off">
                </div>
                <span class="toolbar-count" id="audit-total"></span>
              </div>
            </div>
            <div id="audit-results"></div>
          </section>

          <aside class="card detail-card">
            <div class="card-head"><div class="card-title">变更详情</div></div>
            <div class="detail-body" id="audit-detail"></div>
          </aside>
        </div>`;

      const rangeSel = document.getElementById('audit-range');
      const chipsBox = document.getElementById('audit-chips');
      const searchInput = document.getElementById('audit-search');
      const resultsBox = document.getElementById('audit-results');
      const detailBox = document.getElementById('audit-detail');
      const totalEl = document.getElementById('audit-total');
      rangeSel.value = state.range;
      searchInput.value = state.q;

      let seq = 0;

      async function load() {
        const mySeq = ++seq;
        try {
          const d = await api.get('/api/audit?' + buildQuery());
          if (mySeq !== seq || token !== FW.state.navToken) return;
          state.data = d;
          if (d.actions && d.actions.length) state.actions = d.actions;
          if (!d.items.some((x) => x.id === state.selectedId)) {
            state.selectedId = d.items.length ? d.items[0].id : null;
          }
          chipsBox.innerHTML = chipsHtml();
          resultsBox.innerHTML = resultsHtml();
          detailBox.innerHTML = detailHtml();
          totalEl.textContent = `共 ${d.total} 条记录`;
        } catch (e) {
          if (e && e.status !== 401 && mySeq === seq) ui.toast(e.message || '加载审计日志失败', 'error');
        }
      }

      rangeSel.addEventListener('change', () => {
        state.range = rangeSel.value;
        state.page = 1;
        state.selectedId = null;
        load();
      });

      chipsBox.addEventListener('click', (e) => {
        const chip = e.target.closest('.chip[data-action]');
        if (!chip) return;
        state.action = chip.getAttribute('data-action');
        state.page = 1;
        state.selectedId = null;
        load();
      });

      let searchTimer = null;
      searchInput.addEventListener('input', () => {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(() => {
          state.q = searchInput.value;
          state.page = 1;
          state.selectedId = null;
          load();
        }, 250);
      });

      resultsBox.addEventListener('click', (e) => {
        const pg = e.target.closest('button[data-pg]');
        if (pg && !pg.disabled) {
          const d = state.data;
          if (!d) return;
          if (pg.getAttribute('data-pg') === 'prev' && d.page > 1) state.page = d.page - 1;
          if (pg.getAttribute('data-pg') === 'next' && d.page < d.total_pages) state.page = d.page + 1;
          state.selectedId = null;
          load();
          return;
        }
        const tr = e.target.closest('tr[data-id]');
        if (tr) {
          state.selectedId = Number(tr.dataset.id);
          resultsBox.querySelectorAll('tr[data-id]').forEach((row) => {
            row.classList.toggle('selected', Number(row.dataset.id) === state.selectedId);
          });
          detailBox.innerHTML = detailHtml();
        }
      });

      document.getElementById('audit-refresh').addEventListener('click', () => load());

      await load();
    },
  };
})();

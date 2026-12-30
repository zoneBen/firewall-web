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
              <button class="btn btn-ghost" type="button" id="rules-import" title="从 JSON 文件批量导入规则">${ui.icon('upload', 16)} 导入</button>
              <button class="btn btn-ghost" type="button" id="rules-export" title="导出全部入站与出站规则（JSON）">${ui.icon('download', 16)} 导出</button>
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
        </section>
        <input type="file" id="rules-import-file" accept=".json,application/json" hidden>`;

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

      // ----- 规则一键导出（全部入站 + 出站规则，JSON 文件下载）-----
      async function exportRules() {
        const btn = document.getElementById('rules-export');
        if (btn) btn.disabled = true;
        try {
          const res = await fetch(FW.api.resolve('api/rules/export'), {
            credentials: 'same-origin',
            headers: { 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json' },
          });
          if (res.status === 401) {
            if (typeof FW.onUnauthorized === 'function') FW.onUnauthorized();
            return;
          }
          if (!res.ok) {
            let msg = `导出失败（HTTP ${res.status}）`;
            try {
              const j = await res.json();
              if (j && j.error) msg = j.error;
            } catch (e) { /* 忽略非 JSON 响应 */ }
            ui.toast(msg, 'error');
            return;
          }
          const text = await res.text();
          let count = 0;
          try {
            const doc = JSON.parse(text);
            count = Array.isArray(doc.rules) ? doc.rules.length : 0;
          } catch (e) { /* 忽略统计失败 */ }
          const cd = res.headers.get('Content-Disposition') || '';
          const m = cd.match(/filename="?([^";]+)"?/i);
          const filename = m ? m[1] : 'firewalld-web-rules.json';
          const blob = new Blob([text], { type: 'application/json;charset=utf-8' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = filename;
          a.style.display = 'none';
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 2000);
          ui.toast(`已导出 ${count} 条规则到 ${filename}`);
          FW.app.route();
        } catch (e) {
          ui.toast('导出失败：网络错误', 'error');
        } finally {
          if (btn) btn.disabled = false;
        }
      }

      // ----- 规则一键导入：选择文件 → 前端预览 → 确认 → 结果报告 -----
      function parseRulesFile(text) {
        let value;
        try {
          value = JSON.parse(String(text).replace(/^\uFEFF/, ''));
        } catch (e) {
          return { error: '文件不是有效的 JSON：' + e.message };
        }
        let rules;
        if (Array.isArray(value)) {
          rules = value;
        } else if (value && typeof value === 'object' && Array.isArray(value.rules)) {
          if (value.format && value.format !== 'firewalld-web-rules') {
            return { error: '不支持的导出格式：' + value.format };
          }
          if (typeof value.version === 'number' && value.version > 1) {
            return { error: '不支持的导出格式版本：' + value.version };
          }
          rules = value.rules;
        } else {
          return { error: '文件格式无效：应为导出的规则文档（含 rules 数组）或规则数组' };
        }
        if (rules.length === 0) return { error: '文件中没有可导入的规则' };
        if (rules.length > 2000) return { error: '单次最多导入 2000 条规则，当前文件包含 ' + rules.length + ' 条' };
        const stats = { total: rules.length, inbound: 0, outbound: 0, temporary: 0, disabled: 0, expired: 0 };
        const now = Math.floor(Date.now() / 1000);
        rules.forEach((r) => {
          if (!r || typeof r !== 'object') return;
          if (r.direction === 'outbound') stats.outbound += 1;
          else if (r.direction === 'inbound') stats.inbound += 1;
          if (r.expires_at != null) {
            if (Number(r.expires_at) <= now) stats.expired += 1;
            else stats.temporary += 1;
          }
          if (r.enabled === false) stats.disabled += 1;
        });
        return { rules, stats };
      }

      function statTiles(stats, resultMode) {
        const items = resultMode
          ? [
              ['共解析', stats.total, ''],
              ['新增', stats.imported, 'ok'],
              ['跳过·重复', stats.skipped_duplicate, ''],
              ['跳过·过期', stats.skipped_expired, ''],
              ['失败', stats.failed, stats.failed ? 'bad' : ''],
            ]
          : [
              ['共', stats.total, ''],
              ['入站', stats.inbound, ''],
              ['出站', stats.outbound, ''],
              ['临时规则', stats.temporary, ''],
              ['已禁用', stats.disabled, ''],
            ];
        return (
          '<div class="import-stats">' +
          items
            .map(([label, val, cls]) => `<div class="${cls}"><span>${ui.esc(label)}</span><b>${ui.esc(String(val))}</b></div>`)
            .join('') +
          '</div>'
        );
      }

      function showImportResult(r) {
        const issues = Array.isArray(r.errors) ? r.errors : [];
        const ok = r.imported || 0;
        const failed = r.failed || 0;
        let tone = 'success';
        let iconName = 'check';
        let banner = '导入完成，所有规则均已处理';
        if (failed > 0 && ok > 0) {
          tone = 'warn';
          iconName = 'alert';
          banner = `部分导入成功：${ok} 条已生效，${failed} 条未能导入`;
        } else if (failed > 0 && ok === 0) {
          tone = 'danger';
          iconName = 'alert';
          banner = '导入失败：没有规则被导入';
        } else if (ok === 0) {
          tone = 'info';
          iconName = 'info';
          banner = '没有新增规则（均已跳过）';
        }
        const issuesHtml = issues.length
          ? `<div class="import-issues">
               <div class="import-issues-title">失败明细（${issues.length}）</div>
               <ul>${issues
                 .slice(0, 20)
                 .map((i) => `<li><span class="mono">第 ${ui.esc(String(i.index))} 条</span>${ui.esc(i.message)}</li>`)
                 .join('')}</ul>
               ${issues.length > 20 ? `<div class="hint">仅显示前 20 条，共 ${issues.length} 条错误</div>` : ''}
             </div>`
          : '';
        ui.openModal(
          `<div class="modal-head"><h3>导入结果</h3><button class="icon-btn" type="button" data-modal-close aria-label="关闭">${ui.icon('x', 18)}</button></div>
           <div class="modal-body">
             <div class="result-banner ${tone}">${ui.icon(iconName, 18)}<span>${ui.esc(banner)}</span></div>
             ${statTiles(r, true)}
             ${issuesHtml}
           </div>
           <div class="modal-foot"><button class="btn btn-primary" type="button" data-modal-close>完成</button></div>`
        );
      }

      function openImportPreview(file, content, parsed) {
        const s = parsed.stats;
        const m = ui.openModal(
          `<div class="modal-head"><h3>导入规则</h3><button class="icon-btn" type="button" data-modal-close aria-label="关闭">${ui.icon('x', 18)}</button></div>
           <div class="modal-body">
             <div class="import-file">
               <span class="import-file-icon">${ui.icon('note', 18)}</span>
               <div><div class="import-file-name">${ui.esc(file.name)}</div><div class="import-file-sub">${ui.esc((file.size / 1024).toFixed(1))} KB</div></div>
             </div>
             ${statTiles(s, false)}
             ${s.expired ? `<div class="alert alert-warn">${ui.icon('clock', 15)}<span>其中 ${s.expired} 条临时规则已过期，导入时将自动跳过。</span></div>` : ''}
             <div class="alert alert-danger" id="import-error" hidden></div>
             <p class="hint" style="margin-top:2px">导入将逐条校验并立即应用到防火墙后端。与现有规则重复（方向、动作、协议、地址、端口、网卡、备注一致）或批内重复的规则会自动跳过；单条失败不影响其他规则。</p>
           </div>
           <div class="modal-foot">
             <button class="btn btn-ghost" type="button" data-modal-close>取消</button>
             <button class="btn btn-primary" type="button" id="import-confirm">${ui.icon('upload', 15)} 确认导入 ${s.total} 条</button>
           </div>`
        );
        const btn = m.overlay.querySelector('#import-confirm');
        btn.addEventListener('click', async () => {
          btn.disabled = true;
          btn.textContent = '导入中…';
          try {
            const result = await api.post('/api/rules/import', { filename: file.name, content });
            m.close();
            showImportResult(result);
            FW.app.route();
          } catch (err) {
            const box = m.overlay.querySelector('#import-error');
            if (box) {
              box.hidden = false;
              box.textContent = err.message || '导入失败';
            }
            btn.disabled = false;
            btn.innerHTML = `${ui.icon('upload', 15)} 重试导入`;
          }
        });
      }

      const fileInput = document.getElementById('rules-import-file');
      document.getElementById('rules-import').addEventListener('click', () => {
        fileInput.value = '';
        fileInput.click();
      });
      fileInput.addEventListener('change', async () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        if (file.size > 1024 * 1024) {
          ui.toast('文件过大，最大支持 1 MB', 'error');
          return;
        }
        let content = '';
        try {
          content = await file.text();
        } catch (e) {
          ui.toast('读取文件失败', 'error');
          return;
        }
        const parsed = parseRulesFile(content);
        if (parsed.error) {
          ui.toast(parsed.error, 'error');
          return;
        }
        openImportPreview(file, content, parsed);
      });
      document.getElementById('rules-export').addEventListener('click', exportRules);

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

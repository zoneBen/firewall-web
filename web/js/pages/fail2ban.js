/* 入侵防护（内置 fail2ban）：防护设置、风险 / 封禁 IP 列表维护 */
(function () {
  const FW = window.FW;
  const { api, ui } = FW;
  FW.pages = FW.pages || {};

  const SOURCE_LABELS = { ssh: 'SSH 日志', web: 'Web 日志', panel_login: '面板登录', manual: '手动封禁' };
  const STATE_RANK = { permanent: 0, banned: 1, idle: 2 };

  function fmtDuration(secs) {
    if (secs == null) return '永久';
    secs = Math.max(0, Math.floor(Number(secs) || 0));
    if (secs >= 86400) {
      const d = Math.floor(secs / 86400);
      const h = Math.floor((secs % 86400) / 3600);
      return h ? `${d} 天 ${h} 小时` : `${d} 天`;
    }
    if (secs >= 3600) {
      const h = Math.floor(secs / 3600);
      const m = Math.floor((secs % 3600) / 60);
      return m ? `${h} 小时 ${m} 分钟` : `${h} 小时`;
    }
    if (secs >= 60) {
      const m = Math.floor(secs / 60);
      const r = secs % 60;
      return r ? `${m} 分 ${r} 秒` : `${m} 分钟`;
    }
    return `${secs} 秒`;
  }

  function splitLines(text) {
    return String(text || '')
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function sortRecords(list) {
    return list.slice().sort((a, b) => {
      const d = (STATE_RANK[a.state] ?? 3) - (STATE_RANK[b.state] ?? 3);
      if (d !== 0) return d;
      return (b.last_seen_at || 0) - (a.last_seen_at || 0);
    });
  }

  function stateBadge(r, now) {
    if (r.state === 'permanent') {
      return '<span class="badge badge-red"><span class="dot"></span>永久封禁</span>';
    }
    if (r.state === 'banned') {
      const left = r.ban_expires_at ? Math.max(0, r.ban_expires_at - now) : 0;
      const tip = r.ban_expires_at ? ` title="到期时间 ${ui.esc(ui.fmtTime(r.ban_expires_at))}"` : '';
      return `<span class="badge badge-red"${tip}><span class="dot"></span>封禁中 · 剩 ${ui.esc(fmtDuration(left))}</span>`;
    }
    return '<span class="badge badge-gray">未封禁</span>';
  }

  function rowHtml(r, isAdmin, now) {
    const lastSeen = r.last_seen_at ? ui.fmtShort(r.last_seen_at) : '-';
    const source = SOURCE_LABELS[r.last_source] || r.last_source || '-';
    const expiry = r.state === 'permanent'
      ? '永久'
      : r.state === 'banned' && r.ban_expires_at
        ? ui.fmtTime(r.ban_expires_at)
        : '-';
    const nextBan = r.next_ban_secs == null ? '永久封禁' : fmtDuration(r.next_ban_secs);
    let actions = '<span class="hint">仅管理员可操作</span>';
    if (isAdmin) {
      const parts = [];
      if (r.state !== 'idle') {
        parts.push(`<button class="btn-link" type="button" data-act="unban">${ui.icon('shieldOff', 13)} 解封</button>`);
      }
      parts.push(`<button class="btn-link danger" type="button" data-act="forget">${ui.icon('trash', 13)} 删除记录</button>`);
      actions = `<span class="row-actions">${parts.join('')}</span>`;
    }
    return `<tr data-ip="${ui.esc(r.ip)}">
      <td class="mono td-strong">${ui.esc(r.ip)}</td>
      <td>${stateBadge(r, now)}</td>
      <td><b>${r.offense_count}</b> 次</td>
      <td>${r.failure_count} 次</td>
      <td>第 ${r.next_offense} 次 · ${ui.esc(nextBan)}</td>
      <td>${ui.esc(source)}</td>
      <td class="cell-time">${ui.esc(lastSeen)}</td>
      <td class="cell-time">${ui.esc(expiry)}</td>
      <td class="cell-actions">${actions}</td>
    </tr>`;
  }

  FW.pages.fail2ban = {
    render: async function (view, params, token) {
      const data = await api.get('/api/fail2ban');
      if (token !== FW.state.navToken) return;

      const cfg = data.config || {};
      const records = sortRecords(data.records || []);
      const stats = data.stats || {};
      const isAdmin = FW.app.isAdmin();
      const filters = { q: '', state: 'all' };
      const serverNow = data.server_time || Math.floor(Date.now() / 1000);
      const loadTime = Math.floor(Date.now() / 1000);
      const clockOffset = serverNow - loadTime;
      const dis = isAdmin ? '' : 'disabled';

      const stateOptions = [
        ['all', '全部状态'],
        ['banned', '封禁中'],
        ['permanent', '永久封禁'],
        ['idle', '未封禁'],
      ]
        .map(([v, l]) => `<option value="${v}">${ui.esc(l)}</option>`)
        .join('');
      const actionOptions = [
        ['drop', '丢弃（DROP，静默丢弃）'],
        ['reject', '拒绝（REJECT，返回拒绝）'],
      ]
        .map(
          ([v, l]) =>
            `<option value="${v}" ${v === cfg.ban_action ? 'selected' : ''}>${ui.esc(l)}</option>`
        )
        .join('');

      view.innerHTML = `
        <div class="page-head">
          <div>
            <h1>入侵防护</h1>
            <p class="page-sub">内置 fail2ban：监控 SSH 登录、Web 访问日志与面板登录失败，自动封禁风险 IP 并永久记住其累计次数</p>
          </div>
          <div class="rules-head-right">
            <div class="mini-stats">
              <div class="mini-stat"><div class="label">风险 IP</div><div class="value">${stats.total_risk || 0}</div></div>
              <div class="mini-stat"><div class="label">封禁中</div><div class="value">${stats.banned || 0}</div></div>
              <div class="mini-stat"><div class="label">永久封禁</div><div class="value">${stats.permanent || 0}</div></div>
            </div>
            <div class="page-actions">
              <button class="btn btn-ghost" type="button" id="fb-refresh">${ui.icon('refresh', 16)} 刷新</button>
            </div>
          </div>
        </div>

        <div class="alert alert-warn" style="margin-bottom:16px">
          ${ui.icon('alert', 16)}<span>风险 IP 的累计封禁次数会永久保留（重启不丢失）：每次解封后再次触发，封禁时长按倍率指数递增，达到阈值后直接永久封禁。请将您的管理 IP 加入白名单，避免面板登录失败触发封禁导致无法访问。</span>
        </div>

        <section class="card">
          <div class="card-head">
            <div class="card-title">风险 / 封禁 IP 列表</div>
            <span class="badge badge-blue">共 ${records.length} 个</span>
          </div>
          <div class="toolbar">
            <div class="search-box">
              ${ui.icon('search', 16)}
              <input id="fb-search" class="input input-sm" placeholder="搜索 IP 地址" autocomplete="off">
            </div>
            <select id="fb-state" class="select select-sm" aria-label="按状态筛选">${stateOptions}</select>
            <span class="toolbar-spacer"></span>
            <div class="f2b-ban-box">
              <input id="fb-ban-ip" class="input input-sm mono" placeholder="输入 IP 手动封禁" autocomplete="off" ${dis}>
              <select id="fb-ban-duration" class="select select-sm" aria-label="手动封禁时长" ${dis}>
                <option value="">永久封禁</option>
                <option value="3600">1 小时</option>
                <option value="86400">1 天</option>
                <option value="604800">7 天</option>
              </select>
              <button class="btn btn-danger btn-sm" type="button" id="fb-ban-btn" ${dis}>${ui.icon('shieldOff', 14)} 封禁</button>
            </div>
            <span class="toolbar-count" id="fb-count"></span>
          </div>
          <div id="fb-region"></div>
        </section>

        <section class="card" style="margin-top:18px">
          <div class="card-head">
            <div class="card-title">防护设置</div>
            ${isAdmin ? '' : '<span class="badge badge-gray">仅管理员可修改</span>'}
          </div>
          <form id="fb-config" class="rule-form" novalidate autocomplete="off">
            <div class="form-row">
              <label class="form-label">总开关<span class="opt">自动检测与封禁</span></label>
              <div class="form-control">
                <div class="f2b-checks">
                  <label><input type="checkbox" id="fb-enabled" ${cfg.enabled ? 'checked' : ''} ${dis}> 启用内置防护</label>
                </div>
                <p class="hint">关闭后不再读取日志与自动封禁；已生效的封禁保持不变，仍可在上方手动解封。</p>
              </div>
            </div>

            <div class="form-row">
              <label class="form-label">监控来源<span class="opt">失败计数来源</span></label>
              <div class="form-control">
                <div class="f2b-checks">
                  <label><input type="checkbox" id="fb-ssh-enabled" ${cfg.ssh_enabled ? 'checked' : ''} ${dis}> SSH 登录失败日志</label>
                  <label><input type="checkbox" id="fb-web-enabled" ${cfg.web_enabled ? 'checked' : ''} ${dis}> Web 访问日志（401 / 403）</label>
                  <label><input type="checkbox" id="fb-panel-enabled" ${cfg.panel_login_enabled ? 'checked' : ''} ${dis}> 面板自身登录失败</label>
                </div>
                <div class="pair" style="margin-top:14px">
                  <div>
                    <label class="sub-label" for="fb-ssh-logs">SSH 日志路径（每行一个）</label>
                    <textarea id="fb-ssh-logs" class="textarea mono" rows="3" ${dis}>${ui.esc((cfg.ssh_logs || []).join('\n'))}</textarea>
                  </div>
                  <div>
                    <label class="sub-label" for="fb-web-logs">Web 日志路径（每行一个）</label>
                    <textarea id="fb-web-logs" class="textarea mono" rows="3" ${dis}>${ui.esc((cfg.web_logs || []).join('\n'))}</textarea>
                  </div>
                </div>
                <p class="hint">默认路径：/var/log/auth.log、/var/log/secure（SSH）；/var/log/nginx/access.log、/var/log/apache2/access.log、/var/log/httpd/access_log（Web）。不存在的日志路径会被忽略。</p>
              </div>
            </div>

            <div class="form-row">
              <label class="form-label">触发阈值<span class="opt">失败次数 / 统计窗口</span></label>
              <div class="form-control">
                <div class="pair">
                  <div>
                    <label class="sub-label" for="fb-max-retry">统计窗口内失败次数</label>
                    <input id="fb-max-retry" class="input mono" type="number" min="1" max="1000" value="${ui.esc(String(cfg.max_retry))}" ${dis}>
                  </div>
                  <div>
                    <label class="sub-label" for="fb-find-time">统计窗口（秒）</label>
                    <input id="fb-find-time" class="input mono" type="number" min="1" max="2592000" value="${ui.esc(String(cfg.find_time_secs))}" ${dis}>
                  </div>
                </div>
                <p class="hint">同一 IP 在统计窗口内失败达到次数即触发一次封禁；默认 5 次 / 600 秒（10 分钟）。</p>
              </div>
            </div>

            <div class="form-row">
              <label class="form-label">指数封禁<span class="opt">次数越多封越久</span></label>
              <div class="form-control">
                <div class="pair">
                  <div>
                    <label class="sub-label" for="fb-base-bantime">首次封禁时长（秒）</label>
                    <input id="fb-base-bantime" class="input mono" type="number" min="1" max="31536000" value="${ui.esc(String(cfg.base_bantime_secs))}" ${dis}>
                  </div>
                  <div>
                    <label class="sub-label" for="fb-multiplier">每次再犯倍率（2-10）</label>
                    <input id="fb-multiplier" class="input mono" type="number" min="2" max="10" value="${ui.esc(String(cfg.ban_multiplier))}" ${dis}>
                  </div>
                  <div>
                    <label class="sub-label" for="fb-permanent">永久封禁阈值（第 N 次封禁起）</label>
                    <input id="fb-permanent" class="input mono" type="number" min="2" max="1000" value="${ui.esc(String(cfg.permanent_after_offenses))}" ${dis}>
                  </div>
                  <div>
                    <label class="sub-label" for="fb-action">封禁动作</label>
                    <select id="fb-action" class="select" ${dis}>${actionOptions}</select>
                  </div>
                </div>
                <div class="expiry-strip" style="margin-top:14px" id="fb-preview"></div>
                <p class="hint">封禁时长为 首次时长 × 倍率^(封禁次数-1)；累计封禁次数达到阈值后直接永久封禁（需手动解封）。</p>
              </div>
            </div>

            <div class="form-row">
              <label class="form-label">白名单<span class="opt">永不自动封禁</span></label>
              <div class="form-control">
                <textarea id="fb-ignore" class="textarea mono" rows="3" ${dis}>${ui.esc((cfg.ignore_cidrs || []).join('\n'))}</textarea>
                <p class="hint">支持 IP 或 CIDR（如 10.0.0.5、192.168.1.0/24、2001:db8::/32），每行一个或逗号分隔。默认放行 127.0.0.0/8 与 ::1/128。</p>
              </div>
            </div>

            <div class="form-actions">
              <button class="btn btn-ghost" type="button" id="fb-reset">恢复为当前已保存值</button>
              ${isAdmin ? `<button class="btn btn-primary" type="submit" id="fb-save">${ui.icon('check', 16)} 保存设置</button>` : ''}
            </div>
          </form>
        </section>`;

      /* ---------- 列表渲染与筛选 ---------- */
      const now = () => Math.floor(Date.now() / 1000) + clockOffset;

      function filteredRecords() {
        const kw = filters.q.trim().toLowerCase();
        return records.filter((r) => {
          if (filters.state !== 'all' && r.state !== filters.state) return false;
          if (kw && !String(r.ip).toLowerCase().includes(kw)) return false;
          return true;
        });
      }

      function regionHtml() {
        const list = filteredRecords();
        if (!records.length) {
          return `<div class="empty">
            <div class="empty-icon">${ui.icon('shieldCheck', 22)}</div>
            <h3>暂无风险 IP 记录</h3>
            <p>当 SSH / Web 日志或面板登录出现失败并达到阈值时，对应 IP 会自动封禁并永久记录在这里。</p>
          </div>`;
        }
        if (!list.length) {
          return `<div class="empty">
            <div class="empty-icon">${ui.icon('search', 22)}</div>
            <h3>没有符合条件的 IP</h3>
            <p>尝试调整搜索关键字或状态筛选。</p>
          </div>`;
        }
        return `<div class="table-wrap"><table class="table">
          <thead><tr>
            <th>IP 地址</th><th>状态</th><th>累计封禁</th><th>当前失败</th><th>下次封禁</th>
            <th>最近来源</th><th>最近失败</th><th>封禁到期</th><th>操作</th>
          </tr></thead>
          <tbody>${list.map((r) => rowHtml(r, isAdmin, now())).join('')}</tbody>
        </table></div>`;
      }

      function refreshRegion() {
        const region = document.getElementById('fb-region');
        if (region) region.innerHTML = regionHtml();
        const count = document.getElementById('fb-count');
        if (count) count.textContent = `显示 ${filteredRecords().length} / ${records.length} 个 IP`;
      }

      const searchInput = document.getElementById('fb-search');
      const stateSel = document.getElementById('fb-state');
      searchInput.addEventListener('input', () => {
        filters.q = searchInput.value;
        refreshRegion();
      });
      stateSel.addEventListener('change', () => {
        filters.state = stateSel.value;
        refreshRegion();
      });

      /* ---------- 行操作：解封 / 删除风险记录 ---------- */
      const region = document.getElementById('fb-region');
      region.addEventListener('click', async (e) => {
        const btn = e.target.closest('button[data-act]');
        if (!btn) return;
        const tr = btn.closest('tr');
        if (!tr) return;
        const ip = tr.getAttribute('data-ip');
        const act = btn.getAttribute('data-act');
        if (act === 'unban') {
          const ok = await ui.confirm({
            title: `解封 IP ${ip}`,
            html: `<p>确定解封 <b class="mono">${ui.esc(ip)}</b> 吗？</p>
                   <p class="hint" style="margin-top:8px">将从防火墙后端移除封禁；风险记录与累计封禁次数保留，下次再犯封禁时长继续递增。</p>`,
            confirmText: '解封',
          });
          if (!ok) return;
          btn.disabled = true;
          try {
            await api.post('/api/fail2ban/unban', { ip });
            ui.toast(`IP ${ip} 已解封（累计次数保留）`);
            FW.app.route();
          } catch (err) {
            btn.disabled = false;
            ui.toast(err.message || '解封失败', 'error');
          }
        } else if (act === 'forget') {
          const rec = records.find((r) => r.ip === ip);
          const ok = await ui.confirm({
            title: `删除风险记录 ${ip}`,
            html: `<p>确定永久删除 <b class="mono">${ui.esc(ip)}</b> 的风险记录吗？</p>
                   <p class="hint" style="margin-top:8px">累计封禁次数（${rec ? rec.offense_count : '-'} 次）将被清零${rec && rec.state !== 'idle' ? '，并同时从防火墙解除封禁' : ''}；删除后该 IP 下次再犯将重新从第 1 次封禁开始计算，操作不可恢复。</p>`,
            confirmText: '删除记录',
            danger: true,
          });
          if (!ok) return;
          btn.disabled = true;
          try {
            await api.post('/api/fail2ban/forget', { ip });
            ui.toast(`已删除 ${ip} 的风险记录`);
            FW.app.route();
          } catch (err) {
            btn.disabled = false;
            ui.toast(err.message || '删除失败', 'error');
          }
        }
      });

      /* ---------- 手动封禁 ---------- */
      const banIpInput = document.getElementById('fb-ban-ip');
      const banDurationSel = document.getElementById('fb-ban-duration');
      const banBtn = document.getElementById('fb-ban-btn');
      if (isAdmin) {
        banBtn.addEventListener('click', async () => {
          const ip = banIpInput.value.trim();
          if (!ip) {
            ui.toast('请输入要封禁的 IP 地址', 'error');
            banIpInput.focus();
            return;
          }
          const durationRaw = banDurationSel.value;
          const duration = durationRaw === '' ? null : Number(durationRaw);
          banBtn.disabled = true;
          try {
            await api.post('/api/fail2ban/ban', { ip, duration_secs: duration });
            ui.toast(duration == null ? `已永久封禁 ${ip}` : `已封禁 ${ip}（${fmtDuration(duration)}）`);
            FW.app.route();
          } catch (err) {
            banBtn.disabled = false;
            ui.toast(err.message || '封禁失败', 'error');
          }
        });
      }

      /* ---------- 防护设置 ---------- */
      const baseInput = document.getElementById('fb-base-bantime');
      const multInput = document.getElementById('fb-multiplier');
      const thresholdInput = document.getElementById('fb-permanent');
      const preview = document.getElementById('fb-preview');

      function updatePreview() {
        if (!preview) return;
        const base = Number(baseInput.value);
        const mult = Number(multInput.value);
        const threshold = Number(thresholdInput.value);
        if (!(base > 0) || !(mult >= 2) || !(threshold >= 2)) {
          preview.innerHTML = `${ui.icon('clock', 15)}<span>请填写有效的首次封禁时长、倍率与永久封禁阈值以预览封禁序列</span>`;
          return;
        }
        const parts = [];
        let secs = base;
        const maxShow = Math.min(threshold - 1, 6);
        for (let i = 1; i <= maxShow; i += 1) {
          parts.push(`第 ${i} 次 <b>${fmtDuration(secs)}</b>`);
          secs *= mult;
        }
        if (threshold - 1 > maxShow) parts.push('…');
        parts.push(`第 ${threshold} 次起<b>永久封禁</b>`);
        preview.innerHTML = `${ui.icon('clock', 15)}<span>封禁时长：${parts.join(' → ')}</span>`;
      }

      [baseInput, multInput, thresholdInput].forEach((el) => el.addEventListener('input', updatePreview));
      updatePreview();

      document.getElementById('fb-refresh').addEventListener('click', () => FW.app.route());
      document.getElementById('fb-reset').addEventListener('click', () => FW.app.route());

      const form = document.getElementById('fb-config');
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (!isAdmin) return;
        const btn = document.getElementById('fb-save');
        const payload = {
          enabled: document.getElementById('fb-enabled').checked,
          ssh_enabled: document.getElementById('fb-ssh-enabled').checked,
          web_enabled: document.getElementById('fb-web-enabled').checked,
          panel_login_enabled: document.getElementById('fb-panel-enabled').checked,
          ssh_logs: splitLines(document.getElementById('fb-ssh-logs').value),
          web_logs: splitLines(document.getElementById('fb-web-logs').value),
          max_retry: Number(document.getElementById('fb-max-retry').value),
          find_time_secs: Number(document.getElementById('fb-find-time').value),
          base_bantime_secs: Number(baseInput.value),
          ban_multiplier: Number(multInput.value),
          permanent_after_offenses: Number(thresholdInput.value),
          ban_action: document.getElementById('fb-action').value,
          ignore_cidrs: splitLines(document.getElementById('fb-ignore').value),
        };
        btn.disabled = true;
        btn.textContent = '保存中…';
        try {
          await api.put('/api/fail2ban/config', payload);
          ui.toast('防护设置已保存并立即生效');
          FW.app.route();
        } catch (err) {
          btn.disabled = false;
          btn.innerHTML = `${ui.icon('check', 16)} 保存设置`;
          ui.toast(err.message || '保存失败', 'error');
        }
      });

      refreshRegion();
    },
  };
})();

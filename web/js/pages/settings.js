/* 系统设置 */
(function () {
  const FW = window.FW;
  const { api, ui } = FW;
  FW.pages = FW.pages || {};

  function kvRow(label, valueHtml) {
    return `<div><dt>${ui.esc(label)}</dt><dd>${valueHtml}</dd></div>`;
  }

  function policyOptions(selected) {
    return ['deny', 'allow']
      .map(
        (p) =>
          `<option value="${p}" ${p === selected ? 'selected' : ''}>${ui.esc(ui.LABELS.policy[p])}</option>`
      )
      .join('');
  }

  FW.pages.settings = {
    render: async function (view, params, token) {
      const d = await api.get('/api/settings');
      if (token !== FW.state.navToken) return;
      const isAdmin = FW.app.isAdmin();
      const s = d.settings;
      const b = d.backend;
      const info = d.info;
      const live = b.policies || {};

      view.innerHTML = `
        <div class="page-head">
          <div>
            <h1>系统设置</h1>
            <p class="page-sub">查看运行信息，调整默认策略与防火墙后端状态</p>
          </div>
          <div class="page-actions">
            <button class="btn btn-ghost" type="button" id="settings-refresh">${ui.icon('refresh', 16)} 刷新</button>
          </div>
        </div>

        <div class="settings-grid">
          <div class="settings-col">
            <section class="card">
              <div class="card-head">
                <div class="card-title">默认策略</div>
                ${isAdmin ? '' : '<span class="badge badge-gray">仅管理员可修改</span>'}
              </div>
              <div class="card-body">
                <div class="policy-row">
                  <div>
                    <div class="policy-title">入站默认策略</div>
                    <div class="policy-desc">未命中任何入站规则时的处理方式，建议保持“拒绝”</div>
                  </div>
                  <select id="pol-in" class="select" ${isAdmin ? '' : 'disabled'}>${policyOptions(s.default_inbound)}</select>
                </div>
                <div class="policy-row">
                  <div>
                    <div class="policy-title">出站默认策略</div>
                    <div class="policy-desc">未命中任何出站规则时的处理方式，通常为“允许”</div>
                  </div>
                  <select id="pol-out" class="select" ${isAdmin ? '' : 'disabled'}>${policyOptions(s.default_outbound)}</select>
                </div>
                <div class="policy-actions">
                  <span class="hint" style="margin-top:0">后端当前生效：入站 ${ui.badgePolicy(live.inbound)} 出站 ${ui.badgePolicy(live.outbound)}</span>
                  ${isAdmin ? `<button class="btn btn-primary" type="button" id="pol-save">${ui.icon('check', 16)} 保存并应用</button>` : ''}
                </div>
              </div>
            </section>

            <section class="card">
              <div class="card-head">
                <div class="card-title">防火墙控制</div>
                ${isAdmin ? '' : '<span class="badge badge-gray">仅管理员可操作</span>'}
              </div>
              <div class="card-body">
                <div class="fw-status">
                  <div>
                    <div class="fw-name">${ui.esc(b.display_name)}</div>
                    <div class="fw-sub">${b.running ? '防火墙后端正在运行，规则实时生效' : '防火墙后端当前未运行，规则不会生效'}</div>
                  </div>
                  ${ui.badgeRun(b.running)}
                </div>
                ${isAdmin
                  ? b.running
                    ? `<button class="btn btn-danger" type="button" id="fw-toggle" data-enable="0">${ui.icon('power', 16)} 停用防火墙</button>
                       <p class="hint">停用后将关闭防火墙后端（含系统既有规则），请确认您仍可通过其他方式访问服务器。</p>`
                    : `<button class="btn btn-primary" type="button" id="fw-toggle" data-enable="1">${ui.icon('power', 16)} 启用防火墙</button>
                       <p class="hint">启用后会把所有已启用的规则重新同步到防火墙后端。</p>`
                  : ''}
              </div>
            </section>

            <section class="card">
              <div class="card-head"><div class="card-title">系统信息</div></div>
              <div class="card-body">
                <dl class="kv">
                  ${kvRow('程序版本', `v${ui.esc(info.version)}`)}
                  ${kvRow('防火墙后端', `${ui.esc(b.display_name)} ${ui.badgeRun(b.running)}`)}
                  ${kvRow('HTTPS 监听地址', `<span class="mono">https://${ui.esc(info.listen)}</span>`)}
                  ${kvRow('TLS 证书', `<span class="mono">${ui.esc(info.cert_file)}</span>`)}
                  ${kvRow('会话有效期', `${ui.esc(String(info.session_ttl_hours))} 小时`)}
                  ${kvRow('到期规则扫描间隔', `${ui.esc(String(info.sweep_interval_secs))} 秒`)}
                  ${kvRow('审计日志保留', `${ui.esc(String(info.audit_retention_days))} 天`)}
                  ${kvRow('已运行时长', ui.esc(ui.uptime(info.started_at, info.server_time)))}
                </dl>
              </div>
            </section>
          </div>

          <div class="settings-col">
            <section class="card">
              <div class="card-head"><div class="card-title">运行目录</div></div>
              <div class="card-body">
                <dl class="kv">
                  ${kvRow('程序目录', `<span class="mono">${ui.esc(info.home_dir)}</span>`)}
                  ${kvRow('配置目录', `<span class="mono">${ui.esc(info.config_dir)}</span>`)}
                  ${kvRow('数据目录', `<span class="mono">${ui.esc(info.data_dir)}</span>`)}
                  ${kvRow('日志目录', `<span class="mono">${ui.esc(info.logs_dir)}</span>`)}
                  ${kvRow('私钥文件', `<span class="mono">${ui.esc(info.key_file)}</span>`)}
                </dl>
                <p class="hint" style="margin-top:10px">配置、数据与日志默认保存在 /opt/apps/firewalld-web 下，卸载时默认保留数据。</p>
              </div>
            </section>

            <section class="card">
              <div class="card-head"><div class="card-title">关于 firewalld-web</div><span class="badge badge-blue">Rust</span></div>
              <div class="card-body">
                <p class="hint" style="margin:0 0 12px;font-size:13px;color:var(--text-2);line-height:1.7">
                  firewalld-web 是一个使用 Rust 构建的服务器防火墙 Web 管理面板，支持对入站、出站流量进行精确控制，并可为规则设置临时有效期，到期后自动失效并清理。
                </p>
                <ul class="about-list">
                  <li>${ui.icon('check', 15)}<span>统一管理 ufw、firewalld、iptables（含 nftables 兼容层）</span></li>
                  <li>${ui.icon('check', 15)}<span>临时规则支持 1 小时 / 1 天 / 7 天 / 自定义到期时间，到期自动禁用并删除</span></li>
                  <li>${ui.icon('check', 15)}<span>完整的操作审计日志，记录操作人、客户端 IP、时间与变更内容</span></li>
                  <li>${ui.icon('check', 15)}<span>账号登录、密码修改与管理员 / 操作员角色分离</span></li>
                  <li>${ui.icon('check', 15)}<span>默认启用 HTTPS（TLS）访问，首次启动自动生成自签名证书</span></li>
                </ul>
              </div>
            </section>
          </div>
        </div>`;

      document.getElementById('settings-refresh').addEventListener('click', () => FW.app.route());

      const saveBtn = document.getElementById('pol-save');
      if (saveBtn) {
        saveBtn.addEventListener('click', async () => {
          const body = {
            default_inbound: document.getElementById('pol-in').value,
            default_outbound: document.getElementById('pol-out').value,
          };
          saveBtn.disabled = true;
          saveBtn.textContent = '应用中…';
          try {
            await api.put('/api/settings', body);
            ui.toast('默认策略已更新并应用到防火墙后端');
            FW.app.route();
          } catch (err) {
            ui.toast(err.message || '保存默认策略失败', 'error');
            saveBtn.disabled = false;
            saveBtn.innerHTML = `${ui.icon('check', 16)} 保存并应用`;
          }
        });
      }

      const toggleBtn = document.getElementById('fw-toggle');
      if (toggleBtn) {
        toggleBtn.addEventListener('click', async () => {
          const enable = toggleBtn.getAttribute('data-enable') === '1';
          const ok = await ui.confirm({
            title: enable ? '启用防火墙' : '停用防火墙',
            html: enable
              ? `<p>确定启用防火墙后端 <b>${ui.esc(b.display_name)}</b> 吗？已启用的规则会重新同步并立即生效。</p>`
              : `<p>确定停用防火墙后端 <b>${ui.esc(b.display_name)}</b> 吗？停用后防火墙规则将不再拦截流量，服务器可能暴露在风险中。</p>`,
            confirmText: enable ? '启用防火墙' : '停用防火墙',
            danger: !enable,
          });
          if (!ok) return;
          toggleBtn.disabled = true;
          try {
            await api.post('/api/firewall/toggle', { enabled: enable });
            ui.toast(enable ? '防火墙已启用' : '防火墙已停用');
            FW.app.route();
          } catch (err) {
            ui.toast(err.message || '操作失败', 'error');
            toggleBtn.disabled = false;
          }
        });
      }
    },
  };
})();

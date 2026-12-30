/* 用户设置：修改密码 + 用户管理（管理员） */
(function () {
  const FW = window.FW;
  const { api, ui } = FW;
  FW.pages = FW.pages || {};

  const state = { users: [] };

  function pwRulesHtml(pw) {
    return ui.passwordChecks(pw)
      .map(
        (c) =>
          `<li class="${c.ok ? 'ok' : ''}">${ui.icon(c.ok ? 'check' : 'x', 13)} ${ui.esc(c.label)}</li>`
      )
      .join('');
  }

  function roleOptions(selected) {
    return ['operator', 'admin']
      .map(
        (r) =>
          `<option value="${r}" ${r === selected ? 'selected' : ''}>${ui.esc(ui.LABELS.role[r])}</option>`
      )
      .join('');
  }

  function usersTableHtml(me) {
    if (!FW.app.isAdmin()) {
      return `<div class="empty" style="padding:40px 20px">
          <div class="empty-icon">${ui.icon('lock', 20)}</div>
          <h3>仅管理员可以管理用户</h3>
          <p>您当前是操作员角色，可以管理防火墙规则与查看审计日志，如需新增账号请联系管理员。</p>
        </div>`;
    }
    if (!state.users.length) {
      return `<div class="empty" style="padding:40px 20px"><div class="empty-icon">${ui.icon('user', 20)}</div><h3>暂无用户</h3></div>`;
    }
    const rows = state.users
      .map(
        (u) => `<tr data-id="${u.id}">
          <td class="td-strong">${ui.esc(u.username)}${u.id === me.id ? '<span class="you-tag">我</span>' : ''}</td>
          <td>${ui.badgeRole(u.role)}</td>
          <td class="mono">${ui.esc(ui.fmtShort(u.created_at))}</td>
          <td class="mono">${u.last_login_at ? ui.esc(ui.fmtShort(u.last_login_at)) : '从未登录'}</td>
          <td class="cell-actions">
            <span class="row-actions">
              <button class="btn-link" type="button" data-act="reset">重置密码</button>
              ${
                u.id === me.id
                  ? ''
                  : `<button class="btn-link" type="button" data-act="role">${u.role === 'admin' ? '设为操作员' : '设为管理员'}</button>
                     <button class="btn-link danger" type="button" data-act="delete">${ui.icon('trash', 13)} 删除</button>`
              }
            </span>
          </td>
        </tr>`
      )
      .join('');
    return `<div class="table-wrap"><table class="table">
        <thead><tr><th>用户名</th><th>角色</th><th>创建时间</th><th>最近登录</th><th>操作</th></tr></thead>
        <tbody>${rows}</tbody>
      </table></div>`;
  }

  function openCreateModal(onDone) {
    const m = ui.openModal(
      `<div class="modal-head"><h3>新建用户</h3><button class="icon-btn" type="button" data-modal-close aria-label="关闭">${ui.icon('x', 18)}</button></div>
       <form id="create-user-form" novalidate>
         <div class="modal-body">
           <div class="alert alert-danger" id="cu-error" hidden></div>
           <div class="field"><label for="cu-name">用户名</label><input id="cu-name" class="input" placeholder="3-32 位字母、数字、_ . -" autocomplete="off" maxlength="32"></div>
           <div class="field"><label for="cu-pass">初始密码</label><input id="cu-pass" type="password" class="input" placeholder="8-128 位，包含字母和数字" autocomplete="new-password"><p class="hint">请通过安全渠道告知该用户，并提醒其首次登录后修改密码。</p></div>
           <div class="field"><label for="cu-role">角色</label><select id="cu-role" class="select"><option value="operator">操作员（管理规则、查看审计）</option><option value="admin">管理员（包含用户与系统设置）</option></select></div>
         </div>
         <div class="modal-foot">
           <button class="btn btn-ghost" type="button" data-modal-close>取消</button>
           <button class="btn btn-primary" type="submit" id="cu-submit">创建用户</button>
         </div>
       </form>`
    );
    const form = m.overlay.querySelector('#create-user-form');
    const errBox = m.overlay.querySelector('#cu-error');
    const submit = m.overlay.querySelector('#cu-submit');
    const nameInput = m.overlay.querySelector('#cu-name');
    nameInput.focus();
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const username = nameInput.value.trim();
      const password = m.overlay.querySelector('#cu-pass').value;
      const role = m.overlay.querySelector('#cu-role').value;
      const showError = (msg) => {
        errBox.hidden = false;
        errBox.textContent = msg;
      };
      if (!/^[A-Za-z0-9_.-]{3,32}$/.test(username)) return showError('用户名需为 3-32 位字母、数字、下划线、点或短横线');
      if (!ui.passwordChecks(password).every((c) => c.ok)) return showError('密码需为 8-128 位且同时包含字母和数字');
      submit.disabled = true;
      submit.textContent = '创建中…';
      try {
        await api.post('/api/users', { username, password, role });
        ui.toast(`用户 ${username} 已创建`);
        m.close();
        onDone();
      } catch (err) {
        showError(err.message || '创建失败');
        submit.disabled = false;
        submit.textContent = '创建用户';
      }
    });
  }

  function openResetModal(user, onDone) {
    const m = ui.openModal(
      `<div class="modal-head"><h3>重置密码 · ${ui.esc(user.username)}</h3><button class="icon-btn" type="button" data-modal-close aria-label="关闭">${ui.icon('x', 18)}</button></div>
       <form id="reset-pw-form" novalidate>
         <div class="modal-body">
           <div class="alert alert-danger" id="rp-error" hidden></div>
           <div class="field"><label for="rp-pass">新密码</label><input id="rp-pass" type="password" class="input" placeholder="8-128 位，包含字母和数字" autocomplete="new-password"><p class="hint">重置后该用户的所有登录会话将立即失效。</p></div>
         </div>
         <div class="modal-foot">
           <button class="btn btn-ghost" type="button" data-modal-close>取消</button>
           <button class="btn btn-primary" type="submit" id="rp-submit">重置密码</button>
         </div>
       </form>`
    );
    const form = m.overlay.querySelector('#reset-pw-form');
    const errBox = m.overlay.querySelector('#rp-error');
    const input = m.overlay.querySelector('#rp-pass');
    const submit = m.overlay.querySelector('#rp-submit');
    input.focus();
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!ui.passwordChecks(input.value).every((c) => c.ok)) {
        errBox.hidden = false;
        errBox.textContent = '密码需为 8-128 位且同时包含字母和数字';
        return;
      }
      submit.disabled = true;
      submit.textContent = '提交中…';
      try {
        await api.put(`/api/users/${user.id}`, { password: input.value });
        ui.toast(`已重置用户 ${user.username} 的密码`);
        m.close();
        onDone();
      } catch (err) {
        errBox.hidden = false;
        errBox.textContent = err.message || '重置失败';
        submit.disabled = false;
        submit.textContent = '重置密码';
      }
    });
  }

  FW.pages.users = {
    render: async function (view, params, token) {
      const me = FW.state.user || {};
      const isAdmin = FW.app.isAdmin();
      if (isAdmin) {
        const data = await api.get('/api/users');
        if (token !== FW.state.navToken) return;
        state.users = data.items || [];
      } else {
        state.users = [];
      }

      const initial = (me.username || '?').slice(0, 1).toUpperCase();
      view.innerHTML = `
        <div class="page-head">
          <div>
            <h1>用户设置</h1>
            <p class="page-sub">管理登录账号与密码，建议定期更换密码并遵循最小权限原则</p>
          </div>
        </div>

        <div class="users-grid">
          <section class="card">
            <div class="card-head">
              <div class="card-title">修改密码</div>
              <span class="badge badge-gray">${ui.icon('lock', 12)} 当前账号</span>
            </div>
            <div class="pw-form">
              <div class="me-card">
                <span class="avatar">${ui.esc(initial)}</span>
                <div>
                  <div class="me-name">${ui.esc(me.username || '')} <span class="you-tag">${ui.esc(ui.LABELS.role[me.role] || me.role || '')}</span></div>
                  <div class="me-sub">上次登录：${me.last_login_at ? ui.esc(ui.fmtShort(me.last_login_at)) : '首次登录'}</div>
                </div>
              </div>
              <form id="pw-form" novalidate>
                <div class="field">
                  <label for="pw-old">当前密码</label>
                  <input type="password" id="pw-old" class="input" autocomplete="current-password" placeholder="请输入当前密码">
                </div>
                <div class="field">
                  <label for="pw-new">新密码</label>
                  <input type="password" id="pw-new" class="input" autocomplete="new-password" placeholder="8-128 位，包含字母和数字">
                  <ul class="pw-rules" id="pw-rules">${pwRulesHtml('')}</ul>
                </div>
                <div class="field">
                  <label for="pw-confirm">确认新密码</label>
                  <input type="password" id="pw-confirm" class="input" autocomplete="new-password" placeholder="请再次输入新密码">
                </div>
                <button class="btn btn-primary btn-block" type="submit" id="pw-submit">更新密码</button>
                <p class="hint" style="margin-top:10px">修改成功后，该账号的其他登录会话将自动失效，初始密码文件也会被删除。</p>
              </form>
            </div>
          </section>

          <section class="card">
            <div class="card-head">
              <div class="card-title">用户管理</div>
              ${isAdmin ? `<button class="btn btn-primary btn-sm" type="button" id="add-user">${ui.icon('plus', 14)} 新建用户</button>` : '<span class="badge badge-gray">仅管理员可见</span>'}
            </div>
            <div id="users-region">${usersTableHtml(me)}</div>
          </section>
        </div>`;

      // ----- 修改密码 -----
      const pwForm = document.getElementById('pw-form');
      const oldInput = document.getElementById('pw-old');
      const newInput = document.getElementById('pw-new');
      const confirmInput = document.getElementById('pw-confirm');
      const rulesEl = document.getElementById('pw-rules');
      const pwSubmit = document.getElementById('pw-submit');
      newInput.addEventListener('input', () => {
        rulesEl.innerHTML = pwRulesHtml(newInput.value);
      });
      pwForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const oldPw = oldInput.value;
        const newPw = newInput.value;
        if (!oldPw) { ui.toast('请输入当前密码', 'error'); oldInput.focus(); return; }
        if (!ui.passwordChecks(newPw).every((c) => c.ok)) {
          ui.toast('新密码需为 8-128 位且同时包含字母和数字', 'error');
          newInput.focus();
          return;
        }
        if (newPw !== confirmInput.value) { ui.toast('两次输入的新密码不一致', 'error'); confirmInput.focus(); return; }
        if (newPw === oldPw) { ui.toast('新密码不能与当前密码相同', 'error'); newInput.focus(); return; }
        pwSubmit.disabled = true;
        pwSubmit.textContent = '提交中…';
        try {
          await api.post('/api/auth/change-password', { old_password: oldPw, new_password: newPw });
          ui.toast('密码修改成功，其他会话已注销');
          pwForm.reset();
          rulesEl.innerHTML = pwRulesHtml('');
        } catch (err) {
          ui.toast(err.message || '密码修改失败', 'error');
        } finally {
          pwSubmit.disabled = false;
          pwSubmit.textContent = '更新密码';
        }
      });

      // ----- 用户管理 -----
      if (!isAdmin) return;
      const region = document.getElementById('users-region');

      function rerender() {
        region.innerHTML = usersTableHtml(me);
      }
      async function reloadUsers() {
        try {
          const data = await api.get('/api/users');
          state.users = data.items || [];
          rerender();
        } catch (err) {
          ui.toast(err.message || '刷新用户列表失败', 'error');
        }
      }

      document.getElementById('add-user').addEventListener('click', () => openCreateModal(reloadUsers));

      region.addEventListener('click', async (e) => {
        const btn = e.target.closest('button[data-act]');
        if (!btn) return;
        const tr = btn.closest('tr[data-id]');
        if (!tr) return;
        const id = Number(tr.dataset.id);
        const user = state.users.find((u) => u.id === id);
        if (!user) return;
        const act = btn.getAttribute('data-act');

        if (act === 'reset') {
          openResetModal(user, reloadUsers);
        } else if (act === 'role') {
          const newRole = user.role === 'admin' ? 'operator' : 'admin';
          const ok = await ui.confirm({
            title: '修改用户角色',
            html: `<p>确定将用户 <b>${ui.esc(user.username)}</b> 的角色调整为 <b>${ui.esc(ui.LABELS.role[newRole])}</b> 吗？</p>`,
            confirmText: '确认修改',
          });
          if (!ok) return;
          try {
            await api.put(`/api/users/${id}`, { role: newRole });
            ui.toast(`用户 ${user.username} 的角色已更新`);
            reloadUsers();
          } catch (err) {
            ui.toast(err.message || '修改角色失败', 'error');
          }
        } else if (act === 'delete') {
          const ok = await ui.confirm({
            title: '删除用户',
            html: `<p>确定删除用户 <b>${ui.esc(user.username)}</b> 吗？该用户的登录会话将立即失效，操作不可恢复。</p>`,
            confirmText: '删除用户',
            danger: true,
          });
          if (!ok) return;
          try {
            await api.del(`/api/users/${id}`);
            ui.toast(`用户 ${user.username} 已删除`);
            reloadUsers();
          } catch (err) {
            ui.toast(err.message || '删除用户失败', 'error');
          }
        }
      });
    },
  };
})();

/* 新建 / 编辑规则 */
(function () {
  const FW = window.FW;
  const { api, ui } = FW;
  FW.pages = FW.pages || {};

  const ACTION_HINTS = {
    allow: '放行匹配的流量，适用于需要开放的端口或服务。',
    reject: '拒绝连接并返回拒绝响应（TCP RST / ICMP 不可达），对端可立即感知。',
    drop: '静默丢弃数据包，不返回任何响应，对端只能等待超时。',
  };

  const EXPIRY_OPTIONS = [
    { value: 'permanent', label: '永久' },
    { value: '1h', label: '1 小时' },
    { value: '1d', label: '1 天' },
    { value: '7d', label: '7 天' },
    { value: 'custom', label: '自定义时间' },
  ];

  function parsePorts(raw) {
    const s = (raw || '').trim();
    if (!s) return { start: null, end: null };
    const m = s.match(/^(\d{1,5})\s*(?:[-~:]\s*(\d{1,5}))?$/);
    if (!m) return { error: '端口格式应为 22 或 6000-6100' };
    const a = Number(m[1]);
    const b = m[2] ? Number(m[2]) : a;
    if (a < 1 || a > 65535 || b < 1 || b > 65535) return { error: '端口号需在 1-65535 之间' };
    if (a > b) return { error: '起始端口不能大于结束端口' };
    return { start: a, end: b };
  }

  function computeExpiry(mode, customAt) {
    const now = Math.floor(Date.now() / 1000);
    switch (mode) {
      case '1h': return { ts: now + 3600 };
      case '1d': return { ts: now + 86400 };
      case '7d': return { ts: now + 7 * 86400 };
      case 'custom': {
        if (!customAt) return { error: '请选择自定义到期时间' };
        const ms = new Date(customAt).getTime();
        if (isNaN(ms)) return { error: '自定义到期时间无效' };
        const ts = Math.floor(ms / 1000);
        if (ts <= now) return { error: '自定义到期时间必须晚于当前时间' };
        return { ts };
      }
      default: return { ts: null };
    }
  }

  function buildPreview(state) {
    const inbound = state.direction === 'inbound';
    const dirLabel = ui.LABELS.direction[state.direction];
    const actLabel = ui.LABELS.action[state.action];
    const protoLabel = ui.LABELS.protocol[state.protocol];
    // “对端地址”输入框：入站为来源地址、出站为目的地址；locked 为另一侧保留的指定地址
    const peer = state.peer.trim() || 'any';
    const locked = state.locked.trim();
    const port = state.port.trim();

    // 入站规则只展示来源（目的默认本机）；出站规则只展示目的（来源默认本机）；
    // 另一侧仅在该规则确实指定了非 any 地址时才展示
    const parts = [];
    if (inbound) {
      parts.push(`来源 <b>${ui.esc(peer)}</b>`);
      if (locked) parts.push(`目的 <b>${ui.esc(locked)}</b>`);
    } else {
      parts.push(`目的 <b>${ui.esc(peer)}</b>`);
      if (locked) parts.push(`来源 <b>${ui.esc(locked)}</b>`);
    }
    let sentence = `<b>${ui.esc(actLabel)}</b> ${ui.esc(dirLabel)} ${ui.esc(protoLabel)} 流量，${parts.join('，')}`;
    if (port && ['tcp', 'udp'].includes(state.protocol)) sentence += `，端口 <b>${ui.esc(port)}</b>`;
    if (state.iface.trim()) sentence += `，网卡 <b>${ui.esc(state.iface.trim())}</b>`;

    let expiryText = '永久有效';
    let expiryClass = '';
    if (state.expiry !== 'permanent') {
      const r = computeExpiry(state.expiry, state.customAt);
      if (r.error) {
        expiryText = '临时 · 待选择到期时间';
      } else {
        expiryText = `临时 · 至 ${ui.fmtShort(r.ts)}（${ui.remaining(r.ts)}）`;
      }
      expiryClass = 'warn';
    }
    sentence += `，<span class="${expiryClass}">${ui.esc(expiryText)}</span>`;

    const items = [
      ['方向', dirLabel + (inbound ? '（INPUT）' : '（OUTPUT）')],
      ['动作', actLabel],
      ['协议', protoLabel],
      ['端口', port || '全部端口'],
    ];
    if (inbound) {
      items.push(['源地址', peer]);
      if (locked) items.push(['目的地址', locked]);
    } else {
      items.push(['目的地址', peer]);
      if (locked) items.push(['源地址', locked]);
    }
    items.push(['网卡接口', state.iface.trim() || '不限']);
    items.push(['有效期', expiryText.replace('临时 · ', '')]);

    const listHtml = items
      .map(([k, v]) => `<div><dt>${ui.esc(k)}</dt><dd>${ui.esc(v)}</dd></div>`)
      .join('');

    return { sentence, listHtml };
  }

  FW.pages.ruleForm = {
    render: async function (view, params, token) {
      const editing = params.mode === 'edit';
      if (editing && (!params.id || Number.isNaN(params.id))) throw new Error('无效的规则编号');

      // 并行获取网卡列表与（编辑时的）规则详情；网卡接口获取失败不影响表单使用
      const ifacePromise = api.get('/api/interfaces').catch(() => ({ items: [] }));
      const rulePromise = editing ? api.get(`/api/rules/${params.id}`) : Promise.resolve(null);
      const [ifaceData, data] = await Promise.all([ifacePromise, rulePromise]);
      if (token !== FW.state.navToken) return;
      const original = data ? data.rule : null;
      const interfaces = Array.isArray(ifaceData && ifaceData.items) ? ifaceData.items.slice() : [];

      const state = {
        direction: original ? original.direction : 'inbound',
        action: original ? original.action : 'allow',
        protocol: original ? original.protocol : 'tcp',
        // peer：当前方向需要填写的“对端地址”（入站=来源，出站=目的）；
        // locked：另一侧地址，默认 any（本机），编辑已有规则时若指定了非 any 地址则原样保留
        peer: '',
        locked: '',
        port: original && original.port_start
          ? (original.port_end && original.port_end !== original.port_start
              ? `${original.port_start}-${original.port_end}`
              : String(original.port_start))
          : '',
        iface: original && original.interface ? original.interface : '',
        comment: original ? original.comment || '' : '',
        expiry: original && original.expires_at ? 'custom' : 'permanent',
        customAt: original && original.expires_at ? ui.toLocalInput(original.expires_at) : '',
      };
      {
        const origInbound = !original || original.direction === 'inbound';
        const origPeer = original ? (origInbound ? original.source : original.destination) : 'any';
        const origLocked = original ? (origInbound ? original.destination : original.source) : 'any';
        state.peer = origPeer !== 'any' ? origPeer : '';
        state.locked = origLocked !== 'any' ? origLocked : '';
      }
      const enabledOnSave = original ? original.enabled : true;
      const backendName = (FW.state.status && FW.state.status.backend && FW.state.status.backend.display_name) || '防火墙后端';
      const dirLabel = ui.LABELS.direction[state.direction];

      // 网卡下拉选项：默认「不限网卡」；若规则引用了当前未检测到的网卡则保留该选项
      const ifaceList = interfaces.filter((n) => typeof n === 'string' && n);
      if (state.iface && !ifaceList.includes(state.iface)) ifaceList.push(state.iface);
      ifaceList.sort();
      const ifaceOptionsHtml = `<option value="">不限网卡</option>` +
        ifaceList.map((n) => `<option value="${ui.esc(n)}">${ui.esc(n)}</option>`).join('');

      view.innerHTML = `
        <div class="page-head">
          <div>
            <a class="link" href="#/rules/${state.direction}" id="back-link">${ui.icon('arrowLeft', 14)} 返回${dirLabel}规则</a>
            <h1 style="margin-top:8px">${editing ? `编辑防火墙规则 #${original.id}` : '新建防火墙规则'}</h1>
            <p class="page-sub">${editing ? '修改保存后将立即同步到防火墙后端，并记录到审计日志' : '配置入站或出站流量的处理方式，可按需设置临时有效期'}</p>
          </div>
          <div class="page-actions"><span class="pill ok"><span class="dot"></span>HTTPS 已启用</span></div>
        </div>

        <div class="form-layout">
          <section class="card">
            <form id="rule-form" class="rule-form" novalidate autocomplete="off">
              <div class="form-row">
                <label class="form-label">方向</label>
                <div class="form-control">
                  <div class="segmented" id="seg-direction" role="group" aria-label="方向">
                    <button type="button" data-value="inbound">入站</button>
                    <button type="button" data-value="outbound">出站</button>
                  </div>
                  <p class="hint">入站（INPUT）：外部访问本机，只填来源地址；出站（OUTPUT）：本机访问外部，只填目的地址</p>
                </div>
              </div>

              <div class="form-row">
                <label class="form-label">动作</label>
                <div class="form-control">
                  <div class="segmented seg-strong" id="seg-action" role="group" aria-label="动作">
                    <button type="button" data-value="allow">允许</button>
                    <button type="button" data-value="reject">拒绝</button>
                    <button type="button" data-value="drop">丢弃</button>
                  </div>
                  <p class="hint" id="action-hint"></p>
                </div>
              </div>

              <div class="form-row">
                <label class="form-label">协议与端口</label>
                <div class="form-control">
                  <div class="pair">
                    <div>
                      <label class="sub-label" for="f-protocol">协议</label>
                      <select id="f-protocol" class="select">
                        <option value="tcp">TCP</option>
                        <option value="udp">UDP</option>
                        <option value="icmp">ICMP</option>
                        <option value="all">全部协议（ALL）</option>
                      </select>
                    </div>
                    <div>
                      <label class="sub-label" for="f-port">端口范围</label>
                      <input id="f-port" class="input mono" placeholder="22 或 6000-6100" inputmode="numeric" maxlength="11">
                    </div>
                  </div>
                  <p class="hint" id="port-hint">仅 TCP / UDP 协议支持端口匹配；留空表示所有端口</p>
                </div>
              </div>

              <div class="form-row">
                <label class="form-label">地址与网卡</label>
                <div class="form-control">
                  <div class="pair">
                    <div>
                      <label class="sub-label" for="f-peer" id="peer-label">源地址（IP / CIDR）</label>
                      <input id="f-peer" class="input mono" placeholder="any 或 192.168.1.0/24" maxlength="64">
                    </div>
                    <div>
                      <label class="sub-label" for="f-iface">网卡接口</label>
                      <select id="f-iface" class="select">${ifaceOptionsHtml}</select>
                    </div>
                  </div>
                  <p class="hint" id="addr-hint"></p>
                </div>
              </div>

              <div class="form-row">
                <label class="form-label">有效期</label>
                <div class="form-control">
                  <div class="expiry-strip">${ui.icon('clock', 15)}<div><b>临时规则</b> · 到期后将自动禁用并删除，适合临时调试场景</div></div>
                  <div class="expiry-options" id="expiry-options" role="radiogroup" aria-label="有效期">
                    ${EXPIRY_OPTIONS.map(
                      (o) => `<label class="expiry-chip" data-value="${o.value}"><input type="radio" name="expiry" value="${o.value}"><span class="radio-dot"></span><span>${ui.esc(o.label)}</span></label>`
                    ).join('')}
                  </div>
                  <div class="custom-time" id="custom-time" hidden>
                    <input type="datetime-local" id="f-custom" class="input">
                    <span>按浏览器本地时间选择到期时刻</span>
                  </div>
                </div>
              </div>

              <div class="form-row">
                <label class="form-label" for="f-comment">备注<span class="opt">可选</span></label>
                <div class="form-control">
                  <textarea id="f-comment" class="textarea" maxlength="200" placeholder="例如：临时调试 SSH 来源，排查完成后自动失效"></textarea>
                </div>
              </div>

              <div class="form-actions">
                <a class="btn btn-ghost" href="#/rules/${state.direction}" id="cancel-link">取消</a>
                <button class="btn btn-primary" type="submit" id="rule-submit">${editing ? '保存修改' : '创建规则'}</button>
              </div>
            </form>
          </section>

          <aside class="card preview-card">
            <div class="card-head">
              <div class="card-title">规则预览</div>
              <span class="badge badge-blue" id="pv-dir-badge">入站</span>
            </div>
            <div class="preview-body">
              <div class="preview-sentence" id="pv-sentence"></div>
              <dl class="preview-list" id="pv-list"></dl>
            </div>
            <div class="tip-box warm">${ui.icon('clock', 16)}<div>临时规则到期后会自动禁用并从防火墙中删除，无需手动清理。</div></div>
            <div class="tip-box">${ui.icon('info', 16)}<div>保存后将立即应用到 <b>${ui.esc(backendName)}</b>，并记录一条审计日志。</div></div>
          </aside>
        </div>`;

      const $ = (id) => document.getElementById(id);
      const segDir = $('seg-direction');
      const segAction = $('seg-action');
      const protoSel = $('f-protocol');
      const portInput = $('f-port');
      const peerInput = $('f-peer');
      const peerLabel = $('peer-label');
      const addrHint = $('addr-hint');
      const ifaceSel = $('f-iface');
      const commentInput = $('f-comment');
      const customWrap = $('custom-time');
      const customInput = $('f-custom');
      const expiryWrap = $('expiry-options');
      const form = $('rule-form');
      const submitBtn = $('rule-submit');

      // 初始值回填
      protoSel.value = state.protocol;
      portInput.value = state.port;
      peerInput.value = state.peer;
      ifaceSel.value = state.iface;
      commentInput.value = state.comment;
      customInput.value = state.customAt;

      function sync() {
        const inbound = state.direction === 'inbound';
        state.peer = peerInput.value;
        state.port = portInput.value;
        state.iface = ifaceSel.value;
        state.comment = commentInput.value;
        state.protocol = protoSel.value;
        state.customAt = customInput.value;

        segDir.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b.dataset.value === state.direction));
        segAction.className = `segmented seg-strong seg-${state.action}`;
        segAction.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b.dataset.value === state.action));
        $('action-hint').textContent = ACTION_HINTS[state.action] || '';

        // 对端地址的标签 / 占位符 / 说明随方向切换
        peerLabel.textContent = inbound ? '源地址（IP / CIDR）' : '目的地址（IP / CIDR）';
        peerInput.placeholder = inbound ? 'any 或 192.168.1.0/24' : 'any 或 10.0.0.5';
        const hiddenVal = state.locked.trim();
        let hint = inbound
          ? '留空或填写 any 表示任意来源；入站规则的目的地址默认是本机，无需填写'
          : '留空或填写 any 表示任意目的；出站规则的源地址默认是本机，无需填写';
        hint += '。支持 IPv4 / IPv6 网段（如 10.0.0.0/8）';
        if (hiddenVal) hint += `；当前规则已指定${inbound ? '目的' : '源'}地址 ${hiddenVal}，保存时保持不变`;
        addrHint.textContent = hint;

        const portsAllowed = ['tcp', 'udp'].includes(state.protocol);
        portInput.disabled = !portsAllowed;
        $('port-hint').textContent = portsAllowed
          ? '仅 TCP / UDP 协议支持端口匹配；留空表示所有端口，范围格式如 6000-6100'
          : 'ICMP 与全部协议不支持端口匹配，端口输入已禁用';

        expiryWrap.querySelectorAll('.expiry-chip').forEach((chip) => {
          const active = chip.dataset.value === state.expiry;
          chip.classList.toggle('active', active);
          const input = chip.querySelector('input');
          if (input) input.checked = active;
        });
        customWrap.hidden = state.expiry !== 'custom';

        const pv = buildPreview(state);
        $('pv-sentence').innerHTML = pv.sentence;
        $('pv-list').innerHTML = pv.listHtml;
        $('pv-dir-badge').textContent = ui.LABELS.direction[state.direction];
        const back = $('back-link');
        const cancel = $('cancel-link');
        if (back) back.href = `#/rules/${state.direction}`;
        if (cancel) cancel.href = `#/rules/${state.direction}`;
      }

      segDir.addEventListener('click', (e) => {
        const b = e.target.closest('button[data-value]');
        if (!b) return;
        const next = b.dataset.value;
        if (next === state.direction) return;
        // 对端地址输入框随方向切换含义（来源 ↔ 目的），已填写的内容保持不变
        state.direction = next;
        sync();
      });
      segAction.addEventListener('click', (e) => {
        const b = e.target.closest('button[data-value]');
        if (!b) return;
        state.action = b.dataset.value;
        sync();
      });
      expiryWrap.addEventListener('click', (e) => {
        const chip = e.target.closest('.expiry-chip');
        if (!chip) return;
        state.expiry = chip.dataset.value;
        // 延迟到 radio 状态更新后同步
        setTimeout(sync, 0);
      });
      [protoSel, portInput, peerInput, ifaceSel, commentInput, customInput].forEach((el) => {
        el.addEventListener('input', sync);
        el.addEventListener('change', sync);
      });

      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        sync();

        const ports = parsePorts(state.port);
        if (ports.error) { ui.toast(ports.error, 'error'); portInput.focus(); return; }
        const hasPorts = ports.start !== null;
        if (hasPorts && !['tcp', 'udp'].includes(state.protocol)) {
          ui.toast('仅 TCP / UDP 协议支持指定端口范围', 'error');
          return;
        }
        const expiry = computeExpiry(state.expiry, state.customAt);
        if (expiry.error) { ui.toast(expiry.error, 'error'); if (state.expiry === 'custom') customInput.focus(); return; }

        const inbound = state.direction === 'inbound';
        const peerAddr = state.peer.trim() || 'any';
        const lockedAddr = state.locked.trim() || 'any';
        const payload = {
          direction: state.direction,
          action: state.action,
          protocol: state.protocol,
          // 入站只填来源（目的默认 any/本机）；出站只填目的（来源默认 any/本机）；另一侧如有指定地址则原样保留
          source: inbound ? peerAddr : lockedAddr,
          destination: inbound ? lockedAddr : peerAddr,
          port_start: ports.start,
          port_end: ports.end,
          interface: state.iface.trim() || null,
          comment: state.comment.trim(),
          expires_at: expiry.ts,
          enabled: enabledOnSave,
        };

        submitBtn.disabled = true;
        const originalText = submitBtn.textContent;
        submitBtn.textContent = editing ? '保存中…' : '创建中…';
        try {
          if (editing) {
            await api.put(`/api/rules/${original.id}`, payload);
            ui.toast(`规则 #${original.id} 已更新并生效`);
          } else {
            const res = await api.post('/api/rules', payload);
            ui.toast(`规则 #${res.rule.id} 已创建并生效`);
          }
          FS_navigate(state.direction);
        } catch (err) {
          ui.toast(err.message || '保存失败', 'error');
          submitBtn.disabled = false;
          submitBtn.textContent = originalText;
        }
      });

      function FS_navigate(direction) {
        const target = `#/rules/${direction}`;
        if (location.hash === target) {
          FW.app.route();
        } else {
          location.hash = target;
        }
      }

      sync();
    },
  };
})();

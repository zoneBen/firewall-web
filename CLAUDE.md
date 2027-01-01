# CLAUDE.md

本文件为在此仓库中协作的 Claude 提供项目约定与注意事项（覆盖默认行为）。

## 协作规则（必须遵守）

1. **小步骤开发**：每次只做一个可独立验证的小改动（一个功能点 / 一个修复 / 一组相关文档）。
2. **验证通过后立即提交 git**：每个小步骤完成后先验证，验证通过再 `git commit`（不要攒多个步骤一起提交，也不要在验证失败时提交）。
   - 提交信息使用中文约定式提交：`feat: ...` / `fix: ...` / `docs: ...` / `refactor: ...` / `test: ...` / `chore: ...`，正文可分点说明变更与验证方式。
   - 只 `git add` 本步骤涉及的文件，不要提交 `target/`、`dev-home/`、`dev-server.log`、`dist/` 等构建/临时产物（见 `.gitignore`）。
   - 用户未要求时不要 `git push`，也不要改写已有提交历史。
3. **验证清单**（Rust 改动）：
   - `cargo +stable-x86_64-pc-windows-msvc fmt`（保持 rustfmt 格式）
   - `cargo +stable-x86_64-pc-windows-msvc clippy --all-targets`（应无警告）
   - `cargo +stable-x86_64-pc-windows-msvc test`（当前 95 个测试应全部通过）
   - 涉及发布行为时再跑 `cargo +stable-x86_64-pc-windows-msvc build --release`
4. **验证清单**（前端 / 交互改动）：用 mock 后端启动本地服务后实际操作验证：
   ```bash
   FWEB_ADMIN_PASSWORD=Admin1234 cargo +stable-x86_64-pc-windows-msvc run -- --home ./dev-home --port 8443
   # 浏览器/curl（curl 需 -k 忽略自签名证书）访问 https://127.0.0.1:8443
   ```
   验证完停止服务并清理 `dev-home/`。
5. **验证清单**（打包脚本 / 工作流改动）：对 shell 脚本执行 `bash -n` 语法检查，检查 YAML 可解析、`packaging/build-tarball.sh` 能产出预期目录结构；脚本必须保持 LF 换行（`.gitattributes` 已约束，Windows 下写文件时注意）。

## 本机环境注意事项

- 本机默认 Rust 工具链是 `stable-x86_64-pc-windows-gnu`，其链接器缺少 `libgcc_eh` 会链接失败；**一律使用 `cargo +stable-x86_64-pc-windows-msvc ...`**（已安装 VS 2022 生成工具）。
- 非 Linux 环境没有 `ufw` / `firewall-cmd` / `iptables`，后端自动探测会落到 `mock`（模拟模式），可用于本地完整联调；也可用 `FWEB_BACKEND` 指定。
- CLI 子命令不依赖服务进程：`firewalld-web --home <目录> export-rules [--output 文件] [--direction all|inbound|outbound]`、`import-rules <文件> [--dry-run]`（mock 后端即可端到端验证；`--dry-run` 有校验错误或正式导入有失败时退出码为 1）。CLI 模式会把日志改为仅写文件，保证 stdout 是纯 JSON / 结果文本。
- 本地浏览器自动化可用 `~/AppData/Local/Temp/pwtest` 下的 playwright-core + 本机 Chrome（如需重建：`npm install playwright-core`，`chromium.launch({ executablePath: 'C:/Program Files/Google/Chrome/Application/chrome.exe' })`，context 设 `ignoreHTTPSErrors: true`）。

## 架构要点

- **后端**（`src/`）：axum 0.8 + hyper 1 + tokio-rustls（ring），仅监听 HTTPS（默认 `0.0.0.0:8443`），首次启动或 `--init` 用 rcgen 生成自签名证书。
- **前端**（`web/`）：原生 HTML/CSS/JS，无 Node 构建步骤，通过 `rust-embed` 嵌入二进制（debug 模式运行时从磁盘 `web/` 读取）。hash 路由（`#/dashboard`、`#/rules/inbound` 等）。
- **状态**（`src/state.rs`）：`AppState` 持有 `rules: tokio::Mutex<RuleStore>`、`fw_lock: tokio::Mutex<()>`、`users/sessions/settings: std::sync::RwLock`、`audit: AuditLog`、`firewall: Arc<dyn Firewall>`、`fail2ban: tokio::Mutex<Fail2banRuntime>`。
- **业务编排**（`src/service.rs`）：所有规则/设置/防火墙启停变更都走这里——持有 `fw_lock` 串行化 → 先应用到防火墙后端 → 成功再持久化（`data/rules.json`）→ 写审计；后端失败会回滚并记录失败审计。
- **防火墙后端**（`src/firewall/`）：`Firewall` trait + `ufw` / `firewalld` / `iptables`（自有链 `FWEB_IN`/`FWEB_OUT`，另有封禁链 `FWEB_BAN` 挂在 INPUT 最前、优先于 `FWEB_IN`；IPv6 用 `ip6tables`）/ `mock`。除规则方法外还实现 `apply_ban` / `remove_ban` / `sync_bans`（IP 封禁与解封）。命令构造为纯函数并配单元测试；新增后端需实现 trait 并补测试。
- **目录规范**：运行时全部位于 `/opt/apps/firewalld-web/{bin,config,data,logs,run}`（`src/config.rs` 的 `Paths`）。改动目录结构需同步 `packaging/systemd/firewalld-web.service`、打包脚本与 README。
- **内置 fail2ban**（`src/fail2ban/`）：`src/fail2ban/model.rs`（`Fail2banConfig` 持久化在 `config/fail2ban.json`、`RiskRecord` 持久化在 `data/fail2ban/risk.json`）；`engine.rs` 纯函数（`register_failure`：窗口内失败达 `max_retry` 触发封禁；`ban_duration_secs`：首次 `base_bantime_secs`，之后每次 ×`ban_multiplier`，累计第 `permanent_after_offenses` 次起永久封禁返回 `None`）；`filters.rs`（sshd 失败登录 / PAM 与 Nginx·Apache 401/403 过滤器）；`tail.rs`（按偏移 + 文件身份增量读日志，首次见到已存在文件从末尾跳过历史，处理轮转/截断/超长行）；`service.rs` 为 `impl AppState` 的业务方法。锁顺序：先 `fw_lock` 再 `fail2ban`（禁止反向）；`fail2ban_tick` 由 `main.rs` 的 `fail2ban_loop` 每 2 秒调用（读日志 → 到期解封 → 处理失败/封禁）。风险 IP **永久保留**：手动解封/到期解封只清封禁状态并保留 `offense_count`，只有 `fail2ban_forget`（删除风险记录）才清零；封禁中 IP 的失败不再计数也不延长封禁；`ban_action` 记录在记录上，解封必须用封禁时的动作。面板登录失败在 `auth_api.rs` 中调用 `fail2ban_panel_failure`。启动/启用防火墙时 `sync_backend` / `set_firewall_enabled` 在持 `fw_lock` 下调用 `sync_fail2ban_locked` 清理到期封禁并 `sync_bans`。新增/修改封禁语义、审计动作或配置字段时同步更新 README 的「内置 fail2ban」章节、`src/audit.rs::ACTION_LABELS`、`web/js/ui.js::LABELS.audit` 与单元测试。
- **f2b 前端页面**：`web/js/pages/fail2ban.js`（路由 `#/fail2ban`，侧边栏「入侵防护」）；接口走 `GET /api/fail2ban`、`PUT /api/fail2ban/config`、`POST /api/fail2ban/{ban,unban,forget}`。
- **认证**：Argon2id 密码哈希；随机会话 token 存内存；Cookie `fweb_session` 为 `HttpOnly; Secure; SameSite=Strict; Path=/`；写操作要求 `X-Requested-With: XMLHttpRequest`（CSRF）；同 IP+用户名 5 次失败锁定 5 分钟。首次初始化生成 `config/initial_admin_password`，修改密码后自动删除。
- **安全响应头**：CSP `script-src 'self'`（禁止内联脚本与内联事件处理器，事件一律 `addEventListener` 绑定）、`X-Frame-Options: DENY` 等，见 `src/api/mod.rs`。
- **网卡接口**（`src/netif.rs`）：通过 `if-addrs` 枚举主机网卡（排除回环接口，仅保留合法 Linux 接口名，去重排序），`GET /api/interfaces` 提供给规则表单下拉。Windows 开发机上本机网卡名通常不符合 Linux 接口名规则，会返回空列表（表单仅显示「不限网卡」），属正常现象，可用 Playwright 路由拦截模拟选项来验证。
- **审计**：`data/audit/audit.jsonl` 追加写 + 内存索引；`detail` 为 `{label, value}` 数组。新增操作类型时，同步更新 `src/audit.rs` 的 `ACTION_LABELS` 与 `web/js/ui.js` 的 `LABELS.audit`。
- **规则导入导出**（`src/transfer.rs`）：导出文档为 `{format:"firewalld-web-rules", version:1, exported_at, exported_by, rules:[...]}`，只含可移植字段（不含 ID / 创建人）。`plan_import` 是 dry-run 与实际导入共用的纯函数：先跳过 `expires_at <= now` 的过期规则，再校验，再按「方向/动作/协议/源/目的/端口/网卡/备注」语义去重（与已有规则及批内规则比较，忽略到期时间与 enabled）。实际导入在 `service.rs::import_rules` 中持有 `fw_lock`，逐条应用后端、一次性落盘（失败回滚），最后写一条汇总审计（结果 `success` / `partial` / `failure`）。修改导入语义时同步更新 README 的「规则批量导入导出」章节与单元测试。
- **临时规则**：`expires_at` 为 Unix 秒；后台 `sweep_loop` 每 `sweep_interval_secs` 秒清理到期规则（移除后端 → 删除 → 以 `system` 身份记 `expire_rule` 审计），同时清理过期会话并按 `audit_retention_days` 修剪审计。
- **内置 fail2ban 审计**：自动封禁/到期解封以操作人 `system`、来源 `fail2ban` 记 `ban_ip` / `unban_ip`；管理员手动操作（封禁 / 解封 / 删除风险记录 / 修改防护设置）以实际用户名与客户端 IP 记 `ban_ip` / `unban_ip` / `forget_ip` / `update_fail2ban`。

## 前端 / 反向代理注意事项（重要）

- **禁止写死绝对路径**：`web/index.html` 中 css/js 必须用相对路径（`css/base.css`、`js/app.js`）；所有 API 调用统一通过 `FW.api.get/post/put/del('/api/...')`，由 `web/js/api.js` 基于 `new URL('./', document.baseURI)` 解析为相对当前页面目录的地址，从而同时兼容根路径部署与 Nginx 子路径代理（如 `/firewall/`）。
- 不要在页面代码里用 `location.origin` 或 `/xxx` 拼接应用地址/资源地址；需要展示应用根地址时用 `FW.api.baseUrl()`。内部跳转只用 hash（`location.hash = '#/...'`）。新增静态资源时在 `web/index.html` 用相对路径引入，并记得前端改动在 release 构建时才会真正嵌入二进制。
- 子路径部署要求浏览器以带结尾斜杠的地址访问（Nginx 需配置 `location = /firewall { return 301 /firewall/; }` 并用末尾带 `/` 的 `proxy_pass https://127.0.0.1:8443/;` 剥离前缀）。
- **客户端 IP**：后端一律通过 `ConnectInfo<SocketAddr>` 获取（`ClientIp` 提取器 / `AuthUser.ip`）。`src/api/mod.rs` 的 `resolve_client_ip` 中间件仅在连接对端属于 `config.trusted_proxies`（默认 `127.0.0.1`、`::1`，支持 CIDR）时才采信 `X-Forwarded-For`（从右向左跳过受信任代理取第一个非受信任地址）或 `X-Real-IP`。业务代码不要直接读取 XFF 头。
- 修改认证/Cookie/代理相关逻辑后，需同时用根路径与子路径代理两种方式验证登录、规则创建与审计记录的客户端 IP。
- 规则表单（`web/js/pages/rule-form.js`）每个方向只展示一个「对端地址」输入（`#f-peer`，标签 `#peer-label`：入站=源地址、出站=目的地址，切换方向时输入内容沿用），另一侧默认为 `any` 并存入 `state.locked`；编辑已有规则时若另一侧为非 `any` 地址必须在提示、预览中展示并在提交时原样保留，不能覆盖。网卡接口为 `#f-iface` 下拉（默认「不限网卡」`value=""`，选项来自 `/api/interfaces`，编辑引用了未检测到网卡的规则时需保留该选项）。
- 规则页的「导出」通过 `FW.api.resolve('api/rules/export')`（同样基于应用根地址）发起下载并在前端生成 Blob 文件名，「导入」走 `api.post('/api/rules/import', { filename, content })`。改动导入导出前端后，需在根路径与子路径代理下各验证一次下载 / 预览 / 结果弹窗，且 `FW.api` 之外不要直接 `fetch('api/...')` 相对路径以外的地址。

## 打包与发布

- 产物：deb（amd64/arm64/armhf，Ubuntu 18.04+）、rpm（x86_64/aarch64，CentOS 7+）、tar.gz（amd64/arm64/armv7，含 `install.sh`/`uninstall.sh`）。均安装到 `/opt/apps/firewalld-web`，systemd 单元 `firewalld-web.service` 默认 enable 并启动。
- `.github/workflows/release.yml`：推送 `v*` tag 自动测试 → `cross` 构建 musl 静态二进制 → 打包 → 创建 GitHub Release；`workflow_dispatch` 手动触发只上传 artifacts（可填版本号）。
- `build-deb.sh <bin> <deb-arch> <ver> <out>`、`build-rpm.sh <bin> <rpm-arch> <ver> <out>`、`build-tarball.sh <bin> <tar-arch> <ver> <out>`；新增架构需同步 CI 矩阵中的 `deb_arch`/`rpm_arch`/`tar_arch` 映射。
- 版本号通过构建环境变量 `FWEB_VERSION` 注入（`build.rs` + `Cross.toml` passthrough），本地未设置时回退到 `Cargo.toml` 版本。
- 修改 `Cargo.toml` 依赖后需提交更新后的 `Cargo.lock`（CI 使用 `--locked`）。

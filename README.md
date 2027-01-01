# firewalld-web

使用 Rust 构建的服务器防火墙 Web 管理面板（**FW Admin**），统一管理 **ufw / firewalld / iptables（含 nftables 兼容层）**，支持入站/出站精确控制、临时规则自动到期、操作审计、多用户登录与默认 HTTPS 访问。

前端为原生 HTML / CSS / JavaScript（无 Node 构建步骤），编译时嵌入二进制，最终产物是**单个静态可执行文件**。

## 功能特性

- **入站 / 出站规则管理**：动作（允许 / 拒绝 / 丢弃）、协议（TCP / UDP / ICMP / 全部）、端口或端口范围、对端地址（入站只填来源、出站只填目的，IP / CIDR / any，支持 IPv6）、网卡接口（下拉选择主机网卡，默认不限）、备注。
- **规则有效期**：创建或编辑规则时可选择 `永久`、`1 小时`、`1 天`、`7 天` 或自定义时间。临时规则到期后由后台任务自动禁用、从防火墙后端移除并记录审计日志。
- **默认策略**：入站 / 出站默认策略可在界面中修改并立即应用到后端；可启用 / 停用防火墙后端。
- **审计日志**：登录、退出、登录失败、密码修改、用户管理、规则增删改、启停、到期清理、默认策略修改、防火墙启停等所有操作均有记录，包含操作人、客户端 IP、时间、结果与结构化详情；支持按时间范围、操作类型、关键字筛选与分页。
- **用户与认证**：Argon2id 密码哈希、会话 Cookie（HttpOnly + Secure + SameSite=Strict）、登录失败限流、强制密码强度、管理员 / 操作员两种角色、修改密码后注销其他会话。
- **默认 HTTPS**：首次启动（`--init`）自动生成自签名 TLS 证书，服务仅监听 HTTPS（默认 `0.0.0.0:8443`），启用 HSTS / CSP 等安全响应头，支持 HTTP/2。可替换为自己的证书。
- **自动适配后端**：按 `ufw → firewalld → iptables` 顺序自动探测；也可通过配置或环境变量指定；非 Linux 环境或不指定时使用 `mock` 模拟后端（便于本地开发演示）。
- **Nginx 反向代理 / 子路径部署**：前端资源与 API 请求全部使用相对路径，可直接被 Nginx 代理到任意子路径（如 `https://fw.example.com/firewall/`）；受信任代理转发的 `X-Forwarded-For` / `X-Real-IP` 会用于记录真实客户端 IP。
- **规则批量导入导出**：入站 / 出站规则可一键导出为 JSON、从 JSON 批量导入（逐条校验、自动去重、跳过已过期规则并给出结果报告）；同时提供 CLI 子命令（`export-rules` / `import-rules [--dry-run]`）与 REST API，便于批量部署与服务器迁移。
- **内置 fail2ban（入侵防护）**：原生内置日志检测引擎，不依赖系统 fail2ban 软件包与 Python。监控 SSH 登录失败日志（`/var/log/auth.log`、`/var/log/secure`）与 Web 访问日志（Nginx / Apache 401 / 403），并可将面板自身登录失败计入风险；同一 IP 在统计窗口内失败达到阈值即自动封禁。**风险 IP 永久记忆**（`data/fail2ban/risk.json`，重启不丢失，手动解封后累计封禁次数保留），封禁时长随累计次数**指数递增**（默认首次 10 分钟、每次翻倍：10m → 20m → 40m → 80m → 160m），第 6 次起直接**永久封禁**；提供 IP 白名单、手动封禁 / 解封与删除风险记录（清零累计次数）。

## 页面一览

| 页面 | 说明 |
| --- | --- |
| 登录页 | 账号密码登录，展示 HTTPS 已启用状态 |
| 仪表盘 | 规则统计、临时规则到期提醒、后端与默认策略概览、最近操作 |
| 入站 / 出站规则 | 规则列表、搜索筛选、启停开关、编辑、删除、一键导入 / 导出 |
| 新建 / 编辑规则 | 方向、动作、协议、端口、对端地址（入站填源 / 出站填目的）、网卡接口下拉选择、有效期与实时规则预览 |
| 入侵防护 | 风险 / 封禁 IP 列表（搜索、状态筛选、手动封禁、解封、删除风险记录）、累计次数与下次封禁时长预览、防护设置（阈值、指数倍率、日志路径、白名单） |
| 审计日志 | 时间范围 / 操作类型 / 关键字筛选、分页、变更详情面板 |
| 用户设置 | 修改密码、用户管理（管理员） |
| 系统设置 | 默认策略、防火墙启停、运行信息与目录 |

## 防火墙后端说明

| 后端 | 规则实现 | 默认策略 | 启用 / 停用 |
| --- | --- | --- | --- |
| `ufw` | `ufw allow/deny/reject in/out ...`（含 comment） | `ufw default allow/deny incoming/outgoing` | `ufw --force enable/disable` |
| `firewalld` | `firewall-cmd --permanent --add-rich-rule=...` + `--reload` | `public` zone target `ACCEPT` / `DROP` | `systemctl start/stop firewalld` |
| `iptables` | 自有链 `FWEB_IN`（挂 INPUT）/ `FWEB_OUT`（挂 OUTPUT），不触碰系统已有规则；IPv6 规则自动使用 `ip6tables`；在 nftables 系统上通过 `iptables` 兼容层生效 | `iptables -P INPUT/OUTPUT ACCEPT/DROP` | 挂载 / 卸载跳转并同步规则 |
| `mock` | 仅记录日志，用于本地开发与演示 | 内存状态 | 内存状态 |

> 说明：`ufw` 的 `deny` 对应界面上的“丢弃”（静默丢弃），`reject` 对应“拒绝”。`firewalld` 的默认策略是 zone target（入站、出站共用），因此界面上显示的出站策略与入站一致；`iptables` 后端在重启后由服务启动时的 `sync` 自动重建 `FWEB_IN` / `FWEB_OUT` 链与规则（本地规则库 `data/rules.json` 为准）。

内置 fail2ban 的封禁实现（优先级高于普通放行规则）：

| 后端 | 封禁方式 | 解封方式 |
| --- | --- | --- |
| `ufw` | `ufw insert 1 deny/reject from <ip> comment fweb-ban:<ip>`（插到规则最前） | `ufw --force delete deny/reject from <ip>` |
| `firewalld` | `rule priority="-100" family="ipv4/ipv6" source address="<ip>" drop/reject` 富规则（`--permanent` + `--reload`） | 移除对应富规则并 `--reload` |
| `iptables` | 独立封禁链 `FWEB_BAN`（挂在 INPUT 最前，优先于 `FWEB_IN`）中按源地址 `DROP` / `REJECT`；IPv6 自动使用 `ip6tables` | 从 `FWEB_BAN` 删除对应规则；停用防火墙时一并卸载封禁链跳转 |
| `mock` | 内存记录封禁状态 | 内存移除 |

## 安装与运行

所有运行文件位于 `/opt/apps/firewalld-web` 下：

```text
/opt/apps/firewalld-web/
├── bin/firewalld-web                # 单一可执行文件（前端资源已内嵌）
├── config/
│   ├── config.json                  # 监听地址、端口、扫描间隔等
│   ├── users.json                   # 用户（Argon2id 哈希），权限 0600
│   ├── settings.json                # 默认策略
│   ├── fail2ban.json                # 内置 fail2ban 配置（阈值、指数倍率、日志路径、白名单等）
│   ├── initial_admin_password       # 首次初始化生成，修改密码后自动删除
│   └── tls/{cert.pem,key.pem}       # HTTPS 证书（不存在时自动生成自签名）
├── data/
│   ├── rules.json                   # 规则库
│   ├── fail2ban/risk.json           # 风险 IP 永久记录（累计封禁次数、失败计数、封禁状态）
│   └── audit/audit.jsonl            # 审计日志（JSON Lines）
├── logs/app.log                     # 运行日志
└── run/                             # 运行期文件
```

systemd 服务文件：`/etc/systemd/system/firewalld-web.service`，安装后默认 `enable` 并启动（开机自启动）。

### 1. deb 包（Ubuntu 18.04+ / Debian 系）

```bash
sudo dpkg -i firewalld-web_<version>_amd64.deb     # 或 _arm64.deb / _armhf.deb
```

- 安装脚本会执行 `--init`（创建目录、配置、证书、管理员账号）并启动服务。
- 卸载：`sudo dpkg -r firewalld-web`（保留 `/opt/apps/firewalld-web` 数据）；彻底删除：`sudo dpkg -P firewalld-web`。

### 2. rpm 包（CentOS 7+ / RHEL / Rocky / Alma / Fedora 系）

```bash
sudo rpm -ivh firewalld-web-<version>-1.x86_64.rpm     # 或 .aarch64.rpm
# 升级：sudo rpm -Uvh firewalld-web-<version>-1.x86_64.rpm
# 卸载：sudo rpm -e firewalld-web（同时删除 /opt/apps/firewalld-web）
```

### 3. 通用 tar.gz（内含 `install.sh` / `uninstall.sh`）

```bash
tar -xzf firewalld-web-<version>-linux-amd64.tar.gz
cd firewalld-web-<version>-linux-amd64
sudo ./install.sh          # 安装到 /opt/apps/firewalld-web，注册并启动 systemd 服务
sudo ./uninstall.sh        # 卸载程序与 service，保留配置与数据
sudo ./uninstall.sh --purge  # 同时删除 /opt/apps/firewalld-web
```

### 首次登录

1. 浏览器访问 `https://<服务器IP>:8443`（自签名证书首次访问需手动信任）。
2. 用户名 `admin`，初始密码：
   - 安装脚本 / `--init` 输出中打印；
   - 同时保存在 `/opt/apps/firewalld-web/config/initial_admin_password`（仅 root 可读）。
3. **首次登录后请立即在「用户设置」中修改密码**，修改后初始密码文件会被自动删除。

### 使用自己的证书

将证书与私钥覆盖到 `/opt/apps/firewalld-web/config/tls/cert.pem` 与 `key.pem`（PEM 格式，私钥权限 0600），然后 `systemctl restart firewalld-web`。若需使用 443 端口，修改 `config.json` 的 `https_port` 后重启服务。

### Nginx 反向代理与子路径部署

前端资源（css / js）与所有 API 请求均使用**相对路径**（以当前页面所在目录为根），因此可以直接被 Nginx 代理到任意子路径，例如 `https://fw.example.com/firewall/`，无需重新编译。

```nginx
server {
    listen 443 ssl;
    server_name fw.example.com;
    ssl_certificate     /etc/nginx/ssl/fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/privkey.pem;

    # 子路径必须以结尾斜杠访问，否则相对路径资源会解析到站点根目录
    location = /firewall {
        return 301 /firewall/;
    }

    location /firewall/ {
        # 末尾的 / 会把 /firewall/ 前缀剥离后再转发给 firewalld-web（上游仍为 HTTPS）
        proxy_pass https://127.0.0.1:8443/;
        proxy_ssl_verify off;              # 上游使用自签名证书时关闭校验
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

要点：

- 浏览器访问 `https://fw.example.com/firewall/`（带结尾 `/`），页面内的 css/js 与 `api/...` 请求都会自动带上 `/firewall/` 前缀。页面内部使用 hash 路由（如 `#/rules/inbound`），刷新或分享当前页面链接不会破坏子路径。
- 面板自身仍只监听 HTTPS（默认 8443）；Nginx 到上游同样走 HTTPS，使用自签名证书时以 `proxy_ssl_verify off` 跳过校验。若 Nginx 与面板同机部署，可把 `config.json` 的 `listen` 改为 `127.0.0.1`，仅允许本机代理访问。
- **真实客户端 IP**：经代理访问时，连接对端是 Nginx 的地址。当对端属于 `config.json` 的 `trusted_proxies`（默认 `["127.0.0.1", "::1"]`，支持单个 IP 或 CIDR）时，服务端会从 `X-Forwarded-For`（从右向左跳过受信任代理取第一个非受信任地址，客户端伪造的最左侧条目不生效）或 `X-Real-IP` 解析真实客户端 IP，用于审计日志与登录限流。Nginx 不在本机时，请把它的地址加入 `trusted_proxies` 后重启服务；来自非受信任来源的这些请求头会被忽略。
- 会话 Cookie 为 `Path=/; HttpOnly; Secure; SameSite=Strict`，经 Nginx 的 HTTPS 访问时正常工作。
- 代理到站点根路径（如 `https://fw.example.com/`）时，`proxy_pass https://127.0.0.1:8443/;` 同样适用。

### 防火墙本身放行管理端口

面板不会自动修改所在机器的防火墙来放行自身端口（避免意外改动）。如果后端处于“拒绝入站”默认策略，请先在面板中添加一条允许访问管理端口的入站规则：

- 协议 TCP，端口 `8443`（或你修改后的端口），源地址填管理机 IP 或网段，动作为“允许”。

## 规则批量导入导出

### 网页一键操作

- **导出**：进入「入站规则」或「出站规则」页面，点击头部「导出」，浏览器会下载 `firewalld-web-rules-<时间戳>.json`，内容包含**全部入站与出站规则**（含临时规则到期时间与启用状态）。
- **导入**：点击「导入」选择 JSON 文件，弹窗先展示解析统计（总数、入站 / 出站、临时规则、已禁用、已过期数量），确认后逐条校验并立即应用到防火墙后端，完成后展示结果报告（新增 / 跳过重复 / 跳过过期 / 失败及失败原因明细）。

### 导出文件格式

```json
{
  "format": "firewalld-web-rules",
  "version": 1,
  "exported_at": 1798600000,
  "exported_by": "admin",
  "rules": [
    {
      "direction": "inbound",
      "action": "allow",
      "protocol": "tcp",
      "source": "192.168.1.0/24",
      "destination": "any",
      "port_start": 22,
      "port_end": 22,
      "comment": "临时调试 SSH 来源",
      "expires_at": 1798686400,
      "enabled": true
    }
  ]
}
```

- `direction`：`inbound` / `outbound`；`action`：`allow` / `reject` / `drop`；`protocol`：`tcp` / `udp` / `icmp` / `all`。
- `source` / `destination`：`any`、IP 或 CIDR；`port_start` / `port_end` 省略表示全部端口；`interface` 可选；`expires_at`（Unix 秒）省略表示永久；`enabled` 默认 `true`，设为 `false` 时导入为禁用状态（仅入库、不写入后端）。
- 导入同时兼容直接给出的规则数组（`[{ ... }, ...]`）；单个文件最多 2000 条，接口请求体上限 1 MiB。

### 导入语义

- 逐条校验（地址、端口范围、协议与端口组合等），非法规则仅记录错误，不影响其他规则。
- **去重**：与现有规则或同一文件中前面的规则在「方向、动作、协议、源地址、目的地址、端口、网卡、备注」上完全一致时自动跳过（临时规则的到期时间不参与比较）。
- **已过期**：`expires_at` 不晚于当前时间的临时规则自动跳过。
- 通过校验且未重复的规则立即应用到防火墙后端并落盘（`data/rules.json`）；持久化失败时回滚本次新增并返回错误。
- 每次导入 / 导出都会写入一条审计记录（操作类型「导入规则」/「导出规则」；导入结果按情况记为成功 / 部分成功 / 失败，详情包含各项计数、新增规则 ID 与失败明细）。

### 命令行（CLI）

二进制自带导入 / 导出子命令，直接操作 `--home` 目录（默认 `/opt/apps/firewalld-web`），无需登录；在服务器上通常需要 root 权限以调用防火墙后端并写入数据目录：

```bash
# 导出全部规则到文件（审计操作人记为 cli）
sudo /opt/apps/firewalld-web/bin/firewalld-web export-rules --output /root/rules.json

# 仅导出某个方向；不指定 --output 时输出到标准输出（纯 JSON，可直接重定向或管道处理）
sudo /opt/apps/firewalld-web/bin/firewalld-web export-rules --direction inbound > inbound.json

# 预演导入：只输出统计与校验错误，不修改任何数据、不写后端、不写审计
sudo /opt/apps/firewalld-web/bin/firewalld-web import-rules /root/rules.json --dry-run

# 正式导入（存在失败规则时退出码为 1，便于脚本判断）
sudo /opt/apps/firewalld-web/bin/firewalld-web import-rules /root/rules.json
```

- 参数：全局 `--home <目录>`（可放在子命令前后）；`export-rules [--output/-o <文件>] [--direction/-d all|inbound|outbound]`；`import-rules <文件> [--dry-run]`。
- 批量部署示例：在模板机导出 `rules.json`，分发到其他服务器执行 `import-rules rules.json` 即可；文件格式错误时退出码同样为 1，并在审计中记录失败原因。临时规则的 `expires_at` 是绝对时间，导入时已过期会被自动跳过。

## 配置

`/opt/apps/firewalld-web/config/config.json`（不存在时自动写入默认值）：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `0.0.0.0` | 监听地址 |
| `https_port` | `8443` | HTTPS 端口 |
| `session_ttl_hours` | `12` | 登录会话有效期（小时） |
| `sweep_interval_secs` | `30` | 临时规则到期扫描间隔（秒） |
| `audit_retention_days` | `365` | 审计日志保留天数 |
| `backend` | `auto` | `auto` / `ufw` / `firewalld` / `iptables` / `mock` |
| `trusted_proxies` | `["127.0.0.1", "::1"]` | 受信任的反向代理地址（IP 或 CIDR），来自这些地址的 `X-Forwarded-For` / `X-Real-IP` 用于解析真实客户端 IP |

环境变量：`FWEB_HOME`（运行目录）、`FWEB_PORT`、`FWEB_BIND`、`FWEB_BACKEND`、`FWEB_ADMIN_PASSWORD`（首次初始化时指定管理员密码，避免使用随机密码）。

命令行参数：

```text
firewalld-web [--home <目录>] [--port <端口>] [--bind <地址>] [--init] [--version] [--help]
```

### 内置 fail2ban 配置

`/opt/apps/firewalld-web/config/fail2ban.json`（不存在时自动写入默认值，也可在网页「入侵防护 → 防护设置」中修改）：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `true` | 总开关 |
| `ssh_enabled` / `web_enabled` / `panel_login_enabled` | `true` | 是否监控 SSH 日志 / Web 访问日志（401、403）/ 面板自身登录失败 |
| `ssh_logs` | `["/var/log/auth.log", "/var/log/secure"]` | SSH 登录日志路径（每行一个） |
| `web_logs` | `["/var/log/nginx/access.log", "/var/log/apache2/access.log", "/var/log/httpd/access_log"]` | Web 访问日志路径（Nginx / Apache common 或 combined 格式） |
| `max_retry` | `5` | 统计窗口内允许的最大失败次数，达到即触发封禁 |
| `find_time_secs` | `600` | 统计窗口（秒） |
| `base_bantime_secs` | `600` | 首次封禁时长（秒），之后每次再犯乘以倍率 |
| `ban_multiplier` | `2` | 每次再犯的封禁时长倍率（2-10，指数增长） |
| `permanent_after_offenses` | `6` | 累计第 N 次封禁起改为永久封禁（需手动解封） |
| `ban_action` | `drop` | 封禁动作：`drop`（丢弃）/ `reject`（拒绝） |
| `ignore_cidrs` | `["127.0.0.0/8", "::1/128"]` | 白名单（IP 或 CIDR）：永不自动封禁，支持 IPv4 / IPv6 |

行为说明：

- 后台每 2 秒增量读取日志（首次遇到已存在的日志文件时从文件末尾开始，避免历史日志被误封；自动处理日志轮转 / 截断）；同一 IP 在统计窗口内失败达到 `max_retry` 次即触发封禁。
- 第 n 次封禁时长为 `base_bantime_secs × ban_multiplier^(n-1)`，累计达到 `permanent_after_offenses` 次后永久封禁。
- 风险 IP 记录永久保存在 `data/fail2ban/risk.json`（含 `offense_count` 累计封禁次数、`failure_count` 当前窗口失败次数、封禁起止时间、封禁动作等）：临时封禁到期自动解封、手动解封后记录与累计次数均保留；只有「删除风险记录」才会清零并解除封禁。
- 封禁中的 IP 再次出现的失败不会重复计数，也不会延长当前封禁；解封后的新失败重新开始计数。
- 启动时会把仍处于封禁状态的记录重新同步到防火墙后端（`iptables` 等非持久化后端重启后仍生效）；已到期的封禁会自动清理并记审计。
- 面板登录失败在通过同 IP + 用户名 5 次限流检查前同样计入风险；请将管理端 IP 加入白名单，避免面板登录失败触发封禁导致无法访问面板。

## 审计与安全设计

- 所有写操作接口要求自定义请求头 `X-Requested-With: XMLHttpRequest`，配合 `SameSite=Strict` 的会话 Cookie 防御 CSRF。
- 会话 Cookie 仅 `HttpOnly; Secure; SameSite=Strict`，会话保存在内存中，服务重启后需重新登录。
- 仅在连接对端属于 `trusted_proxies`（默认本机回环地址）时才采信 `X-Forwarded-For` / `X-Real-IP`，且 `X-Forwarded-For` 从右向左跳过受信任代理取首个非受信任地址，避免客户端伪造来源 IP。
- 同一 IP + 用户名连续 5 次登录失败锁定 5 分钟；失败与锁定均写入审计。面板登录失败同时计入内置 fail2ban 风险计数（可在防护设置中关闭），达到阈值后由防火墙层面封禁来源 IP。
- 密码使用 Argon2id 哈希；新密码要求 8-128 位且同时包含字母与数字。
- 静态资源响应带 CSP（`script-src 'self'`，禁止内联脚本）、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、HSTS。
- 角色权限：`admin` 可管理用户、系统设置与防火墙启停；`operator` 可管理规则与查看审计；不能删除 / 降级最后一个管理员，不能删除当前登录账号。
- 每次规则变更都会先应用到防火墙后端，成功后再持久化并写审计；后端应用失败会回滚并记录失败审计。
- 审计日志写入 `data/audit/audit.jsonl`（追加写），并同步输出到 `logs/app.log` 与 systemd journal。

## API 概览

统一响应信封：`{ "success": bool, "data": any, "error": string|null }`。除 `/api/meta`、`/api/auth/login` 外均需登录（Cookie）。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/meta` | 公开元信息（版本） |
| POST | `/api/auth/login` / `/api/auth/logout` | 登录 / 退出 |
| GET | `/api/auth/me` | 当前用户 |
| POST | `/api/auth/change-password` | 修改自己的密码 |
| GET / POST | `/api/rules` | 规则列表（可按 direction 等筛选）/ 新建规则 |
| GET / PUT / DELETE | `/api/rules/{id}` | 获取 / 修改 / 删除规则 |
| POST | `/api/rules/{id}/toggle` | 启用 / 禁用规则 `{ "enabled": bool }` |
| GET | `/api/rules/export` | 导出规则 JSON 附件（`direction=all\|inbound\|outbound`，默认全部） |
| POST | `/api/rules/import` | 批量导入规则：`{ "filename": "rules.json", "content": "<文件内容>" }`，返回导入结果统计与错误明细 |
| GET | `/api/audit` | 审计查询：`range=today\|7d\|30d\|all`、`action`、`q`、`page`、`page_size`，或 `from`/`to` 时间戳 |
| GET | `/api/status` / `/api/dashboard` | 状态 / 仪表盘聚合数据 |
| GET | `/api/interfaces` | 主机网卡接口列表（规则表单「网卡接口」下拉选项） |
| GET | `/api/fail2ban` | 内置 fail2ban 状态：配置、风险 / 封禁 IP 列表（含状态、剩余时间、下次封禁预览）、统计 |
| PUT | `/api/fail2ban/config` | 修改内置 fail2ban 配置（管理员） |
| POST | `/api/fail2ban/ban` | 手动封禁 IP：`{ "ip": "x.x.x.x", "duration_secs": 3600 \| null }`（`null` / 省略为永久封禁，管理员） |
| POST | `/api/fail2ban/unban` | 手动解封 IP：`{ "ip": "x.x.x.x" }`（保留风险记录与累计次数，管理员） |
| POST | `/api/fail2ban/forget` | 删除风险记录：`{ "ip": "x.x.x.x" }`（清零累计次数；封禁中会先解封，管理员） |
| GET / PUT | `/api/settings` | 获取 / 修改默认策略（管理员） |
| POST | `/api/firewall/toggle` | 启用 / 停用防火墙后端（管理员） |
| GET / POST | `/api/users` | 用户列表 / 新建用户（管理员） |
| PUT / DELETE | `/api/users/{id}` | 修改角色或重置密码 / 删除用户（管理员） |

## 构建与发布

### GitHub Actions

工作流位于 `.github/workflows/release.yml`：

- **Tag 触发**：推送 `v*` 标签（如 `git tag v0.1.0 && git push origin v0.1.0`）自动测试、交叉编译并创建 GitHub Release，附带全部安装包。
- **手动触发**：Actions → Build and Release → Run workflow，可填写可选版本号（留空为 `0.0.0-dev.<run_number>`），产物上传为 workflow artifacts（不创建 Release）。
- 构建使用 `cross` + musl 静态链接（x86_64 / aarch64 / armv7），静态二进制同时兼容 Ubuntu 18.04+（glibc）与 CentOS 7+（glibc 2.17），无需担心发行版库版本差异。

每次运行产出（每个架构）：

| 产物 | 架构 | 适用 |
| --- | --- | --- |
| `firewalld-web_<ver>_amd64.deb` / `_arm64.deb` / `_armhf.deb` | x86 / arm64 / armv7 | Ubuntu 18.04+ 等 deb 系 |
| `firewalld-web-<ver>-1.x86_64.rpm` / `.aarch64.rpm` | x86 / arm64 | CentOS 7+ 等 rpm 系 |
| `firewalld-web-<ver>-linux-amd64.tar.gz` / `-arm64.tar.gz` / `-armv7.tar.gz` | x86 / arm64 / armv7 | 通用（含 install.sh / uninstall.sh） |

### 本地开发

```bash
# 运行测试（95 个单元测试：校验、后端命令构造、到期清理、导入导出、内置 fail2ban、审计、认证等）
cargo test

# 本地启动（自动使用 mock 后端；Windows 下默认目录为 ./dev-home）
FWEB_ADMIN_PASSWORD=Admin1234 cargo run -- --home ./dev-home --port 8443

# 打开 https://127.0.0.1:8443 登录（admin / Admin1234）
```

### 本地打包（Linux）

```bash
cargo build --release --target x86_64-unknown-linux-musl
BIN=target/x86_64-unknown-linux-musl/release/firewalld-web
bash packaging/build-deb.sh "$BIN" amd64 0.1.0 dist
bash packaging/build-rpm.sh "$BIN" x86_64 0.1.0 dist
bash packaging/build-tarball.sh "$BIN" amd64 0.1.0 dist
```

## 项目结构

```text
src/
├── main.rs            # CLI、启动流程、HTTPS 服务循环、后台扫描任务
├── config.rs          # 目录布局与配置
├── models.rs          # 枚举与数据模型（Rule / User / Settings）
├── rules.rs           # 规则校验、归一化与持久化存储
├── service.rs         # 规则/设置/防火墙的业务编排（应用后端 → 持久化 → 审计）
├── firewall/          # 后端抽象与 ufw / firewalld / iptables / mock 实现（含 IP 封禁）
├── fail2ban/          # 内置 fail2ban：配置/风险模型、日志过滤器、增量日志读取、指数封禁引擎与服务编排
├── audit.rs           # 审计日志（JSONL + 内存索引 + 查询 + 清理）
├── auth.rs            # Argon2、会话、登录限流、Cookie 与认证提取器
├── users.rs           # 用户存储与初始管理员创建
├── tls.rs             # 自签名证书生成与 rustls 配置
├── api/               # REST 处理器（auth / rules / fail2ban / audit / users / system）与安全中间件
├── web.rs             # 内嵌前端静态资源服务
└── ...
web/                   # 前端（index.html、css/、js/、js/pages/）
packaging/             # systemd 服务、deb/rpm/tar.gz 构建脚本、rpm spec
.github/workflows/     # GitHub Actions 发布流水线
```

## 已知说明与限制

- 规则按“入库顺序”追加到后端，后端本身按各自语义匹配（例如 iptables 以先匹配为准）；如需调整优先级请在对应后端中管理。
- 规则表单按方向只填写对端地址（入站=来源，出站=目的），另一侧默认为 `any`（本机）。通过 API / 导入创建的规则若同时指定了两侧地址，编辑时另一侧地址会在提示与预览中标注并原样保留，不会被覆盖。
- `firewalld` 默认策略通过 `public` zone 的 target 实现，入站与出站共用同一 target。
- `iptables` 后端的“启用 / 停用”控制 `FWEB_IN` / `FWEB_OUT` / `FWEB_BAN` 跳转链；不会改动系统已有的其他规则。
- 内置 fail2ban 仅解析文本日志文件（不支持 systemd journal 二进制日志）；仅监控 Nginx / Apache access log 的 401 / 403 状态码。若 Nginx 位于反向代理之后，请确保 access log 记录的是真实客户端 IP（如启用 `ngx_http_realip_module`），否则封禁到的是代理 IP。
- 内置 fail2ban 不会执行外部命令 / 脚本；封禁与解封统一通过当前防火墙后端完成。`firewalld` 下每次封禁 / 解封会触发一次 `--reload`。
- 手动封禁（永久或指定时长）不会增加该 IP 的累计封禁次数，也不会计入自动封禁的指数升级；但会与其他封禁一样保留在风险记录中。
- 会话保存在进程内存中，服务重启后需要重新登录。
- 面板自身端口的放行不会自动写入防火墙，请按上文说明手动添加规则。

## License

MIT

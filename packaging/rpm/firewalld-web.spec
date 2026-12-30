# firewalld-web RPM spec（二进制预编译，由 CI 传入 version 宏）
%global debug_package %{nil}
%global __os_install_post %{nil}
# 显式使用 gzip 载荷：CentOS 7 的 rpm 4.11 不支持 zstd 载荷（新版 rpm 默认 zstd）
%define _binary_payload w9.gzdio

Name:           firewalld-web
Version:        %{version}
Release:        1
Summary:        Firewall web console for ufw / firewalld / iptables

License:        MIT
Source0:        firewalld-web
Source1:        firewalld-web.service
AutoReqProv:    no

%description
A self-contained Rust web console to manage server firewall rules for
ufw, firewalld and iptables (nftables compatible). It supports inbound
and outbound rules, temporary rules with automatic expiry, audit logging,
user management, and HTTPS by default.

%prep
# 二进制已由 CI 预编译并放入 SOURCES，无需解包

%build
# 无需编译

%install
rm -rf %{buildroot}
install -d -m 0755 %{buildroot}/opt/apps/firewalld-web/bin
install -m 0755 %{_sourcedir}/firewalld-web %{buildroot}/opt/apps/firewalld-web/bin/firewalld-web
install -d -m 0755 %{buildroot}/lib/systemd/system
install -m 0644 %{_sourcedir}/firewalld-web.service %{buildroot}/lib/systemd/system/firewalld-web.service

%files
%dir /opt/apps/firewalld-web
%dir /opt/apps/firewalld-web/bin
/opt/apps/firewalld-web/bin/firewalld-web
/lib/systemd/system/firewalld-web.service

%post
PREFIX=/opt/apps/firewalld-web
mkdir -p "$PREFIX/config/tls" "$PREFIX/data/audit" "$PREFIX/logs" "$PREFIX/run" 2>/dev/null || true
if [ -x "$PREFIX/bin/firewalld-web" ]; then
  "$PREFIX/bin/firewalld-web" --home "$PREFIX" --init || true
fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable firewalld-web.service >/dev/null 2>&1 || true
  systemctl restart firewalld-web.service >/dev/null 2>&1 || systemctl start firewalld-web.service >/dev/null 2>&1 || true
fi
exit 0

%preun
if [ "$1" = "0" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop firewalld-web.service >/dev/null 2>&1 || true
  systemctl disable firewalld-web.service >/dev/null 2>&1 || true
fi
exit 0

%postun
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "$1" = "0" ]; then
  rm -rf /opt/apps/firewalld-web
fi
exit 0

%changelog
* Wed Dec 30 2026 firewalld-web maintainers <maintainers@firewalld-web.local> - %{version}-1
- Automated release build

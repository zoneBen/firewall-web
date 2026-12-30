#!/usr/bin/env bash
# 构建 .deb 安装包（适用于 Ubuntu 18.04+ / Debian 系）
# 用法: build-deb.sh <binary> <deb-arch> <version> <out-dir>
#   deb-arch: amd64 | arm64 | armhf
set -euo pipefail

BIN="${1:?用法: build-deb.sh <binary> <deb-arch> <version> <out-dir>}"
DEB_ARCH="${2:?缺少 deb 架构 (amd64|arm64|armhf)}"
VERSION="${3:?缺少版本号}"
OUT_DIR="${4:-dist}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_SRC="$(cd "${SCRIPT_DIR}/.." && pwd)"
UNIT="${ROOT_SRC}/packaging/systemd/firewalld-web.service"
APP="firewalld-web"

[ -f "${BIN}" ] || { echo "未找到可执行文件: ${BIN}" >&2; exit 1; }
[ -f "${UNIT}" ] || { echo "未找到 systemd 服务文件: ${UNIT}" >&2; exit 1; }
command -v dpkg-deb >/dev/null 2>&1 || { echo "未找到 dpkg-deb，请在 Debian/Ubuntu 环境执行" >&2; exit 1; }

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
PKG="${WORK}/pkgroot"

install -d -m 0755 "${PKG}/DEBIAN" "${PKG}/opt/apps/${APP}/bin" "${PKG}/lib/systemd/system"
install -m 0755 "${BIN}" "${PKG}/opt/apps/${APP}/bin/${APP}"
install -m 0644 "${UNIT}" "${PKG}/lib/systemd/system/${APP}.service"

SIZE="$(du -sk "${PKG}/opt" "${PKG}/lib" | awk '{s += $1} END {print s}')"

cat > "${PKG}/DEBIAN/control" <<EOF
Package: ${APP}
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${SIZE}
Maintainer: firewalld-web maintainers <maintainers@firewalld-web.local>
Description: Firewall web console for ufw / firewalld / iptables
 A self-contained Rust web console to manage server firewall rules for
 ufw, firewalld and iptables (nftables compatible). It supports inbound
 and outbound rules, temporary rules with automatic expiry, audit
 logging, user management, and HTTPS by default.
EOF

cat > "${PKG}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
PREFIX=/opt/apps/firewalld-web
if [ "$1" = "configure" ]; then
  mkdir -p "$PREFIX/config/tls" "$PREFIX/data/audit" "$PREFIX/logs" "$PREFIX/run"
  if [ -x "$PREFIX/bin/firewalld-web" ]; then
    "$PREFIX/bin/firewalld-web" --home "$PREFIX" --init || true
  fi
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable firewalld-web.service >/dev/null 2>&1 || true
    systemctl restart firewalld-web.service >/dev/null 2>&1 || systemctl start firewalld-web.service >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF

cat > "${PKG}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  if [ "$1" = "remove" ] || [ "$1" = "deconfigure" ]; then
    systemctl stop firewalld-web.service >/dev/null 2>&1 || true
    systemctl disable firewalld-web.service >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF

cat > "${PKG}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
# 仅在彻底卸载（purge）时删除运行目录，普通 remove 保留配置与数据
if [ "$1" = "purge" ]; then
  rm -rf /opt/apps/firewalld-web
fi
exit 0
EOF

chmod 0755 "${PKG}/DEBIAN/postinst" "${PKG}/DEBIAN/prerm" "${PKG}/DEBIAN/postrm"
chmod 0644 "${PKG}/DEBIAN/control"

# 生成 md5sums 便于 dpkg 校验
( cd "${PKG}" && find opt lib -type f -exec md5sum {} + > DEBIAN/md5sums )
chmod 0644 "${PKG}/DEBIAN/md5sums"

OUT_FILE="${OUT_DIR}/${APP}_${VERSION}_${DEB_ARCH}.deb"
# 显式使用 xz 压缩：新版 dpkg-deb 默认 zstd，而 Ubuntu 18.04（dpkg 1.19）不支持 zstd 载荷
dpkg-deb -Zxz --root-owner-group --build "${PKG}" "${OUT_FILE}" >/dev/null
echo "已生成 deb 包: ${OUT_FILE}"

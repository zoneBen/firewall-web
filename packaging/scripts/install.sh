#!/usr/bin/env bash
# firewalld-web 通用安装脚本（tar.gz）
# 用法: sudo ./install.sh
set -euo pipefail

APP="firewalld-web"
PREFIX="${FWEB_PREFIX:-/opt/apps/${APP}}"
SERVICE_NAME="${APP}.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(cat "${SCRIPT_DIR}/VERSION" 2>/dev/null || true)"
UNIT_SRC="${SCRIPT_DIR}/packaging/systemd/${SERVICE_NAME}"
UNIT_DST="/etc/systemd/system/${SERVICE_NAME}"
BIN_SRC="${SCRIPT_DIR}/bin/${APP}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; }

if [ "$(id -u)" -ne 0 ]; then
  err "请使用 root 权限运行（例如: sudo ./install.sh）"
  exit 1
fi
if [ ! -f "${BIN_SRC}" ]; then
  err "未找到可执行文件: ${BIN_SRC}"
  exit 1
fi

info "安装 firewalld-web ${VERSION:-} 到 ${PREFIX}（架构: $(uname -m)）"

HAVE_SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  HAVE_SYSTEMD=1
fi

# 停止旧服务（若存在）
if [ "${HAVE_SYSTEMD}" -eq 1 ] && systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
  info "停止已有服务 ${SERVICE_NAME} ..."
  systemctl stop "${SERVICE_NAME}" || true
fi

# 创建运行目录（配置 / 数据 / 日志 / 运行文件均位于 /opt/apps/firewalld-web 下）
install -d -m 0755 "${PREFIX}" "${PREFIX}/bin" "${PREFIX}/config" "${PREFIX}/config/tls" \
  "${PREFIX}/data" "${PREFIX}/data/audit" "${PREFIX}/logs" "${PREFIX}/run"

# 安装二进制（不覆盖已有配置与数据）
install -m 0755 "${BIN_SRC}" "${PREFIX}/bin/${APP}"
info "已安装程序: ${PREFIX}/bin/${APP}"

# 安装 systemd 服务文件
if [ -f "${UNIT_SRC}" ]; then
  install -d -m 0755 /etc/systemd/system
  sed "s#/opt/apps/firewalld-web#${PREFIX}#g" "${UNIT_SRC}" > "${UNIT_DST}"
  chmod 0644 "${UNIT_DST}"
  info "已安装服务文件: ${UNIT_DST}"
fi

# 初始化目录、配置、自签名 TLS 证书与管理员账号（幂等，可重复执行）
INIT_OUT="$("${PREFIX}/bin/${APP}" --home "${PREFIX}" --init 2>&1 || true)"
echo "${INIT_OUT}"

# 启动服务并设置开机自启动
if [ "${HAVE_SYSTEMD}" -eq 1 ]; then
  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1 || warn "设置开机自启动失败，请手动执行: systemctl enable ${SERVICE_NAME}"
  if ! systemctl restart "${SERVICE_NAME}"; then
    err "服务启动失败，请查看日志: journalctl -u ${SERVICE_NAME} -n 100 --no-pager"
    exit 1
  fi
  sleep 1
  systemctl --no-pager --full status "${SERVICE_NAME}" | head -n 10 || true
  info "服务已启动并设置为开机自启动"
else
  warn "当前环境未使用 systemd，请手动启动: ${PREFIX}/bin/${APP} --home ${PREFIX} &"
fi

echo
info "安装完成"
echo "  访问地址 : https://<服务器IP>:8443  （默认 HTTPS，自签名证书）"
echo "  初始账号 : admin"
if [ -f "${PREFIX}/config/initial_admin_password" ]; then
  echo "  初始密码 : 已保存在 ${PREFIX}/config/initial_admin_password（首次登录后请立即修改）"
fi
echo "  配置文件 : ${PREFIX}/config/config.json"
echo "  日志目录 : ${PREFIX}/logs/"

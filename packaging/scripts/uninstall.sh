#!/usr/bin/env bash
# firewalld-web 卸载脚本（tar.gz 安装方式）
# 用法: sudo ./uninstall.sh [--purge]
#   默认仅停止服务并移除程序与 service 文件，保留 /opt/apps/firewalld-web 下的配置与数据
#   --purge 同时删除 /opt/apps/firewalld-web 整个目录（含配置、规则、审计日志与审计数据）
set -euo pipefail

APP="firewalld-web"
PREFIX="${FWEB_PREFIX:-/opt/apps/${APP}}"
SERVICE_NAME="${APP}.service"
UNIT_DST="/etc/systemd/system/${SERVICE_NAME}"
PURGE=0

for arg in "$@"; do
  case "${arg}" in
    --purge|-p) PURGE=1 ;;
    --help|-h)
      echo "用法: sudo ./uninstall.sh [--purge]"
      echo "  默认保留配置与数据目录 ${PREFIX}；--purge 一并删除"
      exit 0
      ;;
    *)
      echo "未知参数: ${arg}（使用 --help 查看用法）" >&2
      exit 2
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限运行（例如: sudo ./uninstall.sh）" >&2
  exit 1
fi

HAVE_SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  HAVE_SYSTEMD=1
fi

if [ "${HAVE_SYSTEMD}" -eq 1 ]; then
  systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
  systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
fi

rm -f "${UNIT_DST}"

if [ "${HAVE_SYSTEMD}" -eq 1 ]; then
  systemctl daemon-reload 2>/dev/null || true
fi

if [ "${PURGE}" -eq 1 ]; then
  rm -rf "${PREFIX}"
  echo "已卸载 ${APP}，并删除目录 ${PREFIX}"
else
  rm -f "${PREFIX}/bin/${APP}"
  echo "已卸载 ${APP}（已移除程序与 systemd 服务）"
  echo "配置与数据仍保留在 ${PREFIX}，如需彻底删除请执行: rm -rf ${PREFIX}"
fi

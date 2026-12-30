#!/usr/bin/env bash
# 构建 .rpm 安装包（适用于 CentOS 7+ / RHEL / Rocky / Alma / Fedora 等）
# 用法: build-rpm.sh <binary> <rpm-arch> <version> <out-dir>
#   rpm-arch: x86_64 | aarch64
set -euo pipefail

BIN="${1:?用法: build-rpm.sh <binary> <rpm-arch> <version> <out-dir>}"
RPM_ARCH="${2:?缺少 rpm 架构 (x86_64|aarch64)}"
VERSION="${3:?缺少版本号}"
OUT_DIR="${4:-dist}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_SRC="$(cd "${SCRIPT_DIR}/.." && pwd)"
UNIT="${ROOT_SRC}/packaging/systemd/firewalld-web.service"
SPEC="${SCRIPT_DIR}/rpm/firewalld-web.spec"
APP="firewalld-web"

[ -f "${BIN}" ] || { echo "未找到可执行文件: ${BIN}" >&2; exit 1; }
[ -f "${UNIT}" ] || { echo "未找到 systemd 服务文件: ${UNIT}" >&2; exit 1; }
[ -f "${SPEC}" ] || { echo "未找到 spec 文件: ${SPEC}" >&2; exit 1; }
command -v rpmbuild >/dev/null 2>&1 || { echo "未找到 rpmbuild，请先安装 rpm 工具包（apt-get install rpm / yum install rpm-build）" >&2; exit 1; }

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

# RPM 的 Version 字段不允许 '-'（如 0.1.0-rc.1 / 0.0.0-dev.12），统一替换为 '.'
RPM_VERSION="$(printf '%s' "${VERSION}" | tr '-' '.')"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
TOP="${WORK}/rpmbuild"

mkdir -p "${TOP}/BUILD" "${TOP}/RPMS" "${TOP}/SOURCES" "${TOP}/SPECS" "${TOP}/SRPMS"
install -m 0755 "${BIN}" "${TOP}/SOURCES/${APP}"
install -m 0644 "${UNIT}" "${TOP}/SOURCES/${APP}.service"
install -m 0644 "${SPEC}" "${TOP}/SPECS/${APP}.spec"

rpmbuild -bb \
  --target "${RPM_ARCH}" \
  --define "_topdir ${TOP}" \
  --define "version ${RPM_VERSION}" \
  "${TOP}/SPECS/${APP}.spec" >/dev/null

BUILT="$(find "${TOP}/RPMS" -type f -name '*.rpm' | head -n 1)"
if [ -z "${BUILT}" ]; then
  echo "rpmbuild 未生成 rpm 文件" >&2
  exit 1
fi
cp "${BUILT}" "${OUT_DIR}/"
echo "已生成 rpm 包: ${OUT_DIR}/$(basename "${BUILT}")"

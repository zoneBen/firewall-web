#!/usr/bin/env bash
# 构建通用 tar.gz 包（内含 install.sh / uninstall.sh / systemd 服务文件）
# 用法: build-tarball.sh <binary> <arch> <version> <out-dir>
#   arch: amd64 | arm64 | armv7
set -euo pipefail

BIN="${1:?用法: build-tarball.sh <binary> <arch> <version> <out-dir>}"
ARCH="${2:?缺少架构标识 (amd64|arm64|armv7)}"
VERSION="${3:?缺少版本号}"
OUT_DIR="${4:-dist}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_SRC="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP="firewalld-web"

[ -f "${BIN}" ] || { echo "未找到可执行文件: ${BIN}" >&2; exit 1; }

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
STAGE_NAME="${APP}-${VERSION}-linux-${ARCH}"
DST="${WORK}/${STAGE_NAME}"

install -d -m 0755 "${DST}/bin" "${DST}/packaging/systemd"
install -m 0755 "${BIN}" "${DST}/bin/${APP}"
install -m 0644 "${ROOT_SRC}/packaging/systemd/firewalld-web.service" "${DST}/packaging/systemd/firewalld-web.service"
install -m 0755 "${ROOT_SRC}/packaging/scripts/install.sh" "${DST}/install.sh"
install -m 0755 "${ROOT_SRC}/packaging/scripts/uninstall.sh" "${DST}/uninstall.sh"
printf '%s\n' "${VERSION}" > "${DST}/VERSION"
if [ -f "${ROOT_SRC}/README.md" ]; then
  install -m 0644 "${ROOT_SRC}/README.md" "${DST}/README.md"
fi

OUT_FILE="${OUT_DIR}/${STAGE_NAME}.tar.gz"
tar -C "${WORK}" -czf "${OUT_FILE}" "${STAGE_NAME}"
echo "已生成 tar.gz 包: ${OUT_FILE}"

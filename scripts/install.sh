#!/usr/bin/env bash
set -euo pipefail

REPO="${PROXY_MGR_REPO:-momoxyw/XS-SERVER-MANAGER}"
VERSION="${1:-latest}"
INSTALL_DIR="/opt/proxy-mgr"
BIN_LINK="/usr/local/bin/proxy-mgr"

need_cmd() { command -v "$1" >/dev/null 2>&1; }

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 运行此脚本" >&2
  exit 1
fi

if [[ "${VERSION}" == "--uninstall" ]]; then
  systemctl stop proxy-mgr.service 2>/dev/null || true
  rm -rf "${INSTALL_DIR}" "${BIN_LINK}" /etc/systemd/system/proxy-mgr.service
  systemctl daemon-reload
  echo "已卸载 proxy-mgr"
  exit 0
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ASSET_ARCH="amd64" ;;
  aarch64|arm64) ASSET_ARCH="arm64" ;;
  *) echo "不支持的架构: $ARCH" >&2; exit 1 ;;
esac

for dep in curl tar sha256sum python3; do
  need_cmd "$dep" || { apt-get update -y && apt-get install -y "$dep"; }
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ "$VERSION" == "latest" ]]; then
  API_URL="https://api.github.com/repos/${REPO}/releases/latest"
  curl -fsSL "$API_URL" -o "${TMP_DIR}/release.json"
  TAG="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["tag_name"])' "${TMP_DIR}/release.json")"
else
  TAG="$VERSION"
fi

BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TAR_NAME="proxy-mgr-linux-${ASSET_ARCH}.tar.gz"

echo "下载 ${REPO} ${TAG} (${ASSET_ARCH})..."
curl -fsSL "${BASE_URL}/${TAR_NAME}" -o "${TMP_DIR}/${TAR_NAME}"
curl -fsSL "${BASE_URL}/${TAR_NAME}.sha256" -o "${TMP_DIR}/${TAR_NAME}.sha256"

EXPECTED_HASH="$(awk '{print $1}' "${TMP_DIR}/${TAR_NAME}.sha256")"
echo "${EXPECTED_HASH}  ${TMP_DIR}/${TAR_NAME}" | sha256sum -c -

mkdir -p "${INSTALL_DIR}"/{bin,data/certs,data/backups,templates,runtime,logs}
tar -xzf "${TMP_DIR}/${TAR_NAME}" -C "${INSTALL_DIR}/bin"
chmod +x "${INSTALL_DIR}/bin/proxy-mgr"
ln -sf "${INSTALL_DIR}/bin/proxy-mgr" "${BIN_LINK}"

cat >/etc/systemd/system/proxy-mgr.service <<'EOF'
[Unit]
Description=Proxy Manager Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/proxy-mgr daemon
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
echo "安装完成！输入 proxy-mgr 启动管理面板。"

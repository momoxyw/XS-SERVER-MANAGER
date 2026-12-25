#!/usr/bin/env bash
set -euo pipefail

REPO="${PROXY_MGR_REPO:-momoxyw/XS-SERVER-MANAGER}"
VERSION="${1:-latest}"
INSTALL_DIR="/opt/proxy-mgr"
BIN_LINK="/usr/local/bin/proxy-mgr"
GH_PROXY="${GH_PROXY:-}"

need_cmd() { command -v "$1" >/dev/null 2>&1; }

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 运行此脚本" >&2
  exit 1
fi

if [[ "${VERSION}" == "--uninstall" ]]; then
  systemctl disable --now proxy-mgr.service 2>/dev/null || true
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

missing_pkgs=()
for dep in curl tar sha256sum python3; do
  need_cmd "$dep" || missing_pkgs+=("$dep")
done
if [[ "${#missing_pkgs[@]}" -gt 0 ]]; then
  if need_cmd apt-get; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y ca-certificates "${missing_pkgs[@]}"
  else
    echo "缺少依赖: ${missing_pkgs[*]}，请手动安装后再重试" >&2
    exit 1
  fi
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

gh_url() {
  local url="$1"
  if [[ -n "$GH_PROXY" ]]; then
    printf '%s/%s\n' "${GH_PROXY%/}" "${url#https://}"
  else
    printf '%s\n' "$url"
  fi
}

if [[ "$VERSION" == "latest" ]]; then
  API_URL="https://api.github.com/repos/${REPO}/releases/latest"
  curl -fsSL "$(gh_url "$API_URL")" -o "${TMP_DIR}/release.json"
  TAG="$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d.get("tag_name",""))' "${TMP_DIR}/release.json")"
  if [[ -z "$TAG" ]]; then
    echo "无法解析最新 release tag_name" >&2
    exit 1
  fi
else
  TAG="$VERSION"
fi

BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TAR_NAME="proxy-mgr-linux-${ASSET_ARCH}.tar.gz"

echo "下载 ${REPO} ${TAG} (${ASSET_ARCH})..."
curl -fsSL "$(gh_url "${BASE_URL}/${TAR_NAME}")" -o "${TMP_DIR}/${TAR_NAME}"
curl -fsSL "$(gh_url "${BASE_URL}/${TAR_NAME}.sha256")" -o "${TMP_DIR}/${TAR_NAME}.sha256"

EXPECTED_HASH="$(awk '{print $1}' "${TMP_DIR}/${TAR_NAME}.sha256" | tr -d '[:space:]')"
if [[ -z "$EXPECTED_HASH" ]]; then
  echo "校验文件内容为空" >&2
  exit 1
fi
echo "${EXPECTED_HASH}  ${TMP_DIR}/${TAR_NAME}" | sha256sum -c -

mkdir -p "${INSTALL_DIR}"/{bin,data/certs,data/backups,templates,runtime,logs}
tar -xzf "${TMP_DIR}/${TAR_NAME}" -C "${TMP_DIR}"

if [[ -f "${TMP_DIR}/proxy-mgr" ]]; then
  install -m 0755 "${TMP_DIR}/proxy-mgr" "${INSTALL_DIR}/bin/proxy-mgr"
elif [[ -f "${TMP_DIR}/proxy-mgr-linux-${ASSET_ARCH}/proxy-mgr" ]]; then
  install -m 0755 "${TMP_DIR}/proxy-mgr-linux-${ASSET_ARCH}/proxy-mgr" "${INSTALL_DIR}/bin/proxy-mgr"
else
  echo "压缩包内未找到 proxy-mgr 可执行文件" >&2
  exit 1
fi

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
if systemctl is-active --quiet proxy-mgr.service; then
  systemctl restart proxy-mgr.service
fi

echo "安装完成！输入 proxy-mgr 启动管理面板。"
echo "如需开机自启后台守护进程，可执行: systemctl enable --now proxy-mgr.service"

#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
INSTALL_ROOT="${HOME}/.local/share/clawops"
SYSTEMD_USER_DIR="${HOME}/.config/systemd/user"

echo "[1/5] Linking current release -> ${REPO_DIR}"
mkdir -p "${INSTALL_ROOT}/releases" "${SYSTEMD_USER_DIR}"
ln -sfn "${REPO_DIR}" "${INSTALL_ROOT}/current"

echo "[2/5] Validating NVIDIA OpenShell policy..."
openshell policy lint "${REPO_DIR}/openshell/policy.yaml"

echo "[3/5] Installing systemd --user units..."
cp "${REPO_DIR}/deploy/systemd/clawops-collector.service" "${SYSTEMD_USER_DIR}/"
cp "${REPO_DIR}/deploy/systemd/clawops-update.service" "${SYSTEMD_USER_DIR}/"
cp "${REPO_DIR}/deploy/systemd/clawops-update.timer" "${SYSTEMD_USER_DIR}/"
systemctl --user daemon-reload

echo "[4/5] Enabling reboot persistence (podman.socket, openshell-gateway, clawops)..."
systemctl --user enable --now podman.socket
systemctl --user enable --now openshell-gateway.service 2>/dev/null || true
systemctl --user enable --now clawops-collector.service
systemctl --user enable --now clawops-update.timer

echo "[5/5] Enabling user linger so services survive reboot without login..."
loginctl enable-linger "${USER}" || echo "Note: run 'sudo loginctl enable-linger ${USER}' if prompted."

echo ""
echo "Installed! Verify with:"
echo "  systemctl --user status clawops-collector.service"
echo "  systemctl --user list-timers clawops-update.timer"

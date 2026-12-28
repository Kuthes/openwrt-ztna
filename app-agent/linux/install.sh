#!/bin/sh
set -eu

INSTALL_DIR="/opt/appgate-agent"
CONFIG_DIR="/etc/appgate-agent"
CONFIG_PATH="${CONFIG_DIR}/config.json"
SERVICE_PATH="/etc/systemd/system/appgate-agent.service"
BIN_LINK="/usr/local/bin/appgate-run"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SRC_DIR="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
	echo "error: run install.sh as root" >&2
	exit 1
fi

mkdir -p "${INSTALL_DIR}" "${CONFIG_DIR}"
chmod 0700 "${CONFIG_DIR}"

cp -r "${SRC_DIR}/core" "${SRC_DIR}/linux" "${SRC_DIR}/presets" "${SRC_DIR}/app_agent.py" "${INSTALL_DIR}/"
chmod 0755 "${INSTALL_DIR}/app_agent.py" "${INSTALL_DIR}/linux/appgate_run.py"
ln -sf "${INSTALL_DIR}/linux/appgate_run.py" "${BIN_LINK}"

if [ -f "${CONFIG_PATH}" ]; then
	chown root:root "${CONFIG_PATH}"
	chmod 0600 "${CONFIG_PATH}"
else
	echo "notice: create ${CONFIG_PATH} with mode 0600 before starting appgate-agent.service"
fi

cp "${SCRIPT_DIR}/appgate-agent.service" "${SERVICE_PATH}"
chmod 0644 "${SERVICE_PATH}"

if command -v systemctl >/dev/null 2>&1; then
	systemctl daemon-reload
	echo "Installed ${SERVICE_PATH}. Start with: systemctl enable --now appgate-agent"
fi

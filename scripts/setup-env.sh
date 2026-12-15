#!/usr/bin/env bash
# Setup reproduzível do ambiente de desenvolvimento do ci-guardiao.
# (Baseline A22 — extensão de previsibilidade: o setup do ambiente vive
# em script dentro do workspace, nunca em instalação manual numa máquina.)
#
# Uso: bash scripts/setup-env.sh
#   - instala as dependências de sistema do Tauri (Debian/Ubuntu; pede sudo)
#   - instala o Node.js 24.24.0 em ~/workspace/tools (se ainda não existir)
#   - verifica Rust, Node e gh CLI
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_VERSION="24.24.0"
NODE_DIR="$HOME/workspace/tools/node-v${NODE_VERSION}-linux-x64"

echo "== ci-guardiao: setup do ambiente =="

if command -v cargo >/dev/null 2>&1; then
  echo "[ok] cargo: $(cargo --version)"
else
  echo "[ERRO] cargo não encontrado. Instale o Rust via rustup: https://rustup.rs"
  exit 1
fi

if [ -x "$NODE_DIR/bin/node" ]; then
  echo "[ok] node: $($NODE_DIR/bin/node --version) em $NODE_DIR"
else
  echo "Baixando Node.js v${NODE_VERSION}..."
  mkdir -p "$HOME/workspace/tools"
  cd "$HOME/workspace/tools"
  curl -sO "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz"
  # Integridade (A32/A36): SHA256 oficial antes de extrair; divergência
  # falha fechado e nada é instalado.
  curl -sL -o SHASUMS256.txt "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt"
  grep " node-v${NODE_VERSION}-linux-x64.tar.xz$" SHASUMS256.txt | sha256sum -c -
  rm -f SHASUMS256.txt
  tar --no-same-owner -xf "node-v${NODE_VERSION}-linux-x64.tar.xz"
  rm -f "node-v${NODE_VERSION}-linux-x64.tar.xz"
  echo "[ok] node: $($NODE_DIR/bin/node --version)"
fi

if command -v gh >/dev/null 2>&1; then
  echo "[ok] gh: $(gh --version | head -1)"
else
  echo "[aviso] gh (GitHub CLI) não encontrado — a correção CG-008 (actions.lock) vai pedir para rodar manualmente."
fi

if dpkg-query -W -f='${Status}' libwebkit2gtk-4.1-dev 2>/dev/null | grep -q "install ok installed"; then
  echo "[ok] libwebkit2gtk-4.1-dev instalado"
else
  echo "Instalando dependências de sistema do Tauri (pede sudo)..."
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libsoup-3.0-dev
  echo "[ok] dependências de sistema instaladas"
fi

echo ""
echo "Ambiente pronto. Para desenvolver:"
echo "  export PATH=\"$NODE_DIR/bin:\$PATH\""
echo "  cd $REPO_DIR && npm ci && npm run tauri dev"

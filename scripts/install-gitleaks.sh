#!/usr/bin/env bash
# Linux x86-64, including Ubuntu on WSL.
set -euo pipefail
[[ "$(uname -sm)" == "Linux x86_64" ]] || { echo "Expected Linux x86_64"; exit 1; }
version=8.28.0
archive="gitleaks_${version}_linux_x64.tar.gz"
digest=a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55f386acb52e6a840eb
temp="$(mktemp -d)"
trap 'rm -rf -- "$temp"' EXIT
cd "$temp"
curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
    "https://github.com/gitleaks/gitleaks/releases/download/v$version/$archive" -o "$archive"
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check
tar -xzf "$archive" gitleaks
install -Dm755 gitleaks "$HOME/.local/bin/gitleaks"
"$HOME/.local/bin/gitleaks" version

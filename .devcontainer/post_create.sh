#!/usr/bin/env bash
set -e

# --------------------------------------- #
# Style & Colors
# --------------------------------------- #
BLACK_FG="$(tput setaf 0 2>/dev/null || printf '\033[30m')"
YELLOW_BG="$(tput setab 3 2>/dev/null || printf '\033[43m')"
RESET="$(tput sgr0 2>/dev/null || printf '\033[0m')"
BOLD="$(tput bold 2>/dev/null || printf '\033[1m')"

HEADER_START="\n=============== ${BOLD}${BLACK_FG}${YELLOW_BG}"
HEADER_END="${RESET} ===============\n"

# --------------------------------------- #
# ZSH & Oh-My-Zsh Setup
# --------------------------------------- #
echo -e "${HEADER_START} Configuring ZSH & Autosuggestions... ${HEADER_END}"

# Install Oh My Zsh unattended if not already present
if [ ! -d "$HOME/.oh-my-zsh" ]; then
    sh -c "$(curl -fsSL https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh)" "" --unattended
fi

# Install zsh-autosuggestions idempotently
ZSH_CUSTOM="${ZSH_CUSTOM:-$HOME/.oh-my-zsh/custom}"
if [ ! -d "$ZSH_CUSTOM/plugins/zsh-autosuggestions" ]; then
    git clone https://github.com/zsh-users/zsh-autosuggestions \
        "$ZSH_CUSTOM/plugins/zsh-autosuggestions"
fi

# Ensure .zshrc exists and enable plugin
touch "$HOME/.zshrc"
if grep -q "^plugins=(" "$HOME/.zshrc"; then
    if ! grep -q "zsh-autosuggestions" "$HOME/.zshrc"; then
        sed -i 's/^plugins=(/plugins=(zsh-autosuggestions /' "$HOME/.zshrc"
    fi
else
    echo "plugins=(git zsh-autosuggestions)" >> "$HOME/.zshrc"
fi

# Add ll alias if not present
if ! grep -q "alias ll=" "$HOME/.zshrc"; then
    echo "alias ll='ls -alF'" >> "$HOME/.zshrc"
fi

echo -e "${HEADER_START} ✅ Completed Devcontainer setup ${HEADER_END}"
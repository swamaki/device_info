ARG BASE_IMAGE=mcr.microsoft.com/devcontainers/python:3.11
FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive

USER root

# Automatically apply archive.debian.org workaround only if base OS is Debian 11 (bullseye)
RUN . /etc/os-release && \
    if [ "${VERSION_CODENAME}" = "bullseye" ]; then \
    echo "Detected Debian Bullseye (EOL) — repointing apt sources to archive.debian.org..." && \
    sed -i 's|http://deb.debian.org/debian|http://archive.debian.org/debian|g' /etc/apt/sources.list && \
    sed -i 's|http://deb.debian.org/debian-security|http://archive.debian.org/debian-security|g' /etc/apt/sources.list && \
    sed -i '/bullseye-updates/d' /etc/apt/sources.list && \
    echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99no-check-valid-until; \
    fi && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
    iputils-ping \
    fping \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Upgrade pip and install additional Python tools
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir \
    ansible \
    asyncio \
    black \
    click \
    Jinja2 \
    netbox-initializers \
    netmiko \
    nornir \
    nornir_ansible \
    nornir_napalm \
    nornir_utils \
    ntc-templates \
    pylint \
    python-decouple \
    pytz \
    pyyaml \
    regex \
    requests \
    rich \
    xmltodict \
    yamlordereddictloader \
    'anta[cli]'

# printf "${HEADER_START} Installing Asyncio netdev... ${HEADER_END}" && \
RUN rm -rf /tmp/netdev && \
    git clone --depth 1 https://github.com/swamaki/netdev.git /tmp/netdev && \
    pip install --no-cache-dir /tmp/netdev && \
    rm -rf /tmp/netdev

# Set zsh as default shell for the container user
ARG USERNAME=vscode
RUN if id "$USERNAME" >/dev/null 2>&1; then \
    chsh -s "$(which zsh)" "$USERNAME"; \
    elif id "vscode" >/dev/null 2>&1; then \
    chsh -s "$(which zsh)" vscode; \
    fi

USER ${USERNAME}
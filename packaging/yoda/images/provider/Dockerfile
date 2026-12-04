# yoda-provider: iRODS 5 catalog provider with the packaged Yoda ruleset.
# Built from the yoda-ruleset and yoda-admin packages (dist/noble), never from git.
FROM ubuntu:24.04
ARG IRODS_VERSION=5.0.2
ARG IRODS_PLUGIN_VERSION=5.0.1
ARG IRODS_UU_MSVC_VERSION=1.3.1
ARG IRODS_SUDO_MSVC_VERSION=1.0.0
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive

# An optional extra CA (build secret `extra_ca`) is used only while downloading, never kept.
RUN --mount=type=secret,id=extra_ca,required=false \
    CA=/tmp/extra_ca.crt; APTCA=(); WGETCA=(); \
    if [ -s /run/secrets/extra_ca ]; then install -m 0644 /run/secrets/extra_ca "$CA"; APTCA=(-o "Acquire::https::CAInfo=$CA"); WGETCA=(--ca-certificate="$CA"); fi; \
    useradd --system --home-dir /var/lib/irods --shell /bin/bash irods && \
    apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends ca-certificates gnupg wget postgresql-client unixodbc odbc-postgresql \
        python3 libc++1 libjansson4 procps netcat-openbsd >/dev/null && \
    wget -q "${WGETCA[@]}" -O /etc/apt/trusted.gpg.d/irods.asc https://packages.irods.org/irods-signing-key.asc && \
    echo "deb [arch=amd64] https://packages.irods.org/apt/ noble main" > /etc/apt/sources.list.d/irods.list && \
    apt-get "${APTCA[@]}" update -qq && \
    apt-get "${APTCA[@]}" install -y -qq --no-install-recommends \
        irods-runtime=${IRODS_VERSION}-0~noble irods-icommands=${IRODS_VERSION}-0~noble \
        irods-server=${IRODS_VERSION}-0~noble irods-database-plugin-postgres=${IRODS_VERSION}-0~noble \
        irods-rule-engine-plugin-python=${IRODS_PLUGIN_VERSION}-0+${IRODS_VERSION}~noble >/dev/null && \
    cd /tmp && \
    wget -q "${WGETCA[@]}" "https://github.com/UtrechtUniversity/irods-uu-microservices/releases/download/v${IRODS_UU_MSVC_VERSION}/irods-uu-microservices-${IRODS_VERSION}-${IRODS_UU_MSVC_VERSION}-0.deb" && \
    wget -q "${WGETCA[@]}" "https://github.com/UtrechtUniversity/irods-sudo-microservices/releases/download/${IRODS_VERSION}_${IRODS_SUDO_MSVC_VERSION}/irods-sudo-microservices-${IRODS_VERSION}-${IRODS_SUDO_MSVC_VERSION}-1.deb" && \
    apt-get install -y -qq ./irods-*-microservices-*.deb >/dev/null && rm -f /tmp/*.deb && \
    printf '[PostgreSQL]\nDescription=PostgreSQL\nDriver=/usr/lib/x86_64-linux-gnu/odbc/psqlodbcw.so\n' > /tmp/odbc.txt && \
    odbcinst -i -d -r < /tmp/odbc.txt >/dev/null && rm /tmp/odbc.txt && \
    rm -rf /var/lib/apt/lists/* "$CA"

# The Yoda core, from the same packages the VM flavor installs.
COPY dist/yoda-admin_*.deb dist/yoda-ruleset_*.deb /tmp/pkgs/
RUN apt-get update -qq && apt-get install -y -qq /tmp/pkgs/*.deb >/dev/null && rm -rf /tmp/pkgs /var/lib/apt/lists/* && \
    rm -f /etc/yoda/secrets/*
COPY provider-config.py /usr/lib/yoda/provider/provider-config.py
COPY entrypoint.sh /usr/lib/yoda/provider/entrypoint.sh

EXPOSE 1247 20000-20199
VOLUME ["/var/lib/irods/Vault"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=300s --start-interval=5s CMD test -f /run/yoda-provider.ready && su irods -s /bin/sh -c "ils /" >/dev/null || exit 1
ENTRYPOINT ["/usr/lib/yoda/provider/entrypoint.sh"]

# yoda-portal: the Yoda portal from the yoda-portal package, non-root, HTTP on 8080.
# TLS, HSTS and bot protection belong to the edge proxy (reference: Caddy + Anubis).
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
# Fixed UID/GID so file secrets on the host can be 0600 owned by it (preinst keeps an existing user).
ARG PORTAL_UID=10001
RUN groupadd --gid ${PORTAL_UID} yoda-portal && \
    useradd --uid ${PORTAL_UID} --gid yoda-portal --home-dir /var/lib/yoda/portal --shell /usr/sbin/nologin yoda-portal
COPY dist/yoda-admin_*.deb dist/yoda-portal_*.deb /tmp/pkgs/
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates /tmp/pkgs/*.deb >/dev/null && \
    rm -rf /tmp/pkgs /var/lib/apt/lists/* && \
    rm -f /etc/yoda/secrets/* && \
    install -d -o yoda-portal -g yoda-portal /etc/yoda/generated/portal && \
    chown yoda-portal:yoda-portal /etc/yoda/generated/portal/flask.cfg
USER yoda-portal
ENV YODA_PORTAL_RUN_DIR=/tmp/yoda-portal
EXPOSE 8080
VOLUME ["/var/lib/yoda/portal"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
  CMD python3 -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/user/gate', timeout=4)" || exit 1
ENTRYPOINT ["/usr/bin/yoda-admin", "portal", "run"]

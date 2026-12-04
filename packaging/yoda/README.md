# Yoda packaging prototype

Yoda v2.1.4 repackaged as deb/rpm packages and container images, with a quickstart
reference deployment. Design: see the design doc linked from the pull request.

| Path | What it is |
|---|---|
| `versions.env` | Pinned upstream refs (ruleset, portal, Ansible) and iRODS/plugin versions |
| `yoda-admin/` | `yoda-admin` CLI: config (`/etc/yoda/yoda.yml` + `yoda.d/` + `YODA__SECTION__KEY`), secrets, zone migrations, jobs, checks |
| `pkg/`, `nfpm/` | Package scripts, systemd units and nFPM specs for `yoda-admin`, `yoda-ruleset`, `yoda-portal` |
| `build/` | `build-packages.sh noble|el9` (packages into `dist/`), `build-images.sh` (images from the noble packages) |
| `images/` | `yoda-provider` (iRODS 5 + ruleset; also the `jobs` role) and `yoda-portal` (non-root, mod_wsgi-express) |
| `quickstart/` | All-in-one Compose stack: PostgreSQL, provider, jobs, portal, Caddy TLS edge |
| `tests/` | `test-packages.sh noble|el9`, `test-quickstart.sh` |

## Quick start

```sh
build/build-packages.sh noble          # needs docker and nfpm
build/build-images.sh
cd quickstart && ./yoda init && ./yoda up
# https://localhost  (user rods, password in config/secrets/irods_admin_password)
```

Behind a TLS-intercepting proxy set `BUILD_CA_BUNDLE=/path/ca.crt` for both build scripts.

## Day-2 commands

```sh
yoda-admin config validate|render|show|import-ansible
yoda-admin zone status|upgrade [--dry-run]
yoda-admin jobs list|run <job>
yoda-admin check [--zone --http --json]
```

In the quickstart, prefix them with `./yoda admin`.

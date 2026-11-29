# Rocky Linux 9 VirtualBox Appliance (Yoda + DavRODS + `irods-ng`)

Builds a portable VirtualBox `.ova` appliance based on **Rocky Linux 9** running:
- **PostgreSQL 16** (`rods_ng_yoda`)
- **`rods-ctrl`**, **`rods-mover`**, and **`rods-rule-engine`** (4-worker pre-forked Python pool over bidirectional Unix Domain Sockets with `SO_PEERCRED` auth and strict `0600` systemd `LoadCredential=` secrets)
- **Stock unmodified Yoda ruleset & Yoda Portal** (HTTPS on port `443`)
- **DavRODS WebDAV** (HTTPS on port `8446` backed by `irods-ng` on port `1247`)
- **`rods-cli`** with iCommands symlinks (`iinit`, `ils`, `iput`, `iget`, `imeta`, `iquest`, `irestore`, etc.)

## Prerequisites on macOS

- **Apple Silicon Macs (M1/M2/M3/M4)**: Install **VirtualBox 7.1+** (which adds native ARM64 VM support) and `qemu`:
  ```bash
  brew install --cask virtualbox
  brew install qemu
  ```
- **Intel Macs (`x86_64`)**:
  ```bash
  brew install --cask virtualbox
  brew install qemu
  ```

## Build the `.ova` Image

```bash
# Auto-detects Apple Silicon (arm64) vs Intel (x86_64)
./packaging/virtualbox/build-yoda-ova.sh

# Or target an architecture explicitly
./packaging/virtualbox/build-yoda-ova.sh --arch arm64
./packaging/virtualbox/build-yoda-ova.sh --arch x86_64
```

Output is written to `dist/yoda-irods-ng-rocky9-<arch>.ova` with a matching `.sha256` checksum.

The first boot builds irods-ng from source and sets up Yoda, which takes 15 to 40 minutes
depending on the host. The build waits up to 60 minutes (`--timeout-min` to change) and stops
with the tail of the guest's provisioning log if provisioning fails. Use `--ref <branch|tag|sha>`
(and `--repo <url>`) to build another irods-ng revision than `main`.

## Importing & Using on macOS VirtualBox

1. Open VirtualBox → **File → Import Appliance…** → select `dist/yoda-irods-ng-rocky9-<arch>.ova` → **Start**.
2. NAT port forwarding is preconfigured on the VM:
   - **Yoda Portal**: `https://localhost:8443`
   - **DavRODS WebDAV**: `https://localhost:8446` (x86_64 only; the DavRODS image has no arm64 build)
   - **iRODS Wire Protocol (TLS)**: `localhost:1247` (`zone: tempZone`)
   - **`rods-ctrl` HTTP API**: `http://localhost:8080`
   - **SSH**: `ssh -p 2222 yoda@localhost` (password: `yoda`)

## What the provisioned appliance contains

`provision-rocky9.sh` installs everything a stock Yoda server has, with irods-ng in place of
iRODS, and sets it up the way the Yoda Ansible roles do:

- Yoda ruleset and portal (`v2.1.4`), configured with the stock `rules_uu.cfg` / `flask.cfg`.
- Yoda system data: privilege groups, `/tempZone/yoda` system collections, metadata schemas,
  terms, licenses, file formats, templates and the system AVUs.
- The Yoda demo users and groups (same names as the Yoda development VM):

  | User | Password | Role |
  |------|----------|------|
  | `rods` | `rods` (stored in `/etc/irods-ng/secrets/admin_password`) | rodsadmin |
  | `technicaladmin` | `test` | rodsadmin |
  | `functionaladminpriv` | `test` | manager of the privilege groups |
  | `functionaladmingroup`, `functionaladmincategory` | `test` | may create groups / categories |
  | `groupmanager` | `test` | manager of `research-initial` |
  | `researcher` | `test` | member of `research-initial`, `research-default-3`, `research-smoke-test`, ... |
  | `viewer` | `test` | reader of `research-initial` |
  | `datamanager` | `test` | data manager of category `test-automation` |
  | `projectmanager`, `dacmember` | `test` | users |

- `yoda-jobs.timer`: the Yoda cron jobs (copy to vault, embargo lifting, publication processing,
  revisions) every minute.

Passwords can be changed with `YODA_ADMIN_PASSWORD` (first run only) and `YODA_DEMO_PASSWORD`.
No secret is passed through environment variables to the services: they live in `0600` files in
`/etc/irods-ng/secrets` and are handed to the services with systemd `LoadCredential=`.

At the end, provisioning runs `yoda-smoke-test.py`, which goes through the Yoda workflows in the
portal: group management, folders and uploads, metadata, lock/submit/reject/accept, securing to
the vault, the vault pages, submit for publication and cancel, copy back to research, revisions,
search, statistics, and a WebDAV download through DavRODS. It leaves a folder and a vault package
in `research-smoke-test`. Set `YODA_SKIP_SMOKE_TEST=1` to skip it.

Not covered yet: approving a publication needs a DataCite (mock) endpoint and a public landing
page host, which the appliance does not have.

## If provisioning was interrupted

If the VM is shut down before provisioning finished (for example an OVA exported by an older
version of `build-yoda-ova.sh`, which could export before the Yoda setup was done), the unit
`irods-ng-provision.service` finishes it on the next boot. Check with:

```bash
ls /var/lib/irods-ng/provisioned            # present when provisioning completed
sudo tail -n 30 /var/log/irods-ng-provision.log
cat /opt/irods-ng/BUILD_COMMIT              # irods-ng commit the appliance was built from
```

## Re-running provisioning

The script is idempotent and safe to run on an existing installation:

```bash
sudo /usr/local/sbin/provision-rocky9.sh
# or another irods-ng revision:
sudo IRODS_NG_REF=my-branch /usr/local/sbin/provision-rocky9.sh
```

It keeps the database, secrets, keys and certificates, updates the irods-ng, ruleset and portal
checkouts, only rebuilds irods-ng when its Rust sources changed (`FORCE_REBUILD=1` to force),
and converges users, groups, ACLs and Yoda system data. Progress is logged to
`/var/log/irods-ng-provision.log`; `/var/lib/irods-ng/provisioned` marks a successful run and
`/var/lib/irods-ng/provision-failed` a failed one.

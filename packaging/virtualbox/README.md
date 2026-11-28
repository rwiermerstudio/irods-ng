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

## Importing & Using on macOS VirtualBox

1. Open VirtualBox → **File → Import Appliance…** → select `dist/yoda-irods-ng-rocky9-<arch>.ova` → **Start**.
2. NAT port forwarding is preconfigured on the VM:
   - **Yoda Portal**: `https://localhost:8443`
   - **DavRODS WebDAV**: `https://localhost:8446`
   - **iRODS Wire Protocol (TLS)**: `localhost:1247` (`zone: tempZone`)
   - **`rods-ctrl` HTTP API**: `http://localhost:8080`
   - **SSH**: `ssh -p 2222 yoda@localhost` (password: `yoda`)
3. Default dev accounts: `rods` / `rods` (admin) and `researcher` / `test`.

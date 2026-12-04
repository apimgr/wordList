# Installation

## Docker Compose

The checked-in Compose definition is `docker/docker-compose.yml`. It configures the `ghcr.io/apimgr/wordlist:latest` image, publishes the service port, mounts persistent configuration and data directories, and checks `/api/v1/server/healthz`.

Review the published port and volume locations before deployment. The included mapping binds to `172.17.0.1:64580`; adjust it for the host network where the service will run.

The image listens on port `80` by default. For a standalone container, map a host port to container port `80` and persist `/config` and `/data`:

```sh
docker run -d --name "wordList-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')" \
  -p 127.0.0.1:64580:80 \
  -v wordlist-config:/config \
  -v wordlist-data:/data \
  ghcr.io/apimgr/wordlist:latest
```

## Build from source

Go is used only inside `casjaysdev/go:latest` through the Makefile:

```sh
make build
```

This builds debug binaries for the host and configured platform matrix in `$PROJECT_TMP_DIR/go/bin/`, including `wordList` and `wordList-cli`. Production binaries, a source archive, and checksums are created in `$PROJECT_TMP_DIR/go/release/` with `make release`. Both targets use the Go toolchain container. To build and load a host-platform Docker image locally and verify its Tor health, run `make docker`.

## Release binaries

Download the matching `wordList-{os}-{arch}` and `wordList-cli-{os}-{arch}` artifacts from the [GitHub Releases page](https://github.com/apimgr/wordList/releases). Windows artifacts use the `.exe` suffix. Verify the release checksums before installation and place the binaries in a directory on `PATH`.

## Running the server

Start `wordList` directly. On first start it creates `server.yml` in its platform-specific configuration directory. The default listen address is `[::]` with a random port from `64000` through `64999`; application containers default to port `80`. Set `PORT`, `CONFIG_DIR`, and `DATA_DIR` as needed.

The image entrypoint supplies defaults for `TZ` (`America/New_York`), `CONFIG_DIR` (`/config/wordList`), `DATA_DIR` (`/data/wordList`), `LISTEN` (`[::]`), and `PORT` (`80`). Values already supplied by the container environment take precedence. It then replaces the entrypoint shell with the server process and passes any additional arguments through. Mount `/config` and `/data` to persist configuration, secrets, application data, and backups.

## System service

The server can install a service for the detected system manager (systemd, OpenRC, runit, s6, SysVinit, launchd, Windows Service, or BSD rc.d). With administrator privileges it installs a system service; otherwise it installs a user service where the platform supports one (systemd user service or launchd agent). The service-install command prepares the corresponding directories and starts the service:

```sh
wordList --service --install
wordList --status
```

Use `--service start`, `stop`, `restart`, `reload`, or `disable` to manage it. A non-elevated Linux install uses systemd --user, macOS uses a LaunchAgent, and Windows uses a Task Scheduler logon task. Linux with OpenRC, runit, s6, or SysVinit and BSD have no per-user service manager; the command prints the `--daemon` and administrator options without failing. `--service --disable` stops the service and removes automatic-start registration while keeping its files. `--service --uninstall` prompts before deleting the service registration, configured data and configuration directories, cache, logs, backups, PID file, and any system service account created by the application; it keeps the binary so it can be removed separately. When an installed system service is targeted, the command checks for an interactive supported elevation method and asks before re-executing with administrator privileges. Windows UAC is used only with an interactive desktop; a localized desktop dialog requests consent when no console is attached. If Windows UAC fails in an interactive console, the command separately asks whether to use `runas` and then asks for the target account; Windows handles its own credential prompt. Without an available method, it prints an administrator guidance error. User-service actions run in the current account.

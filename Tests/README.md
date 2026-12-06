Run the regression suites on macOS with Xcode command line tools and Python 3:

```sh
python3 Tests/run_tests.py
```

The tests use synthetic keys, addresses, configs, processes, and Unix sockets. They do not change system DNS or connect a VPN. Build products are created in a temporary directory.

Some execution sandboxes block child process inspection or Unix socket creation. Run the suites in a normal terminal when those restrictions produce an Operation not permitted error.

The shell tests use an unmodified upstream Darwin wg-quick fixture. Its source URL, pinned commit, and SHA-256 are recorded in `Fixtures/wg-quick-source.json`. The file retains its upstream GPL-2.0 SPDX identifier and copyright notice. Update the fixture and metadata when changing the tools revision in `Scripts/wireguard-versions.env`.

## Server assistant

`server-setup` (in `run_tests.py`) checks the plan, the read-only probe of the server, the remote commands and the client configuration. It also fails when the app's copies of `compose.yaml` and `wtd-update.sh` differ from `Server/deploy`: regenerate them with `Scripts/generate_server_resources.sh`.

`test_server_scripts.py` (also in `run_tests.py`) runs `Server/deploy/wtctl` and `wtd-verify.sh` with a fake `docker`: arguments with extra lines are refused, a recovery kit being restored goes to `wtd` on stdin and is not staged on the server, and no image reaches `.env` without a valid signature. The signature check itself needs the registry and Sigstore, so it is not covered here.

The test server of the harnesses below must accept the image given to them: a `wtd-dev` image needs `/usr/local/libexec/wiretunnels/allow-dev-images`, a local build a line in `allowed-images` in the same directory (see `Server/README.md`, Signatures).

`ServerSetupRemoteHarness.swift` runs the assistant's remote steps against a real Linux machine over SSH. It uses its own key and known_hosts file and never touches `~/.ssh`. It is not part of `run_tests.py` because it needs Docker and a test server. The 2026-11-29 run used an Alpine container with sshd, sudo and the Docker client wired to Docker Desktop's socket, as `root` and as a user whose sudo asks for a password:

```sh
swiftc -parse-as-library WireTunnels/Models/ServerSetup.swift WireTunnels/Models/ServerSetupResources.swift \
  WireTunnels/Services/ServerSSH.swift Tests/ServerSetupRemoteHarness.swift -o /tmp/server-setup-harness
/tmp/server-setup-harness <key> <known_hosts> <port> <user> <wtd image> <endpoint seen by clients> [sudo password]
```

`ServerSSHKeyHarness.swift` checks how this Mac's key is added with the server password: an unknown key is refused, a wrong password gets a clear message, the right one adds the key once, and a key-only login works afterwards. The test machine must allow password logins for that user:

```sh
swiftc -parse-as-library WireTunnels/Models/ServerSetup.swift WireTunnels/Models/ServerSetupResources.swift \
  WireTunnels/Services/ServerSSH.swift Tests/ServerSSHKeyHarness.swift -o /tmp/ssh-key-harness
/tmp/ssh-key-harness <work dir> <known_hosts> <port> <user> <password>
```

`ServerDedicatedUserHarness.swift` creates the dedicated `wiretunnels` user over SSH the way the app does: an administrator logs in with a password, becomes root with `su` (a server without sudo: the app answers su's prompt on a terminal and installs sudo) or with `sudo`, runs the setup script, and then `wiretunnels` logs in with a key and may run only `wtctl`. The 2026-11-30 run used two Debian 12 containers with sshd (user `admin` / `admin-pw-123`, root / `root-pw-456`, the second with `admin` in the sudo group), published on 127.0.0.1:2299:

```sh
swiftc -parse-as-library WireTunnels/Models/ServerDedicatedUser.swift WireTunnels/Models/ServerSetup.swift WireTunnels/Models/ServerCard.swift \
  WireTunnels/Models/ServerSetupResources.swift WireTunnels/Services/ServerSSH.swift Tests/ServerDedicatedUserHarness.swift -o /tmp/dedicated-user-harness
ssh-keyscan -p 2299 127.0.0.1 > /tmp/kh; ssh-keygen -q -t ed25519 -N '' -f /tmp/wt-key
/tmp/dedicated-user-harness /tmp/kh /tmp/wt-key /tmp/wt-key.pub          # su
/tmp/dedicated-user-harness /tmp/kh /tmp/wt-key /tmp/wt-key.pub sudo     # sudo
```

The setup script itself was also run twice as root in clean `debian:12`, `ubuntu:24.04`, `almalinux:9` and `alpine:3.20` containers (all without sudo at first): user and key once, `wtctl` root-owned, `sudo -n wtctl` allowed and any other command refused, bad images, ports, counts, API methods and paths refused with exit 64.

## Developer control (test builds only)

`sh Scripts/dev/build_dev_app.sh` builds `build/dev/WireTunnels.app` with `-D WT_DEV_CONTROL`: the app then answers named test commands on a Unix socket of the logged-in user, only while `~/Library/Application Support/WireTunnels/dev-control.enabled` exists. `Scripts/dev/wtdev status` is the client (also over SSH). It drives the app's models, not its windows, so the interface still needs trying by hand. Before releasing, run `sh Scripts/check_release_build.sh <app>` on the app that goes into the DMG: it refuses a build that contains the control. Repeat a short check on that release build too.

# wtd — WireTunnels server

`wtd` is the self-hosted server behind [WireTunnels](https://github.com/FMDigitech/WireTunnels): it keeps the desired state of your WireGuard® networks (networks, peers, users) and applies it. It is meant to be installed and managed from the WireTunnels app, so nobody has to open a terminal; the commands below are for development and for people who prefer to run it by hand.

> **Status: stage T6 (early development).** Encrypted store, networks and peers, the WireGuard engine on Linux (`wireguard-go`), revocation, API tokens, per-network authorisation, access requests confirmed by fingerprint, and network access (Internet, LAN, peer to peer) enforced by nftables. Not yet: the macOS engine, DNS served by wtd, users, TLS on the API, key rotation. Not ready for production.

## Build and test
Requires Go 1.26 or newer. No CGO: the binary cross-compiles to Linux and macOS, amd64 and arm64.
```sh
go build -o wtd ./cmd/wtd
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o wtd-linux-arm64 ./cmd/wtd
```

## Run
```sh
cat > wtd.json <<'JSON'
{ "data_dir": "/var/lib/wtd" }
JSON
wtd init  -config wtd.json   # creates the encryption key, then the encrypted store
wtd serve -config wtd.json   # Linux: CAP_NET_ADMIN, /dev/net/tun and nft (nftables)
curl http://127.0.0.1:8640/v1/health
curl --unix-socket /var/lib/wtd/wtd.sock http://wtd/v1/networks
```
`wtd.json` never contains secrets and unknown fields are rejected:

| Field | Default | Meaning |
|-------|---------|---------|
| `data_dir` | (required) | Store directory. Must be mode `0700`, owned by the user running `wtd` |
| `key_file` | `<data_dir>/keys/store.key` | Store encryption key, 32 bytes, mode `0600` |
| `api_listen` | `127.0.0.1:8640` | Health endpoint only, without a token. Loopback addresses only |
| `network_api_port` | `8640` | Management API port on the server address of each network (e.g. `10.66.0.1:8640`); `-1` turns it off |
| `control_socket` | `<data_dir>/wtd.sock` | Local management socket, mode `0600`, no token (at most 100 characters) |
| `log_level` | `info` | `debug`, `info`, `warn` or `error` (JSON logs on stderr) |
| `integrity_check_interval` | `6h` | How often the full store integrity check runs (at least `1m`) |

## API
The management API (`/v1/networks`, `/v1/peers/{id}`, `/v1/access-requests/{id}`, `/v1/tokens`, `/v1/audit`, `/v1/whoami`) is served in two places with the same routes:

- **The local socket** `wtd.sock`, mode `0600`. Whoever can open it can already read the keys, so it acts as the server owner and needs no token. The app reaches it over SSH during setup and creates its first token there.
- **The network listeners**, one on the server address of each network, reachable only through the tunnel. A request is accepted only from the address of an **active peer of that network** and with `Authorization: Bearer wtd_…`. Tokens are never read from the URL, and after 10 failed attempts in a minute an address gets `429`.

**Access requests** (`/v1/networks/{id}/access-requests`, `/v1/access-requests/{id}/confirm`) add a device whose public key arrived through a channel that could have been tampered with. `wtd` never shows the key's fingerprint. The administrator types the one the requester reads from their own screen (12 Crockford base32 symbols such as `7KQ2-M9XD-3HNP`, see `internal/fingerprint`), and the peer exists only if it matches. Three wrong fingerprints reject the request, and requests expire after 72 hours. The confirmation says what the device gets: nothing more (the administrator's own device), a person's member token (`person_name`, `person_id`), or, with `"admin": true`, another administrator of that network. Only an owner may do the last one; the token is `admin` on that network only (never `owner`), works only from the new device, does not outlive the inviter's token, and ends when the device is revoked. `DELETE /v1/tokens/{id}` removes the rights and leaves the device connected.

Tokens are shown once, stored only as a SHA-256 hash, always expire (90 days by default, 365 at most) and can be revoked for good. A token is either `owner` (every network and the server itself) or limited to some networks with a role: `admin`, `operator` or `viewer`. A viewer reads lists, state and audit; an operator also adds, suspends and resumes devices; an admin also changes a device's access and sees persons and the network's non-owner tokens. **Only an owner** revokes devices, disables persons, creates tokens, invites or removes administrators and changes the network (access, endpoint, port). Nobody else suspends, resumes or changes an owner's device (`owner_device`: added by an owner for neither a person nor an administrator), or resumes a suspension an owner decided (`suspended_by_owner`). An administrator's devices (`managed_by`: its own Mac and those it added for no person) are not touched by other administrators or operators. Any token may revoke itself, and a person may revoke its own devices (not one an owner suspended). A network a token cannot see answers exactly like one that does not exist (`404`). There is no TLS yet: confidentiality and device authentication come from WireGuard.

Limits that go with these rules:

- A person has at most 10 devices on a network and adds at most 10 in 24 hours (each revocation keeps its address out of use for a while, so adding and revoking would otherwise use up the subnet).
- A new device of a person starts with every restriction any of its devices has, revoked ones included. An administrator can lift it on the new device with `PATCH /v1/peers/{id}`.
- While an owner's suspension is on one of a person's devices, only an owner can add a device to that person, and the person cannot revoke the suspended one.
- An operator or administrator may confirm a request for an existing person only if that person already has devices on the network. The member token issued then may revoke only its own device (`own_device_only`).
- A request still open when its token is revoked or expires changes nothing and gets `401`.
- Refused requests are audited once per distinct refusal and at most 20 per caller every 10 minutes; all of them reach the log. `GET /v1/audit` takes `limit` (at most 1000), `network_id`, `outcome` (`ok`, `refused`, `failed`) and `before=<id>` for the older page.

```sh
curl --unix-socket /var/lib/wtd/wtd.sock -X POST http://wtd/v1/tokens \
  -d '{"name":"My Mac","owner":true,"expires_in_days":90}'
curl -H "Authorization: Bearer wtd_…" http://10.66.0.1:8640/v1/whoami   # from a peer of the network
```

## Container image and updates
`Dockerfile` builds the release image (linux/amd64 and linux/arm64): `wtd` and nftables, nothing else. `deploy/compose.yaml` runs it with no capability but `NET_ADMIN`, a read-only root filesystem and `no-new-privileges`. On first start it creates the key and the store in the `wtd-data` volume.

```sh
cp deploy/compose.yaml deploy/env.example deploy/wtd-update.sh deploy/wtd-verify.sh /srv/wtd/ && cd /srv/wtd && mv env.example .env
sh wtd-verify.sh ghcr.io/fmdigitech/wtd:X.Y.Z    # checks the signature: put the line it prints in WTD_IMAGE
docker compose up -d
./wtd-update.sh ghcr.io/fmdigitech/wtd:X.Y.Z     # checks the signature too
```
`wtd-update.sh` writes a verified backup with the current image, starts the new one and waits for it to be healthy. If it is not, the script restores the backup and goes back to the old image, because the old binary refuses a store already migrated by the new one. It exits with 2 after a rollback and keeps the failed version's logs.

By hand, with `wtd` stopped: `wtd backup -config <file> [-name n] [-keep k]` and `wtd restore -config <file> -from <backup>`. A backup is encrypted with the store key, so it is useless without a copy of that key.

### Signatures
Images are published by `.github/workflows/wtd-image.yml` on tags `server/vX.Y.Z`, with an SBOM, provenance and a keyless cosign signature. The server checks it: `deploy/wtd-verify.sh` resolves an image to its digest, verifies the signature with cosign (run from its own image, pinned by digest) and prints `name@sha256:…`. The app, `wtctl` and `wtd-update.sh` write a new image to `.env` only through it; without a valid signature nothing changes. The server must reach the registry and Sigstore to install or update.

| Image | Accepted |
|-------|----------|
| `ghcr.io/fmdigitech/wtd` | Signed from `FMDigitech/WireTunnels` |
| `ghcr.io/fmdigitech/wtd-dev` | Signed from `FMDigitech/WireTunnels-dev`, only where root allowed test images |
| Anything else | Only if root listed it in `/usr/local/libexec/wiretunnels/allowed-images` (one extended regex per line): not verified |

**For wtd's developers**: allow `wtd-dev` on each test server, once:
```sh
sudo mkdir -p /usr/local/libexec/wiretunnels && sudo touch /usr/local/libexec/wiretunnels/allow-dev-images
```
If the package is private, `sudo docker login ghcr.io` on that server is enough, provided Docker keeps the credential in its `config.json` (no credential helper). Delete the file to refuse test images again; an image already installed keeps running.

The check proves who built an image, not that it is the newest: an older signed release is still accepted.

## Network access
A new network lets its peers reach only the server (ping and the network API). The network admin decides the rest, per network as defaults and per peer as overrides (`PATCH /v1/networks/{id}`, `PATCH /v1/peers/{id}`):

| Setting | Effect |
|---------|--------|
| `internet` | Peers go out to Internet through the server (NAT) |
| `lan`, `lan_prefixes` | Peers reach the networks behind the server, e.g. `192.168.1.0/24` |
| `lan_routed` | No NAT towards the LAN: the LAN sees the peers' addresses and needs a route back |
| `peer_to_peer` | Peers that both have it reach each other |

Other wtd networks are never reachable, and nothing from outside can open a connection to a peer. The rules live in an nftables table of their own (`inet wtd`), replaced atomically and removed when `wtd` stops; other tables are left alone. Without a working firewall no network starts. `GET /v1/peers/{id}/config` returns the client configuration that matches: everything through the tunnel with Internet access (IPv6 included, so it cannot leak), otherwise only the subnet and the LAN prefixes. In a container, IP forwarding needs `--sysctl net.ipv4.ip_forward=1` if Docker has not enabled it.

## How the data is protected
- **Encrypted store.** SQLite (WAL) encrypted at rest with Adiantum through [`ncruces/go-sqlite3`](https://github.com/ncruces/go-sqlite3). Every page carries a checksum that is encrypted together with the page, so a page altered without the key is refused when read. The full integrity check runs at startup and periodically; `/v1/health` reports `degraded` if it fails.
- **What it does not protect against:** `root`, or anyone who can act as the user running `wtd` (the key must be readable by the service for it to start without a login); and a page or a whole store rolled back to an older copy, which is not detectable. Encryption is deterministic, so whoever holds several copies of the store can see which pages changed.
- **Key handling.** The key is never accepted as an argument or environment variable and never written to logs. It is loaded only after checking that it is a regular file (not a symbolic link), mode `0600` or stricter, owned by the process user, in a directory nobody else can write, and exactly 32 bytes long. Inside the process it is passed to SQLite through a VFS of our own, never through a connection string.
- **Startup refusals.** `wtd` refuses to start with a missing or different key, a damaged store, store files or data directory readable by others, a store written by a newer version, or another `wtd` already running on the same data directory.
- **Keep a recovery kit.** Without the store key the store and its backups cannot be recovered, and without the networks' private keys (`keys/net-<id>.key`, outside the store) a restored server cannot bring its networks up. With `wtd` stopped, `wtd export-kit` prints the key, a verified backup and every network key; `wtd import-kit` reads that on stdin, checks all of it and only then replaces the data, keeping what it replaces under `backups/`. The output is secret and not encrypted: the WireTunnels app seals it with a passphrase.

The design and threat model are maintained in the WireTunnels development repository.

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions are accepted under the project licence with a Developer Certificate of Origin sign-off; there is no CLA.

## Licence
Copyright (C) the wtd authors (see [AUTHORS](AUTHORS)).

`wtd` is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE). The WireTunnels app and client libraries are licensed separately under Apache 2.0.

WireGuard is a registered trademark of Jason A. Donenfeld. WireTunnels is not affiliated with the WireGuard project.

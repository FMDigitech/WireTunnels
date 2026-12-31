# WireTunnels

<p align="center">
  <img src="./assets/banner.png" alt="WireTunnels" />
</p>

<h3 align="center">
  Your WireGuard tunnels, your network and your own VPN server, in one native Mac app.
</h3>

<p align="center">
  Connect and monitor several tunnels, see what is happening on your network, and set up a private WireGuard server on your own machine without touching the terminal.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-14%2B-blue" alt="macOS 14+" />
  <img src="https://img.shields.io/badge/Swift-5-orange" alt="Swift 5" />
  <img src="https://img.shields.io/badge/License-Apache%202.0-purple" alt="Apache 2.0 License" />
  <img src="https://img.shields.io/github/v/release/FMDigitech/WireTunnels?label=Release" alt="Latest Release" />
  <img src="https://img.shields.io/github/stars/FMDigitech/WireTunnels?style=flat" alt="GitHub stars" />
</p>

<p align="center">
  <a href="https://fmdigitech.com">Website</a> ·
  <a href="https://fmdigitech.com/en/wiretunnels/guides">Guides</a> ·
  <a href="#download">Download</a> ·
  <a href="#whats-new-in-120">What's new</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#your-own-server">Your own server</a> ·
  <a href="#features">Features</a> ·
  <a href="#security--privacy">Security & Privacy</a> ·
  <a href="#help-wiretunnels-grow">Help it grow</a>
</p>

---

## What WireTunnels does

WireGuard is fast, small and reliable. On macOS, though, living with several tunnels, with the network around them and with a server of your own quickly turns into terminal commands and config files.

WireTunnels puts all of it in a menu bar app and a dashboard:

* **Tunnels.** Import or create WireGuard (and AmneziaWG) tunnels and run several at once, with live speed, handshake, traffic and link quality. Multi-hop chains, a kill switch, split DNS, split-tunnel exclusions, automatic recovery after sleep, and Shortcuts/Siri.
* **Your network.** See which network you are on, which ports and processes are open, which containers are running, why the network is not working, and whether you are protected.
* **Your own server.** Install a WireGuard server on a Linux machine you own, from the app, over SSH. Add your devices with a link or a QR code.

No account, no analytics, no cloud service in the middle.

<p align="center">
  <a href="https://fmdigitech.com/en/wiretunnels/guides"><strong>Read the WireTunnels guides →</strong></a>
  &nbsp;·&nbsp;
  <a href="https://fmdigitech.com"><strong>fmdigitech.com</strong></a>
</p>

---

## Download

<p align="center">
  <a href="https://github.com/FMDigitech/WireTunnels/releases/latest">
    <img src="https://img.shields.io/badge/Download-WireTunnels%20for%20macOS-7C3AED?style=for-the-badge&logo=apple&logoColor=white" alt="Download WireTunnels for macOS" />
  </a>
</p>

WireTunnels is a signed and notarized `.dmg` for macOS 14 (Sonoma) or later, on Apple silicon and Intel. It updates itself through Sparkle.

```text
1. Download the latest release (.dmg)
2. Open the disk image and drag WireTunnels.app to Applications
3. Open WireTunnels and approve the privileged helper when prompted
4. Import or create your tunnels, or set up your own server
5. Connect from the menu bar
```

---

## What's new in 1.2.3

* **Tunnels keep their priority on a busy Mac.** macOS could slow down the helper and the tunnels it runs; they now get the same priority as an app. Reported by [@kuniakil](https://github.com/kuniakil) (#51).
* **Disconnect no longer waits behind repeated checks**, and it works while a tunnel is reconnecting (#51).

## What's new in 1.2.2

* **Only These Apps survives sleep.** The chosen apps keep working when the tunnel comes back on another interface. Reported by [@ziyamamedov](https://github.com/ziyamamedov) (#52).
* **Less background work and clean DNS.** A tunnel with DNS in its config no longer keeps the Mac busy, and its DNS is removed when you disconnect. Reported by [@kuniakil](https://github.com/kuniakil) (#51).
* **Tunnels that stop answering reconnect by themselves.** On by default; Settings › Monitoring turns it off.
* **No more false "Connected".** If the tunnel status cannot be read for about a minute, the app says "Status unavailable" and notifies you. Disconnect works even then. Reported by [@kuniakil](https://github.com/kuniakil) (#51).
* **Inventory without the block.** Inventory AllowedIPs can add routes only, and leave those addresses reachable outside the VPN. The block stays on by default. Contributed by [@chocholom](https://github.com/chocholom) (#53).

## What's new in 1.2.1

* **Split tunnel by app.** Pick the apps that use a tunnel; every other app keeps your regular connection. Commands run inside a chosen app are included. Requested by [@rumym](https://github.com/rumym) (#5).
* **Monitoring host per tunnel.** Each tunnel can be measured against its own host, and a tunnel that cannot be measured says so instead of reading Poor.
* **Notch view.** No more black tab on screens without a notch, and nearby menu bar icons stay clickable.

Thanks to [@calocen](https://github.com/calocen) for the reports behind the monitoring and notch changes.

## What's new in 1.2.0

**Your own server**
* **Server assistant.** Installs a WireGuard server (`wtd`) on your Linux machine over SSH, step by step, and connects this Mac to it. You choose what your devices can reach: only the server, your home network behind it, the internet through it, and each other.
* **People and devices.** Invite someone with a link, add a phone with a QR code, add another Mac, and revoke a device. Co-administrators can help, and ordinary users see only their own devices.
* **Recovery kit.** Move the network to a new server from one file; your devices come back by themselves.
* **Run it on this Mac.** With Docker Desktop, a server can also run on the Mac you are using.
* **Signed images only.** The server installs only `wtd` images signed by the project and verified before they run.

**Your network**
* **Ports & Containers.** What listens on this Mac, with process, path and whether it is open to the network. Quit your own processes; see and control Docker containers.
* **This Network.** Wi-Fi or Ethernet, address, router, DNS, your tunnels and other VPNs, in the menu bar and in a screen of its own, with a local history of drops and changes.
* **Network Doctor.** *Why is the network not working?* and *Am I protected?*, read from this Mac without sending anything.
* **My Machines.** Hosts from `~/.ssh/config` with their status, Terminal, SSH forwards and Wake-on-LAN; devices on your local network.

**Tunnels you can rely on**
* **Reconnect** in one click, multi-hop chains in the menu bar, and optional automatic recovery of a tunnel that stops answering.
* A tunnel that drops by itself now tells you.
* Fixes for routes lost on reconnect, the kill switch shared between macOS users, and tunnels overlapping in the helper.

**Profiles and DNS**
* A profile can turn the firewall on, and there is a ready-made *Public Wi-Fi Mode*. An encrypted DNS (DoH/DoT) profile can be written for System Settings.

**Help us improve it**
* **Report a problem** and **Suggest an idea** from the menu bar and Settings. They open a GitHub issue already filled in with your app and macOS version, and nothing else.

See [CHANGELOG.md](./CHANGELOG.md) for the full technical detail.

---

## Screenshots

<p align="center">
  <img src="./assets/1.2/dashboard.png" width="850" alt="WireTunnels dashboard" />
</p>

<table>
  <tr>
    <td align="center" width="50%">
      <img src="./assets/1.2/menubar.png" alt="Menu bar" /><br />
      <sub>Menu bar: tunnels, chains and this network</sub>
    </td>
    <td align="center" width="50%">
      <img src="./assets/1.2/server.png" alt="Server" /><br />
      <sub>Your own server</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="./assets/1.2/this-network.png" alt="This Network" /><br />
      <sub>This Network</sub>
    </td>
    <td align="center" width="50%">
      <img src="./assets/1.2/ports.png" alt="Ports and Containers" /><br />
      <sub>Ports & Containers</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="./assets/1.2/network-doctor.png" alt="Network Doctor" /><br />
      <sub>Network Doctor</sub>
    </td>
    <td align="center" width="50%">
      <img src="./assets/1.2/multi-hop.png" alt="Multi-hop" /><br />
      <sub>Multi-hop</sub>
    </td>
  </tr>
</table>

---

## Your own server

WireTunnels can install and manage a private WireGuard network on a machine you control: a VPS, a home server or a Mac with Docker Desktop. The server software is **`wtd`**, open source under AGPL-3.0, with its source in the `Server/` folder of this repository.

1. Open **Server** in the sidebar and enter the address of your Linux machine.
2. The app connects with your SSH keys, asks you to confirm the server's fingerprint, and checks the machine read-only (system, sudo, Docker, `/dev/net/tun`, ports, firewall).
3. You choose what your devices can reach. The app shows every step and the compose file before it installs anything.
4. It installs `wtd` with Docker Compose, creates the network, adds this Mac as the first device and connects.

Afterwards the server card shows its status, logs and diagnosis, and lets you change the port or address, restart, update, add people and devices, and make a recovery kit. Only images signed by the WireTunnels project are installed.

---

## Features

### Native macOS experience
Menu bar controller, dashboard, notifications, optional Dock icon hiding, start in background and an optional Notch view.

### Multi-tunnel control
Connect and disconnect tunnels one by one, all at once or only your favorites. WireGuard and AmneziaWG engines, chosen automatically or by you.

### Built-in configuration workflow
Import `.conf` files, or create tunnels with the basic editor, the advanced editor or templates. The editor points out problems line by line.

### Live visibility
Status, latest handshake, endpoint, interface, DNS, Allowed IPs, traffic and speed in real time. Optional link quality monitoring (Good / Fair / Poor, latency, packet loss) is off by default.

### Multi-hop chains
Route one tunnel through another so that the exit server sees the hop's address, not yours. Chains are connected as a unit, from the dashboard or the menu bar, and survive sleep.

### Kill switch, split DNS and split tunnel
A per-tunnel kill switch on the macOS packet filter, per-domain split DNS, runtime exclusions for ranges that should bypass a tunnel, and split tunnel by app (only the apps you choose use the tunnel; `ping` cannot be routed per app).

### Network Profiles
Per Wi-Fi network or Ethernet subnet: DNS, proxy, firewall, connect or disconnect tunnels, run a Shortcut. Your own settings are restored when the profile ends.

### Automatic recovery and On-Demand
Tunnels recover after sleep, DHCP changes and DDNS changes. On-Demand rules connect or disconnect by Wi-Fi name or Ethernet.

### Developer tools
SSH port forwards (local, remote, SOCKS5) that reconnect by themselves, and Wake-on-LAN.

### Shortcuts, Siri and Raycast
Connect, disconnect and query tunnels from Shortcuts, Siri or Raycast.

### Shared tunnels
Administrators can share a tunnel with the other macOS users of the Mac without revealing its private key.

### Secure, verified runtime
The privileged helper installs the WireGuard tools only from the signed app bundle, checks each tool before every run, validates the calling app, and replaces anything that fails.

---

## Security & Privacy

* Tunnel configurations and keys stay on your Mac. WireTunnels needs no account and collects no analytics.
* The app sends nothing to the project. The GitHub buttons (*Report a problem*, *Suggest an idea*, *Star on GitHub*) only open a page in your browser; a report contains your app version, macOS version and Mac type, and you read it before you send it.
* Privileged operations go through a helper that checks the caller's signature, sanitizes input and keeps shared tunnels root-only.
* Private keys are redacted from anything the helper returns.
* Server images are installed only if their signature is valid, and the server's access token leaves your Mac only through that server's own tunnel.
* Network diagnostics read your Mac's state locally. The few checks that touch the network (a router ping, Apple's test page, a public-IP address you enter) run only when you ask.

Always review configuration files from third parties before you connect.

---

## Installation

**Requirements:** macOS 14 (Sonoma) or later. The server assistant needs a Linux machine you can reach over SSH, or Docker Desktop for a server on this Mac.

1. Download the latest `.dmg` from the [Releases page](https://github.com/FMDigitech/WireTunnels/releases/latest).
2. Drag `WireTunnels.app` into `Applications` and open it from there.
3. Approve the privileged helper when prompted. It installs the WireGuard tools bundled with the signed app; nothing is downloaded.
4. Import or create your tunnels, or open **Server** to build your own.

Installed copies update through the in-app updater (Settings → Updates).

**Need help?** Step-by-step guides, including setting up your own server, connection problems and the recovery kit, are on [fmdigitech.com/en/wiretunnels/guides](https://fmdigitech.com/en/wiretunnels/guides). More about the project and the team is at [fmdigitech.com](https://fmdigitech.com).

---

## Help WireTunnels grow

WireTunnels is built by a small team and it grows through the people who use it.

* ⭐ **Star the project.** It is the simplest way to help other people find it. [Star it on GitHub](https://github.com/FMDigitech/WireTunnels) or use *Star on GitHub* in Settings → About.
* 🐞 **Report a problem.** In the app: menu bar → *Report a Problem*, or Settings → About. The issue opens already filled in. Or [open one here](https://github.com/FMDigitech/WireTunnels/issues/new).
* 💡 **Suggest an idea.** Settings → About → *Suggest an idea*, or start a [discussion](https://github.com/FMDigitech/WireTunnels/discussions).
* 🔧 **Send a pull request.** Fixes, translations and documentation are welcome. For the server (`wtd`), read `Server/CONTRIBUTING.md` first: contributions are AGPL-3.0 with a Developer Certificate of Origin sign-off.
* 📣 **Tell a friend** who juggles VPNs, home servers or several Macs, and point them to [fmdigitech.com](https://fmdigitech.com) and the [guides](https://fmdigitech.com/en/wiretunnels/guides).

For anything private, write to `f.tontaro@fmdigitech.com`.

---

## License

The WireTunnels app is licensed under the Apache License 2.0. The server, `wtd`, is licensed under the GNU AGPL-3.0-or-later.

---

## Disclaimer

WireTunnels is an independent project. WireGuard is a registered trademark of Jason A. Donenfeld.

---

<p align="center">
  <sub>Built with care by</sub>
</p>

<p align="center">
  <a href="https://fmdigitech.com">
    <img src="./assets/fm_logo.png" width="180" alt="FMDigitech" />
  </a>
</p>

<p align="center">
  <a href="https://fmdigitech.com"><strong>FMDigitech</strong></a>
</p>

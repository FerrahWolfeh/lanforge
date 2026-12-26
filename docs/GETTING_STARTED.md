# Getting Started

This guide takes you from a fresh Linux machine to a working Lanforge installation, whether you are replacing your home router or only trying DNS and ad blocking on an existing network.

## Before you start

**What Lanforge manages — and what the OS manages:**
- Your operating system's network manager (NetworkManager, `systemd-networkd`, `ifupdown`, etc.) brings up the physical interfaces, creates any VLAN interfaces, and sets the LAN port's IPv4 address and IPv6 ULA. See [NETWORK_MANAGERS.md](NETWORK_MANAGERS.md) for copy-paste examples.
- Lanforge handles PPPoE, DHCPv4/v6, Router Advertisements (RA), optional DHCPv6-PD (`[ipv6_pd]`), DNS and ad blocking, the nftables firewall, SQM, and device discovery.

**Safe to run remotely:**
- Without `/etc/lanforge/lanforge.toml`, `lanforged` does not touch the network — it only waits for setup.
- Nothing on your network changes until you confirm **Apply** at the end of `sudo lanforge setup`.
- If you run `sudo lanforge setup` over SSH, it detects your current SSH session and keeps that port open in the firewall (marked `keep_on_stop`, so it also stays reachable while Lanforge is stopped).

---

## Step 1 — Install Lanforge

### Fedora (RPM, recommended)

Download the `.rpm` matching your Fedora release from the [GitHub Releases](https://github.com/FerrahWolfeh/lanforge/releases) page, then install it:

```bash
sudo dnf install ./lanforge-*.rpm
```

The RPM embeds the WebUI, pulls in `nftables`, installs the systemd unit and SELinux policy, and does **not** create `/etc/lanforge/lanforge.toml`.

### Debian, Ubuntu, Arch, or other Linux (from source)

Install `nftables` through your distribution's package manager (plus a recent stable Rust toolchain and Node.js with `pnpm` if you want the embedded WebUI), then build and install:

```bash
# Install WebUI dependencies once per clone (omit if building API-only)
pnpm --prefix web install

# Build daemon + CLI with embedded WebUI
cargo build --release --features lanforge/webui

# Or API-only (default)
# cargo build --release

sudo ./deploy/install.sh
```

See [deploy/README.md](../deploy/README.md) for the directory layout, systemd integration, and remote deploys.

---

## Step 2 — Choose your path and run `sudo lanforge setup`

Run the interactive setup wizard as root on the machine itself:

```bash
sudo lanforge setup
```

The first screen asks which parts of Lanforge to run on this machine:
- **Share the internet**
- **Firewall**
- **Give out addresses** (DHCPv4, DHCPv6, and IPv6 RA)
- **DNS**
- **Block ads and trackers** (uses DNS)

### Path A: Full home router (2 ports: WAN + LAN)

1. Keep all five parts selected and press Enter.
2. Choose the LAN port and how the internet arrives:
   - **PPPoE** (enter your ISP username and password; stored in `secrets.toml` with mode `0600`), or
   - **Managed by the OS** (select the WAN interface).
3. **System checks:** `lanforge setup` inspects the machine before changing anything — for example `systemd-resolved` holding port 53, `firewalld`, IP forwarding, an address on the LAN port, or NetworkManager asking for DHCP on the WAN port. For anything missing or in the way, it prints the exact commands to run on this machine. It never modifies OS network configs on its own.
4. Set the password for the `admin` user of the web panel (skipped if users already exist).
5. Confirm **Apply**. Setup enables and starts `lanforge`, checks each selected part for real, tries IPv6 prefix delegation automatically (turning `[ipv6_pd]` off if the ISP offers none), and prints the WebUI address when done.

### Path B: DNS + Adblock only (1 port, Pi-hole style)

A low-risk way to try Lanforge on your current network without replacing your existing router:

1. On the first screen of `sudo lanforge setup`, select only **DNS** and **Block ads and trackers**.
2. Choose the LAN interface connected to your network.
3. Follow any system checks shown (most commonly freeing port 53 if `systemd-resolved` holds it).
4. Set the `admin` password and confirm **Apply**.
5. Point a test device — or your existing router's DHCP DNS setting — at this machine's IP address.

### Non-interactive setup (optional)

For automated installs, you can feed a JSON file to `setup apply`:

```bash
sudo lanforge setup apply setup.json
```

See [`setup` in CLI.md](CLI.md#setup) for the JSON format. Unlike the interactive wizard, `setup apply` applies right away without waiting to probe IPv6 from the ISP.

---

## Step 3 — Verify everything works

Connect a client to the LAN (Path A) or send a DNS query from a client (Path B), then check from the shell (without `sudo` once you are in the `lanforge` group, see below):

```bash
sudo lanforge status
sudo lanforge devices --online
sudo lanforge dns status
```

On a full router with IPv6 enabled, also check the delegated prefix:

```bash
sudo lanforge ipv6
```

---

## First 5 minutes after setup

1. **Open the WebUI** at `http://<router-lan-ip>:8088/` and sign in as `admin`. For remote access, use a VPN or Tailscale — **never expose port 8088 to the WAN**.
2. **Use the CLI without `sudo` (optional):**
   ```bash
   sudo usermod -aG lanforge "$USER"
   ```
   Log out and back in for the group change to take effect. Note that members of the `lanforge` group have full administrator access over the local control socket (like the `docker` group).
3. **Useful next settings in the WebUI:**
   - Static host reservations and local DNS names.
   - Adblock lists, per-device groups, and bypass rules.
   - SQM (`CAKE` / `fq_codel`) on the WAN interface to reduce bufferbloat.
   - An encrypted backup from the System page (keep a copy off the router).

---

## Changing settings, re-running setup, or rolling back

- **Normal edits:** change settings in the WebUI, or edit `/etc/lanforge/lanforge.toml` (reference: [contrib/lanforge.toml](../contrib/lanforge.toml)) and apply without restarting:
  ```bash
  lanforge reload
  ```
- **Re-run setup from scratch:** move `/etc/lanforge/lanforge.toml` away, restart the daemon, and run setup again. Until setup finishes, Lanforge runs no network service: the home has no DHCP, DNS or PPPoE from it. Existing users in `state.redb` are preserved, so setup skips creating a new admin password:
  ```bash
  sudo mv /etc/lanforge/lanforge.toml /etc/lanforge/lanforge.toml.old
  sudo systemctl restart lanforge
  sudo lanforge setup
  ```
- **Stop Lanforge:**
  ```bash
  sudo systemctl stop lanforge
  ```
  This ends what it runs (DHCP, DNS, PPPoE) and, with the firewall on, closes the WAN. Any WAN port marked `keep_on_stop` (such as the SSH port kept open by `lanforge setup`) remains reachable while Lanforge is stopped.

For more on CLI commands and the WebUI, see [CLI.md](CLI.md) and [WEBUI.md](WEBUI.md).

# Lanforge next to the OS network manager

The network manager of the host (NetworkManager, systemd-networkd, ...) brings the ports up and gives the LAN port its
IPv4 address and ULA. Lanforge does the rest: PPPoE and the `ppp0` link, DHCP, RA, DNS, firewall. The one address it
can put on the LAN port is the GUA of an IPv6 prefix it obtained itself, with `[ipv6_pd] enabled = true`.

## Who asks the ISP for the prefix

Exactly one DHCPv6-PD client may run on the WAN:

| | `[ipv6_pd]` | Network manager |
|---|---|---|
| **Lanforge** | `enabled = true` | Any. Its own DHCPv6 client off on the WAN |
| **The OS** | `enabled = false` (default without `lanforge setup`) | One that can run it on `ppp0`, e.g. systemd-networkd |

With lanforge's client:

- the first /64 of the prefix goes to the LAN port as a GUA, and an `unreachable` route covers the rest;
- both carry routing protocol 76 (`proto 0x4c` in `ip -6 addr` and `ip -6 route`). Nothing else is changed, and they
  are put back when the network manager removes them;
- a daemon restart keeps the prefix without asking the ISP again, and a lost WAN keeps it until it expires;
- turning the option off and running `lanforge reload` releases the prefix; turned off while the daemon is down, the next
  start releases it.

## NetworkManager

`enp1s0` is the WAN port, `enp2s0` the LAN port:

```bash
nmcli con add con-name wan type ethernet ifname enp1s0 ipv4.method disabled ipv6.method disabled
nmcli con add con-name lan type ethernet ifname enp2s0 \
    ipv4.method manual ipv4.addresses 192.168.1.1/24 ipv4.never-default yes \
    ipv6.method manual ipv6.addresses fd12:3456:789a::1/64 ipv6.never-default yes
```

- The WAN port needs a profile: without one NetworkManager keeps trying DHCP on it, and the boot waits a minute for
  `NetworkManager-wait-online`.
- PPPoE over a VLAN (`wan_iface = "enp1s0.10"`): lanforge uses the VLAN port, it does not create it:
  `nmcli con add con-name wan-vlan type vlan ifname enp1s0.10 dev enp1s0 id 10 ipv4.method disabled ipv6.method disabled`
- `ppp0` needs no rule: it shows as `disconnected` and is left alone.
- Without PPPoE, when NetworkManager itself brings up the internet port: it may also be the DHCPv6 client there, and
  then lanforge's never hears the ISP. To leave IPv6 on that port to the kernel and lanforge:

  ```bash
  nmcli con mod <wan profile> ipv6.method ignore
  echo 'net.ipv6.conf.enp1s0.accept_ra=2' > /etc/sysctl.d/90-lanforge-wan.conf   # the default route
  reboot   # NetworkManager keeps the value it finds when it starts
  ```

  Then set `[ipv6_pd] enabled = true` and run `lanforge reload`.
- The default routes of lanforge's PPPoE session have metric 50, so they win over another port's (NetworkManager gives
  the first Ethernet port 100), which stays as this machine's way out when the session is down. Do not give another
  default route metric 50: the session's would replace it.

## systemd-networkd

```ini
# 10-wan.network
[Match]
Name=enp1s0
[Link]
RequiredForOnline=no
[Network]
LinkLocalAddressing=no
IPv6AcceptRA=no
ConfigureWithoutCarrier=yes

# 30-lan.network
[Match]
Name=enp2s0
[Network]
Address=192.168.1.1/24
Address=fd12:3456:789a::1/64
IPv6AcceptRA=no
```

For PPPoE over a VLAN, add `VLAN=enp1s0.10` to `[Network]` in `10-wan.network` and create the port:

```ini
# 10-wan-vlan.netdev
[NetDev]
Name=enp1s0.10
Kind=vlan
[VLAN]
Id=10

# 11-wan-vlan.network
[Match]
Name=enp1s0.10
[Link]
RequiredForOnline=no
[Network]
LinkLocalAddressing=no
IPv6AcceptRA=no
```

`ppp0` needs no `.network` file: lanforge configures it and the kernel takes its IPv6 address from the ISP's Router
Advertisements.

### Moving the prefix from networkd to lanforge

1. Remove the file for `ppp0` and `DHCPv6PrefixDelegation=yes` from the LAN's, then `networkctl reload`.
2. Set `[ipv6_pd] enabled = true` and restart the daemon (`systemctl restart lanforge`; the PPPoE session stays up).
   A reload is not enough here: networkd turned Router Advertisements off on `ppp0`, and the start turns them on.
3. If the ISP delegates only once per PPPoE session, no prefix arrives until a reconnect:
   `lanforge service restart pppoe`.

The LAN gets a new prefix once. The GUA networkd had put on the LAN port can stay until it expires; remove it with
`ip -6 addr del`.

# Every device uses Pi-hole

Pi-hole filters and logs only the devices that ask it. A phone with its own DNS server, or a browser with encrypted DNS, goes around it. This page closes the usual ways. Addresses here are examples: `<pihole-ip>` is the DNS VM.

## Check it

On a laptop in the home network, without a VPN:

```bash
tools/dns_bypass_check.sh                 # or: tools/dns_bypass_check.sh <pihole-ip>
```

| Check | Fails when | Closed by |
|---|---|---|
| D1 | the computer asks another DNS server | the router hands out `<pihole-ip>` |
| D2 | Firefox may switch to encrypted DNS | Pi-hole, `dns.specialDomains.mozillaCanary` (on by default) |
| D3 | iPhones and Macs may use iCloud Private Relay | Pi-hole, `dns.specialDomains.iCloudPrivateRelay` (on by default); an allow entry for `mask.icloud.com` in Pi-hole undoes it |
| D4 | names of encrypted DNS services are answered | the blocklist below |
| D5–D7 | known DNS servers outside are reachable | the router |

## Pi-hole

`config/pihole/adlists.txt` has HaGeZi's list of encrypted DNS services.

| List | Names | Licence | Why, why not |
|---|---|---|---|
| [HaGeZi, encrypted DNS only](https://github.com/hagezi/dns-blocklists) | 3,561 | GPL-3.0 | **used**: several updates a day, no VPN services |
| [HaGeZi, DoH, VPN, Tor, proxy](https://github.com/hagezi/dns-blocklists) | 15,427 | GPL-3.0 | also blocks VPN services and Tailscale |
| [dibdot, DoH](https://github.com/dibdot/DoH-IP-blocklists) | 1,990 | GPL-3.0 | smaller |

Counted in January 2027. Pi-hole downloads the list; it is not part of this repository. If something stops working, look for the name in the query log and allow it in Pi-hole.

## Router

Change one thing at a time and run the check after each.

1. **Hand out only Pi-hole.** In the DHCP settings, enter `<pihole-ip>` as the DNS server and leave the second one empty. A second server is not a reserve: devices use both.
2. **IPv6.** If the router offers IPv6, devices may get a DNS server over it. Hand out no IPv6 DNS server, or switch IPv6 off.
3. **Block DNS to the outside.** A router with a firewall for outgoing traffic: allow port 53 only from `<pihole-ip>`, block port 53 and 853 (TCP and UDP) for everyone else.
4. **Reconnect the devices**, so that they ask for new settings.

### TP-Link Archer AX1800

Its [manual](https://www.tp-link.com/us/user-guides/archer-ax20&ax1800_v1/chapter-10-network-security) describes *Access Control* as a list of devices that may join the network. It has no rule for a port, so step 3 is not possible. Steps 1 and 2 are: *Advanced > Network > DHCP Server* and *Advanced > IPv6*.

For the well-known servers there is a way around. A static route sends their addresses to an address in the home network that no device uses, and the packets end there:

- *Advanced > Network > Routing*, one entry each for `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9` and `149.112.112.112`
- Subnet mask `255.255.255.255`, gateway: a free address outside the DHCP range, interface LAN/WLAN

This has not been tried on this router: whether it accepts such a gateway shows in D5–D7. Before you start, make sure nothing at home needs these servers, for example as the DNS server of the router itself or of a machine with a fixed address. **Way back:** delete the entries.

## What stays open

- **A VPN app** carries its own DNS. Pi-hole sees only the name of the VPN server.
- **Other DNS servers.** Without a firewall rule only the listed ones are closed.
- **An app with a built-in address** for encrypted DNS on port 443: it looks like any other website.
- **The router itself** answers DNS for devices that ask it.
- **Mobile data.** A phone outside the Wi-Fi does not use Pi-hole.

To close more, use a router with a firewall for outgoing traffic.

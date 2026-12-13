"""The addresses that are the installation itself.

A project's switch for private addresses is its Lead's to set, and it opens
every private range. The database, the API, the scope proxy and the other
services of an installation sit on private addresses too. Unless the operator
said otherwise, no scan is sent to them (``RS_SCAN_DENIED_NETWORKS=auto``,
the default; app/scanning/policy.py).

What counts as the installation's own:

- the loopback addresses of the process that scans, always;
- in a container, every network one of its interfaces sits on: with Docker
  Compose those are the installation's own networks, where its services are;
- outside a container, the machine's own addresses and no more. The network
  it is plugged into is, as often as not, where the targets are.

Read from the kernel (an ioctl per interface for IPv4, /proc/net/if_inet6
for IPv6), once per process. Where that cannot be read, loopback alone is
taken and the system check says what is in force.
"""

from __future__ import annotations

import contextlib
import functools
import ipaddress
import os
import socket
import struct

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_SIOCGIFADDR = 0x8915
_SIOCGIFNETMASK = 0x891B
LOOPBACK: tuple[Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)


def in_container() -> bool:
    return (
        os.path.exists("/.dockerenv")
        or os.path.exists("/run/.containerenv")
        or bool(os.environ.get("KUBERNETES_SERVICE_HOST"))
    )


def _ipv4_interfaces() -> list[ipaddress.IPv4Interface]:
    import fcntl

    found: list[ipaddress.IPv4Interface] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for _index, name in socket.if_nameindex():
            request = struct.pack("256s", name[:15].encode())
            try:
                address = socket.inet_ntoa(fcntl.ioctl(probe, _SIOCGIFADDR, request)[20:24])
                mask = socket.inet_ntoa(fcntl.ioctl(probe, _SIOCGIFNETMASK, request)[20:24])
            except OSError:
                continue  # an interface without an IPv4 address
            found.append(ipaddress.IPv4Interface(f"{address}/{mask}"))
    return found


def _ipv6_interfaces() -> list[ipaddress.IPv6Interface]:
    found: list[ipaddress.IPv6Interface] = []
    with open("/proc/net/if_inet6", encoding="ascii") as table:
        for line in table:
            fields = line.split()
            if len(fields) < 6:
                continue
            address = ipaddress.IPv6Address(int(fields[0], 16))
            found.append(ipaddress.IPv6Interface(f"{address}/{int(fields[2], 16)}"))
    return found


def interfaces() -> list[ipaddress.IPv4Interface | ipaddress.IPv6Interface]:
    """The addresses of this machine with the networks they sit on. What
    cannot be read is left out."""
    found: list[ipaddress.IPv4Interface | ipaddress.IPv6Interface] = []
    with contextlib.suppress(OSError, ValueError, ImportError):
        found += _ipv4_interfaces()
    with contextlib.suppress(OSError, ValueError):
        found += _ipv6_interfaces()
    return found


def derive(
    found: list[ipaddress.IPv4Interface | ipaddress.IPv6Interface], *, container: bool
) -> tuple[Network, ...]:
    """The networks no scan is sent to, from the machine's interfaces."""
    out: list[Network] = list(LOOPBACK)
    for interface in found:
        if interface.ip.is_loopback:
            continue
        network: Network = (
            interface.network
            if container
            else ipaddress.ip_network(f"{interface.ip}/{interface.ip.max_prefixlen}")
        )
        # A network that is every address is a route, not somewhere this
        # machine sits: denying it would deny everything.
        if network.prefixlen == 0:
            network = ipaddress.ip_network(f"{interface.ip}/{interface.ip.max_prefixlen}")
        if network not in out:
            out.append(network)
    return tuple(out)


@functools.lru_cache(maxsize=1)
def own() -> tuple[Network, ...]:
    return derive(interfaces(), container=in_container())


import ipaddress


def validate_target(target):

    if not target:
        raise ValueError("Please enter a target IP address.")

    target = target.strip()

    if target.lower() == "localhost":
        return "127.0.0.1"

    try:
        ip = ipaddress.ip_address(target)

    except ValueError:
        raise ValueError("Enter a valid IP address.")

    if not isinstance(ip, ipaddress.IPv4Address):
        raise ValueError("Only IPv4 addresses are supported.")

    allowed_networks = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    ]

    if ip.is_loopback:
        return str(ip)

    if not any(ip in network for network in allowed_networks):
        raise ValueError(
            "Only localhost and private network IP addresses are allowed."
        )

    return str(ip)

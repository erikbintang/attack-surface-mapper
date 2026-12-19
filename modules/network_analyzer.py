
import socket
import ipaddress


def analyze_network(domain):
    try:
        results = socket.getaddrinfo(
            domain,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM
        )

        addresses = sorted({
            item[4][0] for item in results
        })

        network_data = []

        for address in addresses:
            ip = ipaddress.ip_address(address)

            network_data.append({
                "ip": address,
                "version": f"IPv{ip.version}",
                "is_private": ip.is_private,
                "is_global": ip.is_global
            })

        return {
            "domain": domain,
            "total_ips": len(network_data),
            "addresses": network_data,
            "status": "success"
        }

    except socket.gaierror:
        raise Exception(
            "Unable to resolve domain DNS records."
        )

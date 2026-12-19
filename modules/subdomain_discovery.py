
import requests
from datetime import datetime, timezone


def discover_subdomains(domain):
    domain = domain.lower().strip().rstrip(".")

    url = "https://api.certspotter.com/v1/issuances"

    params = {
        "domain": domain,
        "include_subdomains": "true",
        "expand": "dns_names"
    }

    headers = {
        "User-Agent": "ASM-Passive-Discovery/1.0"
    }

    response = requests.get(
        url,
        params=params,
        headers=headers,
        timeout=(10, 30)
    )

    response.raise_for_status()

    records = response.json()

    discovered = set()

    for record in records:
        for name in record.get("dns_names", []):

            name = name.lower().strip().rstrip(".")

            if name.startswith("*."):
                name = name[2:]

            if (
                name == domain
                or name.endswith("." + domain)
            ):
                discovered.add(name)

    results = sorted(discovered)

    return {
        "domain": domain,
        "source": "Cert Spotter",
        "discovered_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "total": len(results),
        "subdomains": results
    }

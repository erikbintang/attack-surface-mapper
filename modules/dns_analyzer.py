
import dns.resolver
import dns.exception

RECORD_TYPES = [
    "A",
    "AAAA",
    "MX",
    "NS",
    "TXT",
    "CAA"
]


def analyze_dns(domain):
    results = []
    errors = []

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5

    for record_type in RECORD_TYPES:
        try:
            answers = resolver.resolve(
                domain,
                record_type,
                raise_on_no_answer=False
            )

            if answers.rrset is None:
                continue

            for record in answers:
                if record_type == "MX":
                    value = (
                        f"Priority: {record.preference} | "
                        f"Mail Server: {record.exchange}"
                    )

                elif record_type == "CAA":
                    value = (
                        f"Flags: {record.flags} | "
                        f"Tag: {record.tag} | "
                        f"Value: {record.value}"
                    )

                else:
                    value = record.to_text()

                results.append({
                    "type": record_type,
                    "value": value
                })

        except dns.resolver.NXDOMAIN:
            errors.append(
                f"{record_type}: Domain does not exist"
            )

        except dns.resolver.NoAnswer:
            continue

        except (
            dns.resolver.NoNameservers,
            dns.exception.Timeout
        ):
            errors.append(
                f"{record_type}: DNS query unavailable or timed out"
            )

        except Exception as error:
            errors.append(
                f"{record_type}: {str(error)}"
            )

    return {
        "domain": domain,
        "records": results,
        "total_records": len(results),
        "errors": errors
    }

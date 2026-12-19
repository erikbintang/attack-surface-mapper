
import socket
import ssl
from datetime import datetime, timezone


def inspect_ssl(domain):
    context = ssl.create_default_context()

    with socket.create_connection(
        (domain, 443),
        timeout=10
    ) as raw_socket:

        with context.wrap_socket(
            raw_socket,
            server_hostname=domain
        ) as connection:

            certificate = connection.getpeercert()

            if not certificate:
                raise ValueError(
                    "Certificate information unavailable."
                )

            issuer = certificate.get("issuer", ())
            subject = certificate.get("subject", ())

            def extract_name(data):
                values = []

                for group in data:
                    for key, value in group:
                        values.append(f"{key}: {value}")

                return ", ".join(values)

            expiry_timestamp = ssl.cert_time_to_seconds(
                certificate["notAfter"]
            )

            start_timestamp = ssl.cert_time_to_seconds(
                certificate["notBefore"]
            )

            now = datetime.now(timezone.utc).timestamp()

            days_remaining = int(
                (expiry_timestamp - now) / 86400
            )

            valid_from = datetime.fromtimestamp(
                start_timestamp,
                timezone.utc
            )

            expires_at = datetime.fromtimestamp(
                expiry_timestamp,
                timezone.utc
            )

            san = [
                value
                for name_type, value
                in certificate.get("subjectAltName", [])
                if name_type == "DNS"
            ]

            cipher = connection.cipher()

            return {
                "domain": domain,
                "status": "Valid",
                "issuer": extract_name(issuer),
                "subject": extract_name(subject),
                "valid_from": valid_from.isoformat(),
                "expires_at": expires_at.isoformat(),
                "days_remaining": days_remaining,
                "san": san,
                "tls_version": connection.version(),
                "cipher": cipher[0] if cipher else "Unknown",
                "key_bits": cipher[2] if cipher else None
            }

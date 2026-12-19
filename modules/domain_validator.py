
import re

def validate_domain(domain):
    if not domain:
        return False

    domain = domain.strip().rstrip(".")

    if len(domain) > 253:
        return False

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return False

    if "." not in domain:
        return False

    labels = domain.split(".")

    for label in labels:
        if not re.fullmatch(
            r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?",
            label
        ):
            return False

        if len(label) > 63:
            return False

    return True

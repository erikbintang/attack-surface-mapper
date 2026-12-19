
def analyze_risk(data):
    findings = []

    security_headers = data.get(
        "security_headers", {}
    )

    def add_finding(title, severity, evidence, recommendation):
        findings.append({
            "title": title,
            "severity": severity,
            "evidence": evidence,
            "recommendation": recommendation
        })

    # Security header analysis
    header_rules = {
        "Strict-Transport-Security": {
            "title": "Missing HSTS Header",
            "severity": "Low",
            "recommendation": (
                "If HTTPS is supported, configure HSTS "
                "with an appropriate max-age."
            )
        },
        "Content-Security-Policy": {
            "title": "Missing Content Security Policy",
            "severity": "Low",
            "recommendation": (
                "Consider implementing a Content Security "
                "Policy appropriate for the website."
            )
        },
        "X-Frame-Options": {
            "title": "Missing X-Frame-Options",
            "severity": "Low",
            "recommendation": (
                "Configure frame protection using "
                "X-Frame-Options or CSP frame-ancestors."
            )
        },
        "X-Content-Type-Options": {
            "title": "Missing X-Content-Type-Options",
            "severity": "Low",
            "recommendation": (
                "Configure X-Content-Type-Options: nosniff."
            )
        },
        "Referrer-Policy": {
            "title": "Missing Referrer Policy",
            "severity": "Informational",
            "recommendation": (
                "Configure an appropriate Referrer-Policy."
            )
        }
    }

    for header, rule in header_rules.items():

        if not security_headers.get(header, False):

            # HSTS is relevant to HTTPS
            if header == "Strict-Transport-Security":
                if not data.get("final_url", "").startswith("https://"):
                    continue

            add_finding(
                rule["title"],
                rule["severity"],
                f"{header} was not detected in the HTTP response.",
                rule["recommendation"]
            )

    # Server information disclosure
    server = data.get("server", "")

    if server and server != "Not disclosed":

        add_finding(
            "Web Server Information Disclosure",
            "Informational",
            f"Server header reveals: {server}",
            "Consider minimizing unnecessary server version disclosure."
        )

    # Backend information disclosure
    powered_by = data.get("powered_by", "")

    if powered_by and powered_by != "Not disclosed":

        add_finding(
            "Backend Technology Disclosure",
            "Informational",
            f"X-Powered-By reveals: {powered_by}",
            "Consider removing unnecessary X-Powered-By information."
        )

    # Risk score
    weights = {
        "Informational": 1,
        "Low": 5,
        "Medium": 10,
        "High": 20,
        "Critical": 30
    }

    score = sum(
        weights.get(item["severity"], 0)
        for item in findings
    )

    score = min(score, 100)

    if score == 0:
        risk_level = "Informational"
    elif score <= 10:
        risk_level = "Low"
    elif score <= 25:
        risk_level = "Medium"
    elif score <= 50:
        risk_level = "High"
    else:
        risk_level = "Critical"

    summary = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0
    }

    for item in findings:
        summary[item["severity"]] += 1

    return {
        "domain": data.get("domain", ""),
        "score": score,
        "risk_level": risk_level,
        "total_findings": len(findings),
        "summary": summary,
        "findings": findings
    }

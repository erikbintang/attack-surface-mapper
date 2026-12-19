
import requests
from bs4 import BeautifulSoup


def detect_technology(domain):
    url = f"https://{domain}/"

    headers = {
        "User-Agent": "ASM-Technology-Inspector/1.0"
    }

    response = requests.get(
        url,
        headers=headers,
        timeout=(5, 10),
        verify=True,
        allow_redirects=True,
        stream=True
    )

    try:
        content = b""

        for chunk in response.iter_content(chunk_size=8192):
            content += chunk

            if len(content) >= 512000:
                break

        html = content.decode(
            response.encoding or "utf-8",
            errors="replace"
        )

        response_headers = response.headers
        soup = BeautifulSoup(html, "html.parser")

        technologies = []

        def add_technology(name, category, evidence):
            if not any(
                item["name"] == name
                for item in technologies
            ):
                technologies.append({
                    "name": name,
                    "category": category,
                    "evidence": evidence
                })

        # Web server
        server = response_headers.get("Server", "")

        if "nginx" in server.lower():
            add_technology(
                "Nginx", "Web Server", "Server header"
            )

        elif "apache" in server.lower():
            add_technology(
                "Apache", "Web Server", "Server header"
            )

        elif "cloudflare" in server.lower():
            add_technology(
                "Cloudflare", "Infrastructure", "Server header"
            )

        # Backend indicators
        powered_by = response_headers.get(
            "X-Powered-By", ""
        )

        if powered_by:
            add_technology(
                powered_by,
                "Backend",
                "X-Powered-By header"
            )

        # CMS and generator metadata
        generator = soup.find(
            "meta",
            attrs={"name": "generator"}
        )

        if generator:
            generator_value = generator.get("content", "")

            if generator_value:
                add_technology(
                    generator_value,
                    "CMS / Generator",
                    "HTML generator metadata"
                )

        # Frontend framework indicators
        html_lower = html.lower()

        indicators = {
            "React": ["react", "__react"],
            "Vue.js": ["__vue__", "vue.runtime"],
            "Angular": ["ng-version"],
            "Next.js": ["__next_data__", "/_next/"],
            "Nuxt": ["__nuxt__"],
            "jQuery": ["jquery"]
        }

        for name, markers in indicators.items():
            if any(marker in html_lower for marker in markers):
                add_technology(
                    name,
                    "Frontend",
                    "HTML content indicator"
                )

        # CDN indicators
        if response_headers.get("CF-Ray"):
            add_technology(
                "Cloudflare",
                "CDN",
                "CF-Ray header"
            )

        if response_headers.get("X-Vercel-Id"):
            add_technology(
                "Vercel",
                "Hosting",
                "X-Vercel-Id header"
            )

        # Security headers
        security_headers = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy"
        ]

        security_results = {}

        for header in security_headers:
            security_results[header] = (
                header in response_headers
            )

        return {
            "domain": domain,
            "final_url": response.url,
            "status_code": response.status_code,
            "server": server or "Not disclosed",
            "powered_by": powered_by or "Not disclosed",
            "technologies": technologies,
            "security_headers": security_results
        }

    finally:
        response.close()

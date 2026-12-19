
import sqlite3
import json

from config import DATABASE_PATH


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            asset_type TEXT NOT NULL,
            value TEXT NOT NULL,
            source TEXT,
            status TEXT DEFAULT 'active',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            scan_type TEXT NOT NULL,
            result TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()


def save_scan(domain, scan_result):
    connection = get_connection()

    for record in scan_result["records"]:
        exists = connection.execute(
            """
            SELECT id FROM assets
            WHERE domain = ?
            AND asset_type = ?
            AND value = ?
            """,
            (domain, record["type"], record["value"])
        ).fetchone()

        if not exists:
            connection.execute(
                """
                INSERT INTO assets
                (domain, asset_type, value, source)
                VALUES (?, ?, ?, ?)
                """,
                (
                    domain,
                    record["type"],
                    record["value"],
                    "DNS Analyzer"
                )
            )

    connection.execute(
        """
        INSERT INTO scan_history
        (domain, scan_type, result)
        VALUES (?, ?, ?)
        """,
        (
            domain,
            "DNS Analysis",
            json.dumps(scan_result)
        )
    )

    connection.commit()
    connection.close()


def get_dashboard_stats():
    connection = get_connection()

    total_assets = connection.execute(
        "SELECT COUNT(*) FROM assets"
    ).fetchone()[0]

    total_domains = connection.execute(
        "SELECT COUNT(DISTINCT domain) FROM assets"
    ).fetchone()[0]

    total_scans = connection.execute(
        "SELECT COUNT(*) FROM scan_history"
    ).fetchone()[0]

    # Findings akan diaktifkan saat Risk Analyzer dibuat.
    total_findings = 0

    connection.close()

    return {
        "total_assets": total_assets,
        "total_domains": total_domains,
        "total_findings": total_findings,
        "total_scans": total_scans
    }


def get_all_assets():
    connection = get_connection()

    assets = connection.execute(
        """
        SELECT * FROM assets
        ORDER BY id DESC
        """
    ).fetchall()

    connection.close()

    return assets


def get_scan_history():
    connection = get_connection()

    history = connection.execute(
        """
        SELECT * FROM scan_history
        ORDER BY id DESC
        """
    ).fetchall()

    connection.close()

    return history

def save_ssl_scan(domain, result):
    connection = get_connection()

    connection.execute(
        """
        INSERT INTO scan_history
        (domain, scan_type, result)
        VALUES (?, ?, ?)
        """,
        (
            domain,
            "SSL Inspection",
            json.dumps(result)
        )
    )

    connection.commit()
    connection.close()


def get_ssl_history():
    connection = get_connection()

    history = connection.execute(
        """
        SELECT * FROM scan_history
        WHERE scan_type = 'SSL Inspection'
        ORDER BY id DESC
        """
    ).fetchall()

    connection.close()

    return history

def save_technology_scan(domain, result):
    connection = get_connection()

    connection.execute(
        """
        INSERT INTO scan_history
        (domain, scan_type, result)
        VALUES (?, ?, ?)
        """,
        (
            domain,
            "Technology Fingerprinting",
            json.dumps(result)
        )
    )

    connection.commit()
    connection.close()

def save_subdomains(domain, result):
    connection = get_connection()

    for subdomain in result["subdomains"]:

        exists = connection.execute(
            """
            SELECT id FROM assets
            WHERE domain = ?
            AND asset_type = 'SUBDOMAIN'
            AND value = ?
            """,
            (domain, subdomain)
        ).fetchone()

        if not exists:
            connection.execute(
                """
                INSERT INTO assets
                (domain, asset_type, value, source)
                VALUES (?, ?, ?, ?)
                """,
                (
                    domain,
                    "SUBDOMAIN",
                    subdomain,
                    result["source"]
                )
            )

    connection.execute(
        """
        INSERT INTO scan_history
        (domain, scan_type, result)
        VALUES (?, ?, ?)
        """,
        (
            domain,
            "Passive Subdomain Discovery",
            json.dumps(result)
        )
    )

    connection.commit()
    connection.close()

def get_latest_technology_scan(domain):
    connection = get_connection()

    row = connection.execute(
        """
        SELECT result
        FROM scan_history
        WHERE domain = ?
        AND scan_type = ?
        ORDER BY id DESC
        LIMIT 1
        """,
        (domain, "Technology Fingerprinting")
    ).fetchone()

    connection.close()

    if row is None:
        return None

    return json.loads(row[0])


def save_risk_analysis(domain, result):
    connection = get_connection()

    connection.execute(
        """
        INSERT INTO scan_history
        (domain, scan_type, result)
        VALUES (?, ?, ?)
        """,
        (
            domain,
            "Risk Analysis",
            json.dumps(result)
        )
    )

    connection.commit()
    connection.close()

def get_network_data():
    connection = get_connection()

    assets = connection.execute("""
        SELECT id, domain, asset_type, value, source, status
        FROM assets
        ORDER BY domain, asset_type
    """).fetchall()

    scans = connection.execute("""
        SELECT id, domain, scan_type, result, created_at
        FROM scan_history
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    network_assets = [dict(asset) for asset in assets]

    network_scans = []

    for scan in scans:
        scan_data = dict(scan)

        try:
            scan_data["result"] = json.loads(
                scan_data["result"]
            ) if scan_data["result"] else {}
        except (json.JSONDecodeError, TypeError):
            scan_data["result"] = {}

        network_scans.append(scan_data)

    return {
        "assets": network_assets,
        "scans": network_scans
    }

def save_network_scan(domain, result):
    connection = get_connection()

    connection.execute(
        """
        INSERT INTO scan_history
        (domain, scan_type, result)
        VALUES (?, ?, ?)
        """,
        (
            domain,
            "Network Analysis",
            json.dumps(result)
        )
    )

    connection.commit()
    connection.close()

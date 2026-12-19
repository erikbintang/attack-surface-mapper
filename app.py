import csv
import io

from flask import Flask, render_template, request, jsonify, make_response
from modules.network_analyzer import analyze_network

from core.database import (
    initialize_database,
    save_scan,
    get_dashboard_stats,
    get_all_assets,
    get_scan_history,
    get_network_data,
    save_network_scan
)

from modules.dns_analyzer import analyze_dns
from modules.domain_validator import validate_domain
from modules.ssl_inspector import inspect_ssl
from core.database import save_ssl_scan
from modules.technology_detector import detect_technology
from core.database import save_technology_scan
from modules.subdomain_discovery import discover_subdomains
from core.database import save_subdomains
from modules.risk_analyzer import analyze_risk
from core.database import get_network_data
from modules.network_analyzer import analyze_network
from core.database import (
    get_latest_technology_scan,
    save_risk_analysis
)
app = Flask(__name__)
app.config.from_object("config")

initialize_database()


@app.route("/")
def dashboard():
    stats = get_dashboard_stats()

    return render_template(
        "index.html",
        stats=stats,
        scan_result=None,
        error=None
    )


@app.route("/scan", methods=["POST"])
def scan_domain():
    domain = request.form.get("domain", "")
    domain = domain.strip().lower().rstrip(".")

    if not validate_domain(domain):
        return render_template(
            "index.html",
            stats=get_dashboard_stats(),
            scan_result=None,
            error="Invalid domain format."
        )

    try:
        scan_result = analyze_dns(domain)

        save_scan(domain, scan_result)

        return render_template(
            "index.html",
            stats=get_dashboard_stats(),
            scan_result=scan_result,
            error=None
        )

    except Exception:
        return render_template(
            "index.html",
            stats=get_dashboard_stats(),
            scan_result=None,
            error="An unexpected error occurred."
        ), 500


@app.route("/assets")
def assets():
    return render_template(
        "asset_inventory.html",
        assets=get_all_assets()
    )


@app.route("/history")
def history():
    return render_template(
        "scan_history.html",
        history=get_scan_history()
    )

@app.route("/ssl", methods=["GET", "POST"])
def ssl_inspector():
    result = None
    error = None

    if request.method == "POST":
        domain = request.form.get("domain", "")
        domain = domain.strip().lower().rstrip(".")

        if not validate_domain(domain):
            error = "Invalid domain format."

        else:
            try:
                result = inspect_ssl(domain)
                save_ssl_scan(domain, result)

            except Exception as exception:
                error = (
                    f"SSL inspection failed: {str(exception)}"
                )

    return render_template(
        "ssl_inspector.html",
        result=result,
        error=error
    )

@app.route("/technology", methods=["GET", "POST"])
def technology():
    result = None
    error = None

    if request.method == "POST":
        domain = request.form.get("domain", "")
        domain = domain.strip().lower().rstrip(".")

        if not validate_domain(domain):
            error = "Invalid domain format."

        else:
            try:
                result = detect_technology(domain)

                save_technology_scan(domain, result)

            except Exception as exception:
                error = (
                    f"Technology detection failed: {str(exception)}"
                )

    return render_template(
        "technology.html",
        result=result,
        error=error
    )


@app.route("/subdomains", methods=["GET", "POST"])
def subdomains():
    result = None
    error = None

    if request.method == "POST":
        domain = request.form.get("domain", "")
        domain = domain.strip().lower().rstrip(".")

        if not validate_domain(domain):
            error = "Invalid domain format."

        else:
            try:
                print(f"[ASM] Searching CT records: {domain}")

                result = discover_subdomains(domain)

                print(
                    f"[ASM] Found {result['total']} subdomains"
                )

                save_subdomains(domain, result)

                print("[ASM] Database saved successfully")

            except Exception as exception:
                import traceback

                traceback.print_exc()

                error = (
                    f"Error: {type(exception).__name__}: "
                    f"{str(exception)}"
                )

    return render_template(
        "subdomains.html",
        result=result,
        error=error
    )


@app.route("/risk", methods=["GET", "POST"])
def risk_analyzer():
    result = None
    error = None

    if request.method == "POST":
        domain = request.form.get("domain", "")
        domain = domain.strip().lower().rstrip(".")

        if not validate_domain(domain):
            error = "Invalid domain format."

        else:
            try:
                scan_data = get_latest_technology_scan(domain)

                if scan_data is None:
                    error = (
                        "No Technology Detection data found. "
                        "Run Technology Detection first."
                    )

                else:
                    result = analyze_risk(scan_data)

                    save_risk_analysis(domain, result)

            except Exception as exception:
                import traceback
                traceback.print_exc()

                error = f"Risk analysis failed: {str(exception)}"

    return render_template(
        "risk_analyzer.html",
        result=result,
        error=error
    )

@app.route("/network")
def network_visualization():
    return render_template("network_map.html")


@app.route("/network", methods=["GET", "POST"])
def network():
    result = None
    error = None

    if request.method == "POST":
        domain = request.form.get("domain", "")
        domain = domain.strip().lower().rstrip(".")

        if not validate_domain(domain):
            error = "Invalid domain format."

        else:
            try:
                result = analyze_network(domain)

            except Exception as exception:
                error = f"Network analysis failed: {str(exception)}"

    return render_template(
        "network.html",
        result=result,
        error=error
    )


@app.route("/api/network-data")
def network_data_api():
    try:
        data = get_network_data()

        return jsonify({
            "status": "success",
            "assets": data["assets"],
            "scans": data["scans"],
            "total_assets": len(data["assets"])
        })

    except Exception:
        app.logger.exception("Network API error")

        return jsonify({
            "status": "error",
            "message": "Unable to retrieve network data."
        }), 500

@app.route("/health")
def health():
    return {
        "application": "AttackSurface Mapper",
        "status": "online",
        "version": "1.0.0"
    }

# ==========================================
# REPORT GENERATOR
# ==========================================

@app.route("/report-generator")
def report_generator():
    history = get_scan_history()

    domain_filter = request.args.get("domain", "").strip().lower()

    if domain_filter:
        history = [
            item for item in history
            if item["domain"].lower() == domain_filter
        ]

    return render_template(
        "report_generator.html",
        history=history,
        domain_filter=domain_filter,
        total_reports=len(history)
    )


@app.route("/export-report")
def export_report():
    history = get_scan_history()

    domain_filter = request.args.get("domain", "").strip().lower()

    if domain_filter:
        history = [
            item for item in history
            if item["domain"].lower() == domain_filter
        ]

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "ID",
        "Domain",
        "Scan Type",
        "Created At",
        "Result"
    ])

    for item in history:
        writer.writerow([
            item["id"],
            item["domain"],
            item["scan_type"],
            item["created_at"],
            item["result"]
        ])

    response = make_response(output.getvalue())

    response.headers["Content-Disposition"] = (
        "attachment; filename=asm_report.csv"
    )

    response.headers["Content-Type"] = "text/csv; charset=utf-8"

    return response

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

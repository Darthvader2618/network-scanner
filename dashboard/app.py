from flask import Flask, jsonify, render_template, send_file
from scanner.db import get_connection
import json
import os
import io
from datetime import datetime

app = Flask(__name__)

def calculate_risk_score(host_id: int) -> dict:
    """
    Calculate a risk score for a host based on:
    - Number of open ports        (max 20 points)
    - CVE scores found            (max 50 points)
    - Credential hits             (max 30 points)
    Returns score 0-100 and a risk level label.
    """
    conn = get_connection()
    cursor = conn.cursor()

    score = 0
    reasons = []

    # Factor 1 — open ports
    cursor.execute("SELECT COUNT(*) as count FROM services WHERE host_id = ?", (host_id,))
    port_count = cursor.fetchone()["count"]
    port_score = min(port_count * 5, 20)
    score += port_score
    if port_count > 0:
        reasons.append(f"{port_count} open port(s) (+{port_score})")

    # Factor 2 — CVE scores
    cursor.execute("""
        SELECT cves.cvss_score FROM cves
        JOIN services ON cves.service_id = services.id
        WHERE services.host_id = ?
        ORDER BY cves.cvss_score DESC
    """, (host_id,))
    cve_rows = cursor.fetchall()

    if cve_rows:
        # Use highest CVE score as primary driver
        max_cvss = cve_rows[0]["cvss_score"]
        cve_score = min(int((max_cvss / 10.0) * 50), 50)
        score += cve_score
        reasons.append(f"Highest CVE score {max_cvss} (+{cve_score})")

    # Factor 3 — successful credential hits
    cursor.execute("""
        SELECT COUNT(*) as count FROM credentials
        JOIN services ON credentials.service_id = services.id
        WHERE services.host_id = ? AND credentials.success = 1
    """, (host_id,))
    cred_hits = cursor.fetchone()["count"]
    if cred_hits > 0:
        cred_score = min(cred_hits * 15, 30)
        score += cred_score
        reasons.append(f"{cred_hits} default credential(s) found (+{cred_score})")

    conn.close()

    # Determine risk label
    if score >= 70:
        level = "CRITICAL"
        colour = "#ff4444"
    elif score >= 50:
        level = "HIGH"
        colour = "#ff8800"
    elif score >= 30:
        level = "MEDIUM"
        colour = "#ffcc00"
    elif score > 0:
        level = "LOW"
        colour = "#44bb44"
    else:
        level = "NONE"
        colour = "#888888"

    return {
        "score": score,
        "level": level,
        "colour": colour,
        "reasons": reasons
    }


def get_full_scan_data(scan_id: int) -> dict:
    conn = get_connection()

    # Use separate cursors for each level of nesting
    scan_cursor = conn.cursor()
    host_cursor = conn.cursor()
    svc_cursor = conn.cursor()
    cve_cursor = conn.cursor()
    cred_cursor = conn.cursor()

    scan_cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
    scan = dict(scan_cursor.fetchone())

    host_cursor.execute("SELECT * FROM hosts WHERE scan_id = ?", (scan_id,))
    hosts = []

    for host_row in host_cursor.fetchall():
        host = dict(host_row)
        host_id = host["id"]

        svc_cursor.execute("SELECT * FROM services WHERE host_id = ?", (host_id,))
        services = []

        for svc_row in svc_cursor.fetchall():
            svc = dict(svc_row)

            cve_cursor.execute(
                "SELECT * FROM cves WHERE service_id = ?", (svc["id"],))
            svc["cves"] = [dict(r) for r in cve_cursor.fetchall()]

            cred_cursor.execute(
                "SELECT * FROM credentials WHERE service_id = ?", (svc["id"],))
            svc["credentials"] = [dict(r) for r in cred_cursor.fetchall()]

            services.append(svc)

        host["services"] = services
        host["risk"] = calculate_risk_score(host_id)
        hosts.append(host)

    conn.close()
    scan["hosts"] = hosts
    return scan

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scans")
def get_scans():
    """Return list of all scans."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY timestamp DESC")
    scans = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return jsonify(scans)


@app.route("/api/scan/<int:scan_id>")
def get_scan(scan_id):
    """Return full data for a specific scan."""
    data = get_full_scan_data(scan_id)
    return jsonify(data)


@app.route("/api/scan/<int:scan_id>/export")
def export_scan(scan_id):
    """Export scan data as a downloadable JSON report."""
    data = get_full_scan_data(scan_id)
    data["exported_at"] = datetime.now().isoformat()
    data["report_title"] = f"Network Security Scan Report — Scan #{scan_id}"

    json_str = json.dumps(data, indent=2)
    buffer = io.BytesIO(json_str.encode("utf-8"))
    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/json",
        as_attachment=True,
        download_name=f"scan_{scan_id}_report.json"
    )


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)

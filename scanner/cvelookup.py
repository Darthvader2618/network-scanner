import requests
import time
import os
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from scanner.db import get_connection

load_dotenv()
console = Console()

NVD_API_KEY = os.getenv("NVD_API_KEY", "")
NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def query_nvd(keyword: str) -> list[dict]:
    """
    Query the NVD API for CVEs matching a keyword.
    Returns list of CVE dicts with id, score, description.
    """
    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    params = {
        "keywordSearch": keyword,
        "resultsPerPage": 10  # top 10 most relevant results
    }

    try:
        console.print(f"  [dim][*] Querying NVD for: '{keyword}'[/dim]")
        response = requests.get(
            NVD_BASE_URL,
            headers=headers,
            params=params,
            timeout=10
        )

        if response.status_code == 200:
            data = response.json()
            return parse_cve_response(data)
        elif response.status_code == 403:
            console.print("[red][!] NVD API key invalid or missing.[/red]")
        elif response.status_code == 429:
            console.print("[yellow][!] NVD rate limit hit, waiting 30 seconds...[/yellow]")
            time.sleep(30)
            return query_nvd(keyword)  # retry once
        else:
            console.print(f"[yellow][!] NVD returned status {response.status_code}[/yellow]")

    except Exception as e:
        console.print(f"[red][!] NVD query failed: {e}[/red]")

    return []


def parse_cve_response(data: dict) -> list[dict]:
    """
    Parse the NVD API response into clean CVE dicts.
    NVD response structure:
    data -> vulnerabilities -> [] -> cve -> id, descriptions, metrics
    """
    cves = []

    vulnerabilities = data.get("vulnerabilities", [])

    for vuln in vulnerabilities:
        cve_data = vuln.get("cve", {})

        # Get CVE ID
        cve_id = cve_data.get("id", "Unknown")

        # Get description — NVD provides multiple languages, we want English
        descriptions = cve_data.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break

        # Get CVSS score — try v3.1 first, fall back to v3.0, then v2
        cvss_score = 0.0
        severity = "UNKNOWN"

        metrics = cve_data.get("metrics", {})

        if "cvssMetricV31" in metrics:
            metric = metrics["cvssMetricV31"][0]
            cvss_score = metric["cvssData"]["baseScore"]
            severity = metric["cvssData"]["baseSeverity"]
        elif "cvssMetricV30" in metrics:
            metric = metrics["cvssMetricV30"][0]
            cvss_score = metric["cvssData"]["baseScore"]
            severity = metric["cvssData"]["baseSeverity"]
        elif "cvssMetricV2" in metrics:
            metric = metrics["cvssMetricV2"][0]
            cvss_score = metric["cvssData"]["baseScore"]
            severity = metric.get("baseSeverity", "UNKNOWN")

        cves.append({
            "cve_id": cve_id,
            "cvss_score": cvss_score,
            "severity": severity,
            "description": description[:500]  # cap at 500 chars
        })

    # Sort by severity — highest scores first
    cves.sort(key=lambda x: x["cvss_score"], reverse=True)
    return cves


def extract_search_terms(service: str, version: str, banner: str) -> list[str]:
    """
    Build smart search terms from what we know about a service.
    More specific = better results from NVD.
    """
    terms = []

    # Use version string if we have one (most specific)
    if version and len(version) > 2:
        terms.append(version)  # e.g. "thttpd"

    # Use service name as fallback
    if service and service not in ("Unknown", "HTTP", "HTTPS"):
        terms.append(service)  # e.g. "FTP"

    # Parse banner for software names
    if banner:
        # SSH banners: SSH-2.0-OpenSSH_8.9p1
        if "OpenSSH" in banner:
            parts = banner.split("OpenSSH_")
            if len(parts) > 1:
                version_str = parts[1].split()[0]
                terms.insert(0, f"OpenSSH {version_str}")

        # FTP banners: 220 vsftpd 3.0.3
        if "vsftpd" in banner:
            terms.insert(0, "vsftpd")

        # Apache HTTP
        if "Apache" in banner:
            terms.insert(0, "Apache httpd")

        # thttpd
        if "thttpd" in banner:
            terms.insert(0, "thttpd")

    # Deduplicate while preserving order
    seen = set()
    unique_terms = []
    for t in terms:
        if t.lower() not in seen:
            seen.add(t.lower())
            unique_terms.append(t)

    return unique_terms


def run_cve_lookup(scan_id: int) -> None:
    """
    Main function — pulls services from DB, queries NVD,
    saves CVE findings back to database.
    """
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT services.id, services.port, services.service,
               services.banner, services.version, hosts.ip
        FROM services
        JOIN hosts ON services.host_id = hosts.id
        WHERE hosts.scan_id = ?
    """, (scan_id,))

    services = cursor.fetchall()
    conn.close()

    if not services:
        console.print("[yellow][!] No services found. Run phase 2 first.[/yellow]")
        return

    console.print(f"\n[bold cyan][*] Starting CVE lookup for {len(services)} service(s)...[/bold cyan]")

    total_cves = 0

    for svc in services:
        service_id = svc["id"]
        port = svc["port"]
        service = svc["service"]
        banner = svc["banner"] or ""
        version = svc["version"] or ""
        ip = svc["ip"]

        console.print(f"\n[cyan][*] Looking up CVEs for {ip}:{port} ({service})[/cyan]")

        # Build search terms for this service
        search_terms = extract_search_terms(service, version, banner)

        if not search_terms:
            console.print(f"  [dim][-] No search terms available for {service}, skipping[/dim]")
            continue

        all_cves = []
        for term in search_terms[:2]:  # limit to 2 queries per service
            cves = query_nvd(term)
            all_cves.extend(cves)
            time.sleep(1)  # be polite to the API

        # Deduplicate CVEs by ID
        seen_ids = set()
        unique_cves = []
        for cve in all_cves:
            if cve["cve_id"] not in seen_ids:
                seen_ids.add(cve["cve_id"])
                unique_cves.append(cve)

        # Sort again after dedup
        unique_cves.sort(key=lambda x: x["cvss_score"], reverse=True)

        if unique_cves:
            # Print rich table of findings
            table = Table(title=f"CVEs for {service} on {ip}:{port}")
            table.add_column("CVE ID", style="cyan", no_wrap=True)
            table.add_column("Score", style="red")
            table.add_column("Severity", style="yellow")
            table.add_column("Description", style="white", max_width=60)

            for cve in unique_cves[:5]:  # show top 5
                score_color = "red" if cve["cvss_score"] >= 7.0 else \
                             "yellow" if cve["cvss_score"] >= 4.0 else "green"
                table.add_row(
                    cve["cve_id"],
                    f"[{score_color}]{cve['cvss_score']}[/{score_color}]",
                    cve["severity"],
                    cve["description"][:120] + "..." if len(cve["description"]) > 120 else cve["description"]
                )

            console.print(table)
            save_cves(unique_cves[:5], service_id)
            total_cves += len(unique_cves[:5])
        else:
            console.print(f"  [green][-] No CVEs found for {service}[/green]")

    console.print(f"\n[bold green][*] CVE lookup complete. {total_cves} CVE(s) saved.[/bold green]")


def save_cves(cves: list[dict], service_id: int) -> None:
    """Save CVE findings to database."""
    conn = get_connection()
    cursor = conn.cursor()

    # Clear existing CVEs for this service before saving fresh results
    cursor.execute("DELETE FROM cves WHERE service_id = ?", (service_id,))

    for cve in cves:
        cursor.execute(
            """INSERT INTO cves (service_id, cve_id, cvss_score, description)
               VALUES (?, ?, ?, ?)""",
            (service_id, cve["cve_id"], cve["cvss_score"], cve["description"])
        )

    conn.commit()
    conn.close()
    console.print(f"  [db] Saved {len(cves)} CVE(s) for service_id={service_id}")

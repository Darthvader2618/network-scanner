import argparse
from scanner.db import init_db, get_connection
from scanner.discovery import discover_hosts, save_hosts
from scanner.portscan import scan_host
from scanner.credcheck import run_credential_checks
from scanner.cvelookup import run_cve_lookup

def create_scan(subnet: str) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO scans (subnet) VALUES (?)", (subnet,))
    conn.commit()
    scan_id = cursor.lastrowid
    conn.close()
    return scan_id

def get_hosts(scan_id: int) -> list:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM hosts WHERE scan_id = ?", (scan_id,))
    hosts = cursor.fetchall()
    conn.close()
    return hosts

def main():
    parser = argparse.ArgumentParser(description="Network Security Scanner")
    parser.add_argument("--subnet", default="192.168.1.0/24")
    parser.add_argument("--phase", type=int, default=1)
    parser.add_argument("--scan-id", type=int, help="Reuse existing scan ID")
    args = parser.parse_args()

    init_db()

    if args.phase >= 1:
        if args.scan_id:
            scan_id = args.scan_id
            print(f"[*] Reusing scan ID: {scan_id}")
        else:
            scan_id = create_scan(args.subnet)
            print(f"[*] Created scan ID: {scan_id}")
            hosts = discover_hosts(args.subnet)
            save_hosts(hosts, scan_id)

    if args.phase == 2:
        hosts = get_hosts(scan_id)
        print(f"\n[*] Starting port scan on {len(hosts)} host(s)...")
        for host in hosts:
            scan_host(host["ip"], host["id"])

    if args.phase == 3:
        run_credential_checks(scan_id, "wordlists/defaults.txt")

    if args.phase == 4:
        run_cve_lookup(scan_id)

    if args.phase == 5:
        print("\n[*] Launching dashboard at http://localhost:5000")
        from dashboard.app import app
        app.run(debug=False, host="0.0.0.0", port=5000)

if __name__ == "__main__":
    main()

import argparse
from scanner.db import init_db, get_connection
from scanner.discovery import discover_hosts, save_hosts

def create_scan(subnet: str) -> int:
    """Create a new scan record and return its ID."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO scans (subnet) VALUES (?)", (subnet,))
    conn.commit()
    scan_id = cursor.lastrowid
    conn.close()
    return scan_id

def main():
    parser = argparse.ArgumentParser(description="Network Security Scanner")
    parser.add_argument("--subnet", default="192.168.1.0/24", help="Target subnet in CIDR notation")
    parser.add_argument("--phase", type=int, default=1, help="Which phase to run (1-5)")
    args = parser.parse_args()

    # Always initialize DB first
    init_db()

    if args.phase >= 1:
        scan_id = create_scan(args.subnet)
        print(f"[*] Created scan ID: {scan_id}")
        hosts = discover_hosts(args.subnet)
        save_hosts(hosts, scan_id)

if __name__ == "__main__":
    main()

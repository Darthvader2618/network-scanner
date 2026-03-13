import socket
import concurrent.futures
from rich.console import Console
from rich.table import Table
from scanner.db import get_connection

console = Console()

# Most common ports and their typical service names
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5900: "VNC",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt"
}

def grab_banner(ip: str, port: int) -> str:
    """
    Attempt to grab the banner from an open port.
    Returns the banner string or empty string if none.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect((ip, port))

        # Some services send a banner immediately on connect (SSH, FTP, SMTP)
        # Others need you to send something first (HTTP)
        if port == 80 or port == 8080:
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        elif port == 443 or port == 8443:
            sock.close()
            return ""  # HTTPS needs SSL handshake, skip for now

        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        sock.close()
        return banner

    except Exception:
        return ""


def scan_port(ip: str, port: int) -> dict | None:
    """
    Attempt TCP connection to a single port.
    Returns a result dict if open, None if closed.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((ip, port))
        sock.close()

        if result == 0:  # 0 means connection succeeded = port is open
            service = COMMON_PORTS.get(port, "Unknown")
            banner = grab_banner(ip, port)
            version = parse_version(banner)

            return {
                "port": port,
                "protocol": "TCP",
                "service": service,
                "banner": banner,
                "version": version
            }
        return None

    except Exception:
        return None


def parse_version(banner: str) -> str:
    """
    Extract version information from a banner string.
    Banners often look like: 'SSH-2.0-OpenSSH_8.9p1'
    """
    if not banner:
        return ""

    # SSH banners are very structured: SSH-2.0-OpenSSH_8.9p1
    if "SSH" in banner:
        parts = banner.split("-")
        if len(parts) >= 3:
            return parts[2].strip()

    # FTP banners often start with: 220 FileZilla Server 1.2.0
    if banner.startswith("220"):
        return banner[4:].strip()

    # HTTP responses contain Server header
    for line in banner.splitlines():
        if line.lower().startswith("server:"):
            return line.split(":", 1)[1].strip()

    # Return first 80 chars of banner as fallback version info
    return banner[:80]


def scan_host(ip: str, host_id: int, ports: list[int] = None) -> list[dict]:
    """
    Scan all ports on a single host using threading for speed.
    Returns list of open port dicts.
    """
    if ports is None:
        ports = list(range(1, 1001))  # Top 1000 ports by default
   # Clear any existing services for this host to prevent duplicates on rerun
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM services WHERE host_id = ?", (host_id,))
    conn.commit()
    conn.close()


    console.print(f"\n[bold cyan][*] Scanning {ip} ({len(ports)} ports)...[/bold cyan]")

    open_ports = []

    # ThreadPoolExecutor lets us scan multiple ports simultaneously
    # max_workers=100 means 100 ports are tested at the same time
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        futures = {executor.submit(scan_port, ip, port): port for port in ports}

        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    # Sort results by port number for clean output
    open_ports.sort(key=lambda x: x["port"])

    # Print results as a rich table
    if open_ports:
        table = Table(title=f"Open Ports on {ip}")
        table.add_column("Port", style="cyan")
        table.add_column("Protocol", style="white")
        table.add_column("Service", style="green")
        table.add_column("Version", style="yellow")

        for p in open_ports:
            table.add_row(
                str(p["port"]),
                p["protocol"],
                p["service"],
                p["version"] or p["banner"][:40] if p["banner"] else ""
            )

        console.print(table)
    else:
        console.print(f"[yellow]  No open ports found on {ip}[/yellow]")

    # Save to database
    save_services(open_ports, host_id)
    return open_ports


def save_services(services: list[dict], host_id: int):
    """Write discovered services into the database."""
    conn = get_connection()
    cursor = conn.cursor()

    for svc in services:
        cursor.execute(
            """INSERT INTO services 
               (host_id, port, protocol, service, banner, version) 
               VALUES (?, ?, ?, ?, ?, ?)""",
            (host_id, svc["port"], svc["protocol"],
             svc["service"], svc["banner"], svc["version"])
        )

    conn.commit()
    conn.close()
    console.print(f"[db] Saved {len(services)} services for host_id={host_id}")

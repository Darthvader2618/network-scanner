import requests
import ftplib
import paramiko
from rich.console import Console
from scanner.db import get_connection

console = Console()

# Suppress SSL warnings for HTTPS requests without cert verification
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def load_wordlist(path: str) -> list[tuple]:
    """
    Load credential pairs from wordlist file.
    Each line is username:password
    Returns list of (username, password) tuples.
    """
    creds = []
    try:
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if ":" in line:
                    parts = line.split(":", 1)  # split on first colon only
                    username = parts[0]
                    password = parts[1]
                    creds.append((username, password))
    except FileNotFoundError:
        console.print(f"[red][!] Wordlist not found at {path}[/red]")
    return creds


def test_ssh(ip: str, port: int, creds: list[tuple]) -> list[dict]:
    """Test SSH service with credential list."""
    results = []
    console.print(f"\n[cyan][*] Testing SSH on {ip}:{port}[/cyan]")

    for username, password in creds:
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                ip,
                port=port,
                username=username,
                password=password,
                timeout=3,
                allow_agent=False,
                look_for_keys=False
            )
            # If we get here, login succeeded
            console.print(f"[bold red]  [CRITICAL] SSH login succeeded: {username}:{password}[/bold red]")
            results.append({
                "username": username,
                "password": password,
                "success": 1
            })
            client.close()

        except paramiko.AuthenticationException:
            # Wrong credentials - expected, keep going
            console.print(f"  [-] {username}:{password} - failed")
        except Exception as e:
            console.print(f"  [yellow][!] {username}:{password} - error: {str(e)[:50]}[/yellow]")

    return results


def test_ftp(ip: str, port: int, creds: list[tuple]) -> list[dict]:
    """Test FTP service with credential list."""
    results = []
    console.print(f"\n[cyan][*] Testing FTP on {ip}:{port}[/cyan]")

    for username, password in creds:
        try:
            ftp = ftplib.FTP()
            ftp.connect(ip, port, timeout=3)
            ftp.login(username, password)
            # If we get here, login succeeded
            console.print(f"[bold red]  [CRITICAL] FTP login succeeded: {username}:{password}[/bold red]")
            results.append({
                "username": username,
                "password": password,
                "success": 1
            })
            ftp.quit()

        except ftplib.error_perm:
            # Wrong credentials - expected
            console.print(f"  [-] {username}:{password} - failed")
        except Exception as e:
            console.print(f"  [yellow][!] {username}:{password} - error: {str(e)[:50]}[/yellow]")

    return results


def test_http(ip: str, port: int, creds: list[tuple]) -> list[dict]:
    results = []
    base_url = f"http://{ip}:{port}"
    console.print(f"\n[cyan][*] Testing HTTP admin panel on {ip}:{port}[/cyan]")

    # Step 1 — fetch the login page and fingerprint it
    try:
        login_page = requests.get(base_url, timeout=5, verify=False)
        login_content = login_page.text.lower()
        login_length = len(login_page.text)
        console.print(f"  [*] Login page size: {login_length} bytes")
        console.print(f"  [*] Login page title: {login_page.text[200:400]}")
    except Exception as e:
        console.print(f"  [yellow][!] Could not reach {base_url}: {e}[/yellow]")
        return results

    for username, password in creds:
        try:
            response = requests.get(
                base_url,
                auth=(username, password),
                timeout=5,
                verify=False,
                allow_redirects=True
            )

            response_length = len(response.text)
            response_lower = response.text.lower()

            # A real login success means the response looks DIFFERENT from the login page
            # Check 1: response size changed significantly (dashboard has more content)
            size_changed = abs(response_length - login_length) > 500

            # Check 2: response no longer contains login page keywords
            login_keywords = ["login", "sign in", "username", "password",
                             "log in", "enter your"]
            still_login_page = sum(1 for kw in login_keywords
                                  if kw in response_lower[:1000]) >= 2

            # Check 3: response contains dashboard keywords
            dashboard_keywords = ["logout", "sign out", "dashboard",
                                 "status", "settings", "welcome", "admin panel"]
            looks_like_dashboard = any(kw in response_lower
                                      for kw in dashboard_keywords)

            if size_changed and not still_login_page and looks_like_dashboard:
                console.print(f"[bold red]  [CRITICAL] Login succeeded: {username}:{password}[/bold red]")
                results.append({"username": username, "password": password, "success": 1})
            else:
                console.print(f"  [-] {username}:{password} - failed")

        except Exception as e:
            console.print(f"  [yellow][!] {username}:{password} - error: {str(e)[:50]}[/yellow]")

    return results

def run_credential_checks(scan_id: int, wordlist_path: str) -> None:
    """
    Main function — pulls services from DB and runs
    appropriate credential test based on service type.
    """
    conn = get_connection()
    cursor = conn.cursor()

    # Get all services discovered in this scan
    cursor.execute("""
        SELECT services.id, services.port, services.service,
               hosts.ip, hosts.id as host_id
        FROM services
        JOIN hosts ON services.host_id = hosts.id
        WHERE hosts.scan_id = ?
    """, (scan_id,))

    services = cursor.fetchall()
    conn.close()

    if not services:
        console.print("[yellow][!] No services found for this scan. Run phase 2 first.[/yellow]")
        return

    creds = load_wordlist(wordlist_path)
    console.print(f"[*] Loaded {len(creds)} credential pairs from wordlist")
    console.print(f"[*] Testing {len(services)} service(s)...\n")

    for svc in services:
        port = svc["port"]
        service = svc["service"]
        ip = svc["ip"]
        service_id = svc["id"]

        results = []

        if service == "SSH":
            results = test_ssh(ip, port, creds)
        elif service == "FTP":
            results = test_ftp(ip, port, creds)
        elif service in ("HTTP", "HTTP-Alt"):
            results = test_http(ip, port, creds)
        else:
            console.print(f"[dim]  [~] Skipping {service} on port {port} (no tester implemented)[/dim]")
            continue

        # Save all results (hits and misses) to database
        save_credential_results(results, service_id)

    console.print("\n[bold green][*] Credential checking complete.[/bold green]")


def save_credential_results(results: list[dict], service_id: int) -> None:
    """Save credential test results to database."""
    if not results:
        return

    conn = get_connection()
    cursor = conn.cursor()

    for r in results:
        cursor.execute(
            """INSERT INTO credentials (service_id, username, password, success)
               VALUES (?, ?, ?, ?)""",
            (service_id, r["username"], r["password"], r["success"])
        )

    conn.commit()
    conn.close()
    console.print(f"  [db] Saved {len(results)} credential result(s)")

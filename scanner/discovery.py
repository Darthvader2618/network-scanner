from scapy.all import ARP, Ether, srp
from mac_vendor_lookup import MacLookup
import json, os

mac_lookup = MacLookup()

def discover_hosts(subnet: str) -> list[dict]:
    """
    Send ARP requests across the subnet.
    Return list of dicts: {ip, mac, vendor}
    """
    print(f"[*] Starting ARP scan on {subnet}")

    # Build ARP packet wrapped in Ethernet broadcast frame
    arp_request = ARP(pdst=subnet)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    # srp = send/receive at layer 2, timeout=2s, verbose=0 suppresses scapy noise
    answered, _ = srp(packet, timeout=2, verbose=0)

    hosts = []
    for sent, received in answered:
        ip = received.psrc
        mac = received.hwsrc

        try:
            vendor = mac_lookup.lookup(mac)
        except Exception:
            vendor = "Unknown"

        hosts.append({
            "ip": ip,
            "mac": mac,
            "vendor": vendor
        })
        print(f"  [+] {ip:20s} {mac:20s} {vendor}")

    print(f"\n[*] Discovery complete. {len(hosts)} host(s) found.")
    return hosts


def save_hosts(hosts: list[dict], scan_id: int):
    """Write hosts into the database."""
    from scanner.db import get_connection
    conn = get_connection()
    cursor = conn.cursor()

    for host in hosts:
        cursor.execute(
            "INSERT INTO hosts (scan_id, ip, mac, vendor) VALUES (?, ?, ?, ?)",
            (scan_id, host["ip"], host["mac"], host["vendor"])
        )

    conn.commit()
    conn.close()
    print(f"[db] Saved {len(hosts)} hosts for scan_id={scan_id}")

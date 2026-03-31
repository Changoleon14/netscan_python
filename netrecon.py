#!/usr/bin/python
import argparse
import subprocess
from host_discovery import *
from port_discovery import *
from service_discovery import *
from db_operations import DBManager
import ipaddress
from tabulate import tabulate

"""
from /usr/share/nmap/nmap-services these are the http/tcp common ports
http	80/tcp
http-mgmt	280/tcp
https	443/tcp
http-alt	591/tcp
http-rpc-epmap	593/tcp
httpx	4180/tcp
http-alt	8000/tcp
http	8008/tcp
http-proxy	8080/tcp
https-alt	8443/tcp
http-wmap	8990/tcp
https-wmap	8991/tcp
http_ports = [80, 280, 443, 591, 593, 4180, 8000, 8008, 8080, 8443, 8990, 8991]
"""
db = DBManager("scan.db")

def disable_os_rst():
    """Appends an iptables rule to drop outbound TCP RST packets."""
    cmd = ["sudo", "iptables", "-A", "OUTPUT", "-p", "tcp", "--tcp-flags", "RST", "RST", "-j", "DROP"]
    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[-] Failed to add iptables rule: {e}")

def enable_os_rst():
    """Deletes the iptables rule, allowing the OS to send RST packets again."""
    cmd = ["sudo", "iptables", "-D", "OUTPUT", "-p", "tcp", "--tcp-flags", "RST", "RST", "-j", "DROP"]
    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[-] Failed to remove iptables rule: {e}")

def classify_target(target_string: str):
    """
    Evaluates a string to determine if it is a single IP, a CIDR network, or invalid.
    Returns a tuple: (Type, Object)
    """
    # 1. Try to parse it as a strict, single IP address
    # This will immediately raise a ValueError if there is a '/' present
    try:
        ip_obj = ipaddress.ip_address(target_string)
        return "SINGLE_IP", ip_obj
    except ValueError:
        pass # Not a single IP, let's try CIDR next

    # 2. Try to parse it as a CIDR network definition
    try:
        # strict=False is crucial here. If a user inputs "192.168.1.50/24" by mistake 
        # instead of "192.168.1.0/24", strict=False silently corrects it to the base network
        # instead of crashing the program.
        net_obj = ipaddress.ip_network(target_string, strict=False)
             
        return "CIDR_NETWORK", net_obj
    except ValueError:
        pass # Not a valid CIDR either

    # 3. If both fail, the user typed something invalid (like a hostname or gibberish)
    return "INVALID", None

def run_show_command(args):
  # --- Validate input
  message, obj = classify_target(args.target)
  if message != "SINGLE_IP":
    print("[!] Error: Invalid target")

  db, hd, pd, sd = create_objects(args.db_name)

  results = db.getOpenPorts(args.target)
  if len(results) != 0:
    clean_results = [[str(item) if item is None else item for item in row] for row in results]
    print(f"\n[*] Port scan results for {args.target}:")
    head = ["Port", "Status", "Service Name", "Service Version"]
    print(tabulate(clean_results, headers=head, tablefmt="grid", maxcolwidths=[None, None, 30, None]))

  results = db.getOSGuesses(args.target)
  if len(results) == 0:
    print(f"\nNo OS guesses found for this host.")
    return
  print(f"\n[*] Os Guesses for {args.target}:")
  head = ["OS Name", "Method"]
  clean_results = [[str(item) if item is None else item for item in row] for row in results]
  print(tabulate(clean_results, headers=head, tablefmt="grid", maxcolwidths=[None, None]))

def run_scan_port(args):
  # --- Validate input
  message, obj = classify_target(args.target)
  if message != "SINGLE_IP":
    print("[!] Error: Invalid target")
  
  db, hd, pd, sd = create_objects(args.db_name)
  
  if not db.getHostId(args.target):
    db.insertHost(args.target)

  r = hd.icmp_ping(args.target)
  if len(r) == 0:
    print(f"[!] Warning: Host {args.target} is not responding to ICMP ping. It might be down or blocking ICMP packets.")
  # ['SYN', 'NULL', 'XMAS', 'FIN', 'ACK', "HTTP-PROBE", "VERSION"]
  if args.scan_type == "SYN":
    pd.syn_scan(args.target, args.port)
  elif args.scan_type == "NULL":
      pd.null_scan(args.target, args.port)
  elif args.scan_type == "FIN":
      pd.fin_scan(args.target, args.port)
  elif args.scan_type == "XMAS":
      pd.xmas_scan(args.target, args.port)
  elif args.scan_type == "ACK":
      pd.ack_scan(args.target, args.port)
  elif args.scan_type == "HTTP-PROBE":
      sd.http_version_probe(args.target, args.port)
  elif args.scan_type == "VERSION":
      sd.version_scan(args.target, args.port)

  run_show_command(args)

  
def run_scan_host(args):  
  # --- Validate input
  message, obj = classify_target(args.target)
  if message == "INVALID":
    print("[!] Error: Invalid target")

  db, hd, pd, sd = create_objects(args.db_name)

  if args.scan_type == "ARP":
    active_hosts = hd.arp_ping(args.target)
  elif args.scan_type == "ICMP-PING":
    active_hosts = hd.icmp_ping(args.target)
  elif args.scan_type == "UDP":
    active_hosts = hd.udp_ping(args.target, args.port)
  elif args.scan_type == "TCP-ACK":
    active_hosts = hd.tcp_ack_ping(args.target, args.port)

  print(f"Active hosts:")
  for host in active_hosts:
    if not db.getHostId(host):
      db.insertHost(host)
    print(host)

def parse_args():
  parser = argparse.ArgumentParser(
    description="Program of network scanning and enumeration techniques, including host discovery, port scanning, and service enumeration."
  )

  parser.add_argument("--db_name", type=str, default="scan.db", 
          help="Name of the database file to use for storing scan results")
  subparsers = parser.add_subparsers(title="Available Commands", dest="command", required=True)
    
  # --- SUBCOMMAND: show ---
  parser_show = subparsers.add_parser('show', help="Display scan information about a target")
  parser_show.add_argument('--target', required=False, help="Target IP")
  parser_show.add_argument('--hosts', required=False, help="If set to true it will show a table with hosts discovered")

  # --- SUBCOMMAND: scan-ports ---
  parser_ports = subparsers.add_parser('scan-ports', help="Perform port scans to a single target")
  parser_ports.add_argument("--target", type=str, required=True,
          help="Target IP (e.g. '192.168.1.1')")
  parser_ports.add_argument("--port", type=str, required=True,
          help="Target port or port range (e.g. '80', '20-100')")
  parser_ports.add_argument("--PING", type=bool, default=True, 
          help="Whether to perform a ping first, if set to false it will skip host discovery ping")
  choices = ['SYN', 'NULL', 'XMAS', 'FIN', 'ACK', "HTTP-PROBE", "VERSION"]
  parser_ports.add_argument("--scan_type", choices=choices, required=True, type=str, default='SYN', 
          help="Type of scan to perform")
  
  # --- SUBCOMMAND: scan-hosts ---
  parser_hosts = subparsers.add_parser('scan-hosts', help="Perform port scans to a single target")
  parser_hosts.add_argument("--target", type=str, required=True,
          help="Target IP or CIDR network to scan (e.g. '192.168.1.1' or '192.168.1.0/24')")
  choices = [ "ARP", "ICMP-PING", "UDP", "TCP-ACK"]
  parser_hosts.add_argument("--scan_type", choices=choices, required=True, type=str, default='SYN', 
          help="Type of scan to perform")
  parser_hosts.add_argument("--port", type=int, default=0,
          help="Target port (Only for TCP-ACK, TCP-CONN and UDP)")

  return parser

def create_objects(dbname):
  # Instance necessary objects
  db = DBManager(dbname)
  host_disc = HostDiscovery(db)
  port_disc = PortDiscovery(db)
  service_disc = ServiceDiscovery(db, host_disc, port_disc)

  return db, host_disc, port_disc, service_disc

def main(args=None):
  parser = parse_args()
  args = parser.parse_args(args)
  if args.command == "show":
    run_show_command(args)
  elif args.command == "scan-hosts":
    disable_os_rst() # Disable OS RST packets to avoid interference with our scans
    run_scan_host(args)
    enable_os_rst() # Re-enable OS RST packets after the scan is done
  elif args.command == "scan-ports":
    disable_os_rst() # Disable OS RST packets to avoid interference with our scans
    run_scan_port(args)
    enable_os_rst() # Re-enable OS RST packets after the scan is done

if __name__ == "__main__":
  main()
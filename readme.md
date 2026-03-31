# PyNetRecon - Network Scanning Tool

## Overview

PyNetRecon is a comprehensive network scanning tool developed in Python for penetration testing purposes. This tool was created as a Master's degree final project and provides a flexible framework for network discovery, port scanning, service detection, and OS fingerprinting.

## Features

- **Host Discovery**: Multiple techniques including ICMP ping, TCP SYN ping, UDP ping, and ARP discovery
- **Port Scanning**: TCP SYN scans, connection scans, and various stealth scanning techniques
- **Service Detection**: Banner grabbing and service version detection using Nmap-style pattern matching
- **OS Fingerprinting**: TTL-based OS detection and service banner analysis
- **Firewall Evasion**: NULL, FIN, XMAS, and ACK scans for bypassing firewall rules
- **Database Storage**: SQLite backend for storing scan results persistently
- **Concurrent Scanning**: Multi-threaded implementation for faster scanning
- **HTTP Service Detection**: Specialized probing for web services

## Installation

### Prerequisites
- Python 3.6+
- Scapy library
- Requests library
- Nmap service probes database (typically located at /usr/share/nmap/nmap-service-probes)

### Setup
The setup it is pretty straight forward just install dependencies and run

1. Clone the repository:
```bash
git clone https://github.com/your-username/pynetrecon.git
cd pynetrecon
```

2. Install required dependencies:
```bash
pip install scapy requests
```

3. Run tool with sudo
~~~bash
sudo python netrecon.py --help
~~~

## Usage

To use the tool a simple CLI was developed, and you can provide the "--help" flag. It includes three main commands; scan-hosts, scan-ports and show. The main usage is the following.

~~~bash
$ ./netrecon.py --help
usage: netrecon.py [-h] [--db_name DB_NAME] {show,scan-ports,scan-hosts} ...

Program of network scanning and enumeration techniques, including host discovery, port scanning, and service
enumeration.

options:
  -h, --help            show this help message and exit
  --db_name DB_NAME     Name of the database file to use for storing scan results

Available Commands:
  {show,scan-ports,scan-hosts}
    show                Display scan information about a target
    scan-ports          Perform port scans to a single target
    scan-hosts          Perform port scans to a single target
~~~

### Usage of show

~~~bash
$ ./netrecon.py show --help
usage: netrecon.py show [-h] [--target TARGET] [--hosts HOSTS]

options:
  -h, --help       show this help message and exit
  --target TARGET  Target IP
  --hosts HOSTS    If set to true it will show a table with hosts discovered
~~~

### Usage of scan-hosts

~~~bash
$ ./netrecon.py scan-hosts --help
usage: netrecon.py scan-hosts [-h] --target TARGET --scan_type {ARP,ICMP-PING,UDP,TCP-ACK} [--port PORT]

options:
  -h, --help            show this help message and exit
  --target TARGET       Target IP or CIDR network to scan (e.g. '192.168.1.1' or '192.168.1.0/24')
  --scan_type {ARP,ICMP-PING,UDP,TCP-ACK}
                        Type of scan to perform
  --port PORT           Target port (Only for TCP-ACK, TCP-CONN and UDP)
~~~

### Usage of scan-ports

~~~bash
$ ./netrecon.py scan-ports --help
usage: netrecon.py scan-ports [-h] --target TARGET --port PORT [--PING PING]
                              --scan_type {SYN,NULL,XMAS,FIN,ACK,HTTP-PROBE,VERSION}

options:
  -h, --help            show this help message and exit
  --target TARGET       Target IP (e.g. '192.168.1.1')
  --port PORT           Target port or port range (e.g. '80', '20-100')
  --PING PING           Whether to perform a ping first, if set to false it will skip host discovery ping
  --scan_type {SYN,NULL,XMAS,FIN,ACK,HTTP-PROBE,VERSION}
                        Type of scan to perform
~~~

## Project Structure

```bash
pynetrecon/
├── netrecon.py            # CLI of the tool
├── host_discovery.py      # Host discovery techniques
├── port_discovery.py      # Port scanning methods
├── service_discovery.py   # Service detection and banner grabbing
├── db_operations.py       # Database management class
├── create_db.sql          # Database schema
├── configure_ports.sh     # IPTables configuration script
└── unit_tests.py          # Unit tests cases
```

## Technical Details

### Host Discovery Techniques
- ICMP Echo Request (Ping)
- TCP SYN Ping (to specified ports)
- UDP Ping (with ICMP response analysis)
- ARP Ping (for local network discovery)

### Port Scanning Methods
- TCP SYN Scan (Stealth scan)
- TCP Connect Scan (Full handshake)
- NULL, FIN, XMAS Scans (Firewall evasion)
- ACK Scan (Firewall mapping)

### Service Detection
- Banner grabbing from open ports
- HTTP header analysis for web servers
- Version extraction from service responses

### OS Fingerprinting
- Initial TTL analysis for OS detection
- Service banner analysis for OS clues

## Limitations

1. Requires root privileges for raw socket operations
2. IPTables configuration needed for proper TCP handshake manipulation
3. Service detection depends on Nmap's pattern database

## Future Enhancements

- Graphical user interface
- Report generation in multiple formats
- API for integration with other tools

## License

This project is created for academic purposes as part of a Master's degree program. Please ensure you have proper authorization before scanning any networks.

## Author

Developed as a Master's thesis project in Penetration Testing by Camilo Flores
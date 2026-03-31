#!/usr/bin/python
import codecs
import socket
from db_operations import DBManager
from host_discovery import HostDiscovery
from port_discovery import PortDiscovery, concurrent_scan
from pydantic import BaseModel, Field
import re
import requests
from scapy.all import IP, TCP, Raw, sr1, send, sniff, TCP_client, conf
from typing import List, Optional

conf.verb = 0

class NmapProbe(BaseModel):
  protocol: str
  name: str
  probe_string: bytes
  ports: List[int] = Field(default_factory=list)
  sslports: List[int] = Field(default_factory=list)
  rarity: int = 7 # Default rarity per Nmap specs
  fallback: Optional[str] = None
  matches: List[str] = Field(default_factory=list)


class ServiceDiscovery:
  def __init__(self, db_manager: DBManager, hd: HostDiscovery, 
               pd: PortDiscovery):
    self.db = db_manager
    self.hd = hd
    self.pd = pd

  @staticmethod
  def probe_generator(filepath: str = "/usr/share/nmap/nmap-service-probes"):
    """Generates NmapProbe objects one by one from the probes file."""
    
    # Nmap files can sometimes contain non-UTF-8 bytes in the raw probe strings
    with open(filepath, 'r', encoding='latin-1') as file:
      current_probe = {}
      
      for line in file:
        line = line.strip()
        
        # Ignore comments and empty lines
        if not line or line.startswith('#'):
          continue
            
        # A new probe block begins
        if line.startswith('Probe '):
          # If we were already building a probe, yield it before starting the new one
          if current_probe:
            yield NmapProbe(**current_probe)
          
          # Start fresh for the new probe
          parts = line.split(' ', 3)
          protocol, name, probe_string = parts[1], parts[2], parts[3]
          probe_string = codecs.decode(probe_string[2:-1], 'unicode_escape').encode('latin-1')
          current_probe = {
            'protocol': protocol,
            'name': name,
            'probe_string': probe_string,
            'matches': []
          }
              
        # Parse attributes belonging to the current probe block
        elif current_probe:
          if line.startswith('ports '):
            port_str = line.split(' ')[1]
            current_probe['ports'] = PortDiscovery.parse_range(port_str)
          elif line.startswith('sslports '):
            port_str = line.split(' ')[1]
            current_probe['sslports'] = PortDiscovery.parse_range(port_str)
          elif line.startswith('rarity '):
            current_probe['rarity'] = int(line.split(' ')[1])
          elif line.startswith('fallback '):
            current_probe['fallback'] = line.split(' ')[1]
          elif line.startswith('match '):
            current_probe['matches'].append(line)

      # Don't forget to yield the very last probe in the file!
      if current_probe:
        yield NmapProbe(**current_probe)

  @staticmethod
  def parse_nmap_probe_line(line, match):
    """
    line: línea del archivo nmap-service-probes (ya match del banner)
    match: el objeto re.Match de tu banner grabbing previo
    """
    pattern = re.compile(r'([a-z]+)/([^/]*)/')
    result = {}
    for m in pattern.finditer(line):
      key = m.group(1)
      value = m.group(2).strip()

      # Reemplaza $1, $2, ... con los grupos del match
      def replace_group_var(matchobj):
        idx = int(matchobj.group(1))
        return match.group(idx)
      value = re.sub(r'\$(\d+)', replace_group_var, value)

      # cpe puede aparecer varias veces
      if key.startswith("cpe"):
        if "cpe" not in result:
          result["cpe"] = []
        result["cpe"].append(value)
      else:
        result[key] = value

    return result

  @concurrent_scan
  def version_scan(self, ip, port):
    probe_iterator = self.probe_generator()
    # This will allways be the NULL probe
    cur_probe = next(probe_iterator)
    banner, ack = self.hd.tcp_connection(ip, port, con_scan=True)
    while not banner or not banner.haslayer(Raw):
      # If we don't get a banner, it means that the server did not reply with a welcome banner after
      # the 3-way handshake, so we need to send a probe
      for cur_probe in probe_iterator:
        # iterate until we find a probe that matches the port that we are scanning
        if port in cur_probe.ports or port in cur_probe.sslports:
          break
      if not banner:
        # Now we send the probes with scapy TCP Automaton, so that it handles the TCP state machine for us.
        # sock = TCP_client.tcplink(Raw, ip, port)
        # sock.send(cur_probe.probe_string)
        # banner = sock.recv(1024)
        try:
          with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(5) 
            s.connect((ip, port)) 
            s.sendall(cur_probe.probe_string) 
            banner = s.recv(1024)
            banner = IP()/TCP()/Raw(load=banner)
        except TimeoutError:
          banner = None
        except ConnectionResetError:
          return None
        finally:
          s.close()
      else:
        # If we got a banner now we can compare it with the regexes
        break
          
    # At this point we should have a banner
    try:
      payload = banner[Raw].load.decode()
    except Exception as e:
      return None

    match_pattern = r'match\s+(\S+)\s+m(.*$)'
    for match_line in cur_probe.matches:
      match_1 = re.match(match_pattern, match_line)
      if not match_1:
        # In theory this should always match, Im putting this just to verify nothing weird happens
        raise ValueError(f"Invalid match line format: {match_line}")

      else:
        service = match_1.group(1)
        regex = match_1.group(2)
        delimiter = regex[0]
        field_list = regex.split(delimiter)
        service_pattern = field_list[1]
        versionInfo = field_list[2]
        service_pattern_bytes = service_pattern
        srv_patrn_bytes_compiled = re.compile(service_pattern_bytes)
        service_match = srv_patrn_bytes_compiled.match(payload)

        if service_match:
          vinfo_dict = self.parse_nmap_probe_line(versionInfo, service_match)
          # version_string = f"{service}\t{vinfo_dict.get('p', '')} {vinfo_dict.get('v', '')}"
          version_string = f"{vinfo_dict.get('p', '')} {vinfo_dict.get('v', '')}"
          self.db.enterServiceInfo(ip, port, service, version_string, 
                                         banner=payload)
          if "o" in vinfo_dict:
            self.db.enterOSGuess(ip, vinfo_dict["o"], method="From service detection", 
                                 notes=f"banner-{service}")
          return version_string

  def http_version_probe(self, ip, port, timeout=5):
    """
    Performs an HTTP GET request using requests and tries to guess the web server version from headers.
    Returns the server/version string if found, else None.
    """
    url = f"http://{ip}:{port}/"
    info = ""
    try:
      response = requests.get(url, timeout=timeout)
      server_header = response.headers.get("Server")
      if server_header:
        # print(f"Discovered HTTP service on {ip}:{port} - Server: {server_header}")
        info += f"Server: {server_header} - "
        # return server_header
      # Optionally, check other headers for version info
      for header in ["X-Powered-By", "Via"]:
        if header in response.headers:
          # print(f"Additional info from {header}: {response.headers[header]}")
          info += f"{header}: {response.headers[header]} - "
          # return response.headers[header]
      if info:
        self.db.enterPortScanResult(ip, port, protocol = "tcp", scan_type = "HTTP-Probe", status = "Open", reason = "HTTP header analysis")
        self.db.enterServiceInfo(ip, port, service_name="http", service_version=info, banner=None)
      return info
    except Exception as e:
      print(f"Error probing HTTP service on {ip}:{port} - {e}")
      return None

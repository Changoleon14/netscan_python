#!/usr/bin/python
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import wraps
from db_operations import DBManager
from host_discovery import HostDiscovery
from scapy.all import TCP, IP, ICMP, sr, sr1, send, Raw


def concurrent_scan(func):
  @wraps(func)
  def wrapper(self, ip, prange="0-1023", max_threads=50, *args, **kwargs):
    futures = []
    executor = ThreadPoolExecutor(max_workers=max_threads)
    for port in PortDiscovery.parse_range(prange):
      futures.append(executor.submit(func, self, ip, port, *args, **kwargs))

    for future in as_completed(futures, timeout=300):
      result = future.result()
    return
  return wrapper

class PortDiscovery:
  def __init__(self, db_manager: DBManager, max_threads=50, timeout=2, 
               retry_count=1, hd: HostDiscovery = None):
    self.db = db_manager
    self.max_threads = max_threads
    self.timeout = timeout
    self.retry_count = retry_count
    if hd is not None:
      self.hd = hd
    else:
      self.hd = HostDiscovery(db_manager)

  @staticmethod
  def parse_range(prange: str):
    """Parse a port range string and yield individual port numbers."""
    pranges = prange.split(",")
    for prange in pranges:
      if "-" in prange:
        begin, end = map(int, prange.split("-"))
        yield from range(begin, end + 1)
      else:
        yield int(prange)
  
  @concurrent_scan
  def syn_scan(self, ip, port):
    result = self.hd.tcp_syn_ping(ip, port)
    replied, unans = result
      
    if not replied:
      sent = unans[0]
    else:
      sent, answer = replied[0]
    port = sent.dport

    # Process results here
    if not replied:
      # This means no response meaning filtered
      self.db.enterPortScanResult(ip, port, scan_type="SYN", status="Filtered", 
                                  reason="no-response")
    for sent, answer in replied:
      if answer.haslayer(TCP):
        tcp_layer = answer.getlayer(TCP)
        if tcp_layer.flags == 0x4: # rst
          # This means the port is closed
          self.db.enterPortScanResult(ip, port, scan_type="SYN", status="Closed", 
                                    reason="tcp-reset")
        elif tcp_layer.flags == 0x12: # syn-ack
          # This means the port is open
          self.db.enterPortScanResult(ip, port, scan_type="SYN", status="Open", 
                                    reason="tcp-syn-ack")
        elif tcp_layer.flags == 0x14: # rst-ack
          # This means the port is closed
          # print(f"tcp_layer.flags: {tcp_layer.flags} - {type(tcp_layer.flags)}")
          self.db.enterPortScanResult(ip, port, scan_type="SYN", status="Closed", 
                                    reason="tcp-rst")

      elif answer.haslayer(ICMP):
        icmp_layer = answer.getlayer(ICMP)
        # Códigos que indican "filtrado"
        # ICMP type = 3 (Destination Unreachable)
        # Códigos (code):
        #   1 → Host unreachable
        #   2 → Protocol unreachable
        #   3 → Port unreachable
        #   9 → Communication with destination administratively prohibited
        #   10 → Host administratively prohibited
        #   13 → Communication administratively filtered
        if icmp_layer.type == 3 and icmp_layer.code in [1, 2, 3, 9, 10, 13]:
          # This means the port is filtered
          self.db.enterPortScanResult(ip, port, scan_type="SYN", status="Filtered", 
                                    reason="icmp-unreachable")

  # ------------------------------------------------------------------------------
  # Firewall evation part
  # ------------------------------------------------------------------------------

  @concurrent_scan
  def null_scan(self, ip, port=0):
    pkt = IP(dst=ip) / TCP(sport=HostDiscovery.custRandshort(), dport=port, flags=0x0)
    resp, unans = sr(pkt, timeout=self.timeout, verbose=0, retry=self.retry_count)

    if not resp:
      self.db.enterPortScanResult(ip, port, scan_type="NULL", status="Open|Filtered", 
                                  reason="null-scan-no-response")
      return False
    else:
      answer = resp[0][1]
      if answer.haslayer(TCP) and answer[TCP].flags == "R":
        self.db.enterPortScanResult(ip, port, scan_type="NULL", status="closed", 
                                    reason="null-scan-tcp-reset")
      elif answer.haslayer(ICMP):
        icmp_layer = answer.getlayer(ICMP)
        # Códigos que indican "filtrado"
        # ICMP type = 3 (Destination Unreachable)
        # Códigos (code):
        #   1 → Host unreachable
        #   2 → Protocol unreachable
        #   3 → Port unreachable
        #   9 → Communication with destination administratively prohibited
        #   10 → Host administratively prohibited
        #   13 → Communication administratively filtered
        if icmp_layer.type == 3 and icmp_layer.code in [1, 2, 3, 9, 10, 13]:
          # This means the port is filtered
          self.db.enterPortScanResult(ip, port, scan_type="NULL", status="filtered", 
                                      reason="null-scan-icmp-unreachable")
    return resp

  @concurrent_scan
  def fin_scan(self, ip, port=0):
    pkt = IP(dst=ip) / TCP(sport=HostDiscovery.custRandshort(), dport=port, flags="F")
    resp, unans = sr(pkt, timeout=self.timeout, verbose=0, retry=self.retry_count)

    if not resp:
      self.db.enterPortScanResult(ip, port, scan_type="FIN", status="Open|Filtered", 
                                  reason="fin-scan-no-response")
      return False
    else:
      answer = resp[0][1]
      if answer.haslayer(TCP) and answer[TCP].flags == "R":
        self.db.enterPortScanResult(ip, port, scan_type="FIN", status="Closed", 
                                    reason="fin-scan-tcp-reset")
      elif answer.haslayer(ICMP):
        icmp_layer = answer.getlayer(ICMP)
        # Códigos que indican "filtrado"
        # ICMP type = 3 (Destination Unreachable)
        # Códigos (code):
        #   1 → Host unreachable
        #   2 → Protocol unreachable
        #   3 → Port unreachable
        #   9 → Communication with destination administratively prohibited
        #   10 → Host administratively prohibited
        #   13 → Communication administratively filtered
        if icmp_layer.type == 3 and icmp_layer.code in [1, 2, 3, 9, 10, 13]:
          # This means the port is filtered
          self.db.enterPortScanResult(ip, port, scan_type="FIN", status="Filtered", 
                                      reason="fin-scan-icmp-unreachable")
    return resp

  @concurrent_scan
  def xmas_scan(self, ip, port=0):
    pkt = IP(dst=ip) / TCP(sport=HostDiscovery.custRandshort(), dport=port, flags="FPU")
    resp, unans = sr(pkt, timeout=self.timeout, verbose=0, retry=self.retry_count)

    if not resp:
      self.db.enterPortScanResult(ip, port, scan_type="XMAS", status="Open|Filtered", 
                                  reason="xmas-scan-no-response")
      return False
    else:
      answer = resp[0][1]
      if answer.haslayer(TCP) and answer[TCP].flags == "R":
        self.db.enterPortScanResult(ip, port, scan_type="XMAS", status="closed", 
                                    reason="xmas-scan-tcp-reset")
      elif answer.haslayer(ICMP):
        icmp_layer = answer.getlayer(ICMP)
        # Códigos que indican "filtrado"
        # ICMP type = 3 (Destination Unreachable)
        # Códigos (code):
        #   1 → Host unreachable
        #   2 → Protocol unreachable
        #   3 → Port unreachable
        #   9 → Communication with destination administratively prohibited
        #   10 → Host administratively prohibited
        #   13 → Communication administratively filtered
        if icmp_layer.type == 3 and icmp_layer.code in [1, 2, 3, 9, 10, 13]:
          # This means the port is filtered
          self.db.enterPortScanResult(ip, port, scan_type="XMAS", status="filtered", 
                                    reason="xmas-scan-icmp-unreachable")
    return resp

  @concurrent_scan
  def ack_scan(self, ip, port=0):
    pkt = IP(dst=ip) / TCP(sport=HostDiscovery.custRandshort(), dport=port, flags="A")
    resp, unans = sr(pkt, timeout=self.timeout, verbose=0, retry=self.retry_count)

    if not resp:
      self.db.enterPortScanResult(ip, port, scan_type="ACK", status="Filtered", 
                                  reason="ack-scan-no-response")
      return False
    else:
      answer = resp[0][1]
      if answer.haslayer(TCP) and answer[TCP].flags == "R":
        self.db.enterPortScanResult(ip, port, scan_type="ACK", status="No-filtered", 
                                    reason="ack-scan-tcp-reset")
      elif answer.haslayer(ICMP):
        icmp_layer = answer.getlayer(ICMP)
        # Códigos que indican "filtrado"
        # ICMP type = 3 (Destination Unreachable)
        # Códigos (code):
        #   1 → Host unreachable
        #   2 → Protocol unreachable
        #   3 → Port unreachable
        #   9 → Communication with destination administratively prohibited
        #   10 → Host administratively prohibited
        #   13 → Communication administratively filtered
        if icmp_layer.type == 3 and icmp_layer.code in [1, 2, 3, 9, 10, 13]:
          # This means the port is filtered
          self.db.enterPortScanResult(ip, port, scan_type="ACK", status="filtered", 
                                      reason="ack-scan-icmp-unreachable")
    return resp
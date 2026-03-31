#!/usr/bin/python

"""
Host Discovery Script

This script is used to discover hosts in a network
"""

# --- Imports
from scapy.all import TCP, IP, ICMP, ARP, Ether, sr1, srp, sr, send, conf, L3RawSocket, UDP
from scapy.all import RandNum
from db_operations import DBManager
# conf.L3socket = L3RawSocket 

class HostDiscovery:
  def __init__(self, db_manager):
    self.db = db_manager
    self.RETRY_COUNT = 1
    self.TIMEOUT = 2

  @staticmethod
  def custRandshort(start=60000, end=65000) -> int:
    # we will only use this 1000 ports, for more info about why take a look into 
    # configure_ports.sh
    return RandNum(start, end)

  # ------------------------------------------------------------------------------
  # Host Discovery Methods
  # ------------------------------------------------------------------------------

  """
  Que es Arp Ping?
  ARP Ping es un método para descubrir hosts activos en una red local enviando solicitudes ARP.
  A diferencia de los pings ICMP tradicionales, que pueden ser bloqueados por firewalls, 
  las solicitudes ARP son esenciales para la comunicación en redes Ethernet y, por lo tanto, 
  suelen ser respondidas por los dispositivos activos.
  Esto hace que ARP Ping sea una herramienta efectiva para identificar dispositivos en una red local.

  Lo que hace el protocolo ARP:
  El Protocolo de Resolución de Direcciones (ARP) es un protocolo de red utilizado para mapear 
  direcciones IP a direcciones MAC en una red local. Cuando un dispositivo quiere comunicarse 
  con otro dispositivo en la misma red, necesita conocer la dirección MAC del destinatario. 
  Si el dispositivo no conoce la dirección MAC correspondiente a una dirección IP específica,
  envía una solicitud ARP en la red. El dispositivo que posee la dirección IP solicitada responde 
  con su dirección MAC, permitiendo así la comunicación directa entre los dos dispositivos.

  la direccion destino es ff:ff:ff:ff:ff:ff (broadcast) ya que no sabemos quien respondera

  el ip_range puede ser una ip individual o un rango con el formato CIDR 
  (por ejemplo, 192.168.1.0/24).

  lo que hace srp:
  La función srp() en Scapy se utiliza para enviar y recibir paquetes a nivel de enlace de datos 
  (capa 2 del modelo OSI). Su nombre significa "send and receive packets". Y es packets porque asi
  se les llama a los datos en la capa 2.
  mientras que en la capa 3 (IP) se les llama datagramas y en la capa 4 (TCP/UDP) se les llama 
  segmentos, por otro lado en la capa 1 (fisica) se habla de bits y bytes.
  """
  def arp_ping(self, ip_range: str) -> None:
    active_hosts = []
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip_range)
    SndRcvList, PacketList = srp(pkt, timeout=5, verbose=0, retry=self.RETRY_COUNT)
    for sent, received in SndRcvList:
      # print(f"Host {received.psrc} está activo (MAC: {received.hwsrc})")
      active_hosts.append(received.psrc)
    return active_hosts

  def guess_os_from_ttl(self, IP, ttl_observed):
    if ttl_observed is None:
      return False

    # Inicial TTL values commonly used by different operating systems
    ttl_guesses = {
      64: "Linux/Unix",
      128: "Windows",
      255: "Cisco/Network device/BSD"
    }

    # Search for the closest TTL guess based on the observed TTL
    closest_ttl = min(ttl_guesses.keys(), key=lambda ref: abs(ref - ttl_observed))
    os_guess = ttl_guesses[closest_ttl]

    if not self.db.getHostId(IP):
      self.db.insertHost(IP)
    self.db.enterOSGuess(IP, os_guess, method="PING TTL", 
                              notes=f"Observed TTL: {ttl_observed}")

    return True
  
  """
  Este es el clasico ping, es como hacer un ping en la terminal
  """
  def icmp_ping(self, ip: str) -> list:
    pkt = IP(dst=ip) / ICMP()
    resp, unans = sr(pkt, timeout=self.TIMEOUT, verbose=0, retry=self.RETRY_COUNT)
    active_hosts = []
    for sent, received in resp:
      # resp.summary(lambda s,r: r.sprintf("%IP.src% is alive"))
      ttl = received.ttl
      self.guess_os_from_ttl(ip, ttl)
      active_hosts.append(received.src)
    
    return list(set(active_hosts))

  """
  From Scapy Documentation:
  'In cases where ICMP echo requests are blocked, we can still use various TCP 
  Pings such as TCP SYN Ping. Any response to our probes will indicate a live 
  host.'

  In this case I will try to do a TCP syn, in which I have to respond a rst to the syn-ack
  """
  def tcp_syn_ping(self, ip, port=80):
    pkt = IP(dst=ip) / TCP(sport=self.custRandshort(), dport=port, flags='S')
    resp, unans = sr(pkt, timeout=self.TIMEOUT, verbose=0, retry=self.RETRY_COUNT)
    
    # If resp is empty this loop wont run
    for sent, answer in resp:
      if answer.haslayer(TCP) and answer[TCP].flags == 0x12: #syn-ack
        sport = sent.getlayer(TCP).sport
        send(IP(dst=ip)/TCP(sport=sport, dport=port, flags='R', ack=answer[TCP].ack), verbose=0)
    
    return resp, unans

  # ------------------------------------------------------------------------------
  # Host Discovery Methods
  # ------------------------------------------------------------------------------

  """
  Rules for the tcp sequence numbers
  .____________________________________________________________________________________.
  | Tipo de paquete | `SEQ`                    | `ACK`                                 |
  | --------------- | ------------------------ | ------------------------------------- |
  | **SYN**         | Número aleatorio inicial | 0 o ausente (no hay datos aún)        |
  | **SYN-ACK**     | Número aleatorio         | `SEQ del SYN + 1`                     |
  | **ACK**         | `SEQ anterior + 1`       | `SEQ del SYN-ACK + 1`                 |
  | **PSH-ACK**     | `SEQ` = último enviado   | `ACK` = último recibido + tamaño data |
  |------------------------------------------------------------------------------------|

  .__________________________________________________________.
  | Evento               | `SEQ`         | `ACK`             |
  | -------------------- | ------------- | ----------------- |
  | `SYN`                | `X`           | –                 |
  | `SYN-ACK`            | `Y`           | `X+1`             |
  | `ACK`                | `X+1`         | `Y+1`             |
  | `PSH-ACK (con data)` | `X+1` (mismo) | `Y+1`             |
  | `ACK` (respuesta)    | `Y+1`         | `X+1 + len(data)` |
  |----------------------------------------------------------|
  """

  def tcp_connection(self, ip, port=80, con_scan = True):
    sport = self.custRandshort()
    syn = IP(dst=ip) / TCP(sport=sport, dport=port, flags='S', seq = 1000)
    # synack
    synack = sr1(syn, timeout=self.TIMEOUT, verbose=0, retry=self.RETRY_COUNT)
    if not synack:
      return False
    if synack[TCP].flags == 0x12: #syn-ack
      self.db.enterPortScanResult(ip, port, protocol="tcp", scan_type="SYN", status="Open", reason="tcp-syn-ack")
      sport = synack.getlayer(TCP).dport
      # Send final ACK (of the 3-way handshake)
      ack = TCP(sport=sport, dport=port, flags='A',seq=synack[TCP].ack, ack=synack[TCP].seq + 1)
      banner = sr1(IP(dst=ip)/ack, verbose=0, timeout=5)
    # elif synack[TCP].flags == "R" or synack[TCP].flags == "RA":
    elif synack[TCP].flags & 0x04:  # RST
      self.db.enterPortScanResult(ip, port, protocol="tcp", scan_type="SYN", status="Closed", reason="tcp-conn-rst")
      return False

    if con_scan:
      send(IP(dst=ip)/TCP(sport=sport, dport=port, flags='R', seq=ack.seq, ack=ack.ack), verbose=0)
      pass

    return banner, ack

  def tcp_ack_ping(self, ip, port=80):
    pkt = IP(dst=ip) / TCP(sport=self.custRandshort(), dport=port, flags='A')
    resp, unans = sr(pkt, timeout=self.TIMEOUT, verbose=0, retry=self.RETRY_COUNT)
    active_hosts = []
    # If resp is empty this loop wont run
    for sent, answer in resp:
      active_hosts.append(answer.src)
      if answer.haslayer(TCP) and answer[TCP].flags == 0x12:
        send(IP(dst=ip)/TCP(dport=port, flags='R'), verbose=0)
    return active_hosts

  """
  If all else fails there is always UDP Ping which will produce ICMP Port unreachable errors from live
  hosts. Here you can pick any port which is most likely to be closed, such as port 0:

  ans, unans = sr( IP(dst="192.168.*.1-10")/UDP(dport=0) )
  Once again, results can be collected with this command:

  ans.summary( lambda s,r : r.sprintf("%IP.src% is alive") )
  """
  def udp_ping(self, ip, port=0):
    pkt = IP(dst=ip) / UDP(sport=self.custRandshort(), dport=port)
    resp, unans = sr(pkt, timeout=self.TIMEOUT, verbose=0, retry=self.RETRY_COUNT)
    active_hosts = []
    for sent, received in resp:
      active_hosts.append(received.src)
    return active_hosts

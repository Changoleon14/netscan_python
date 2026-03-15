#!/usr/bin/python

# Python imports
import http.server
import os
import threading
import unittest

# My imports
from db_operations import DBManager
from host_discovery import HostDiscovery
from port_discovery import PortDiscovery
from service_discovery import ServiceDiscovery

TOP_PORT = 55000
BOTTOM_PORT = 50000


class TestDBManager(unittest.TestCase):
  def setUp(self):
    self.test_db_name = "test_scan.db"
    self.test_db = DBManager(self.test_db_name)

  def tearDown(self):
    self.test_db.clear_all()
    self.test_db.close()

  def test_DBSchema(self):
    # Check if tables exist
    self.test_db.cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = [row[0] for row in self.test_db.cursor.fetchall()]
    expected_tables = ["hosts", "ports", "host_ports", "scan_results", "os_guesses"]
    for table in expected_tables:
      self.assertIn(table, tables)

    # verify columns in hosts table
    self.test_db.cursor.execute("PRAGMA table_info(hosts)")
    columns = [row[1] for row in self.test_db.cursor.fetchall()]
    expected_columns = ["id", "ip", "hostname", "timestamp"]
    for column in expected_columns:
      self.assertIn(column, columns)

    # verify columns in ports table
    self.test_db.cursor.execute("PRAGMA table_info(ports)")
    columns = [row[1] for row in self.test_db.cursor.fetchall()]
    expected_columns = ["id", "port", "protocol"]
    for column in expected_columns:
      self.assertIn(column, columns)

    # verify columns in host_ports table
    self.test_db.cursor.execute("PRAGMA table_info(host_ports)")
    columns = [row[1] for row in self.test_db.cursor.fetchall()]
    expected_columns = ["id", "host_id", "port_id"]
    for column in expected_columns:
      self.assertIn(column, columns)

    # verify columns in scan_results table
    self.test_db.cursor.execute("PRAGMA table_info(scan_results)")
    columns = [row[1] for row in self.test_db.cursor.fetchall()]
    expected_columns = ["id", "host_port_id", "scan_type", "status", "reason", "service_name", 
                        "service_version", "banner", "scan_time"]
    for column in expected_columns:
      self.assertIn(column, columns)

    # verify columns in os_guesses table
    self.test_db.cursor.execute("PRAGMA table_info(os_guesses)")
    columns = [row[1] for row in self.test_db.cursor.fetchall()]
    expected_columns = ["id", "host_id", "os_name", "method", "confidence", "notes", "timestamp"]
    for column in expected_columns:
      self.assertIn(column, columns)

  def test_enterPortScanResult(self):
    # Lets simulate that we executed a SYN scan on a target
    self.test_db.enterPortScanResult("192.168.1.1", 80, scan_type="SYN", status="Open", 
                                     reason="syn-ack")
    # Now we check if the data was correctly inserted
    self.test_db.cursor.execute("""
      SELECT h.ip, p.port, p.protocol, sr.scan_type, sr.status, sr.reason
      FROM hosts h join host_ports hp ON h.id = hp.host_id
      JOIN ports p ON hp.port_id = p.id
      JOIN scan_results sr ON hp.id = sr.host_port_id
      WHERE h.ip = ? AND p.port = ? AND p.protocol = ?
    """, ("192.168.1.1", 80, "tcp"))
    result = self.test_db.cursor.fetchone()
    self.assertIsNotNone(result)
    self.assertEqual(result[0], "192.168.1.1")
    self.assertEqual(result[1], 80)
    self.assertEqual(result[2], "tcp")
    self.assertEqual(result[3], "SYN")
    self.assertEqual(result[4], "Open")
    self.assertEqual(result[5], "syn-ack")

  def test_enterServiceInfo(self):
    # Simulate inserting service info for an open port
    self.test_db.enterPortScanResult("192.168.1.2", 80, scan_type="SYN", status="Open", 
                                     reason="syn-ack")
    self.test_db.enterServiceInfo("192.168.1.2", 80, "HTTP", "Apache/2.4.46", 
                                  banner="Apache/2.4.46 (Ubuntu)")
    
    # Now we check if the data was correctly inserted
    self.test_db.cursor.execute("""
      SELECT h.ip, p.port, p.protocol, sr.scan_type, sr.status, sr.reason, sr.service_name, 
             sr.service_version, sr.banner
      FROM hosts h join host_ports hp ON h.id = hp.host_id
      JOIN ports p ON hp.port_id = p.id
      JOIN scan_results sr ON hp.id = sr.host_port_id
      WHERE h.ip = ? AND p.port = ? AND p.protocol = ?
    """, ("192.168.1.2", 80, "tcp"))
    result = self.test_db.cursor.fetchone()
    self.assertIsNotNone(result)
    self.assertEqual(result[0], "192.168.1.2")
    self.assertEqual(result[1], 80)
    self.assertEqual(result[2], "tcp")
    self.assertEqual(result[3], "SYN")
    self.assertEqual(result[4], "Open")
    self.assertEqual(result[5], "syn-ack")
    self.assertEqual(result[6], "HTTP")
    self.assertEqual(result[7], "Apache/2.4.46")
    self.assertEqual(result[8], "Apache/2.4.46 (Ubuntu)")

  def test_enterOSGuess(self):
    # Simulate inserting an OS guess for a host
    self.test_db.enterPortScanResult("192.168.1.2", 80, scan_type="SYN", status="Open", 
                                     reason="syn-ack")
    self.test_db.enterOSGuess("192.168.1.2", "Linux", "PING TTL")
    # Now we check if the data was correctly inserted
    self.test_db.cursor.execute("""
      SELECT h.ip, og.os_name, og.method, og.confidence, og.notes
      FROM hosts h JOIN os_guesses og ON h.id = og.host_id
      WHERE h.ip = ?
    """, ("192.168.1.2",))
    result = self.test_db.cursor.fetchone()
    self.assertIsNotNone(result)
    self.assertEqual(result[0], "192.168.1.2")
    self.assertEqual(result[1], "Linux")
    self.assertEqual(result[2], "PING TTL")

  def test_rowCount(self):
    # Verify that row count is correct after inserting data
    self.test_db.cursor.execute("SELECT COUNT(*) FROM scan_results")
    initial_count = self.test_db.cursor.fetchone()[0]
    self.test_db.enterPortScanResult("192.168.1.3", 80, scan_type="SYN", status="Open", 
                                     reason="syn-ack")
    self.test_db.enterServiceInfo("192.168.1.3", 80, "HTTP", "Apache/2.4.46", 
                                  banner="Apache/2.4.46 (Ubuntu)")
    self.test_db.enterOSGuess("192.168.1.3", "Linux", "PING TTL")
    
    # After inserting one scan result, one service info and one OS guess, we should have 1 new row 
    # in scan_results
    self.test_db.cursor.execute("SELECT COUNT(*) FROM scan_results")
    final_count = self.test_db.cursor.fetchone()[0]
    self.assertEqual(final_count, initial_count + 1)


class TestHostDiscovery(unittest.TestCase):
  def setUp(self):
    self.test_db = DBManager("test_scan.db")
    self.hostDiscovery = HostDiscovery(self.test_db)

    # Another host needs to be set up, in this case I will use personal host
    self.target_ip = "192.168.238.1"
    self.nonexistent_ip = "192.168.238.184"

  def tearDown(self):
    self.test_db.clear_all()
    self.test_db.close()

  @unittest.skip("Already tested, skipping since it takes some time")
  def test_icmp_ping(self):
    # We will test that the ICMP ping correctly identifies the host as alive
    response = self.hostDiscovery.icmp_ping(self.target_ip)
    self.assertIsNotNone(response)
    self.assertTrue(len(response) > 0)
    
    # We will test that the ICMP ping correctly identifies a non-existent host as not alive
    response = self.hostDiscovery.icmp_ping(self.nonexistent_ip)
    self.assertIsNotNone(response)
    self.assertTrue(len(response) == 0)

  @unittest.skip("Already tested, skipping since it takes some time")
  def test_tcp_syn_ping(self):
    # We will test that the TCP SYN ping correctly identifies the host as alive
    resp, unans = self.hostDiscovery.tcp_syn_ping(self.target_ip, 80)
    self.assertIsNotNone(resp)
    self.assertEqual(len(resp) + len(unans), 1)
    
    # We will test that the TCP SYN ping correctly identifies a non-existent host as not alive
    resp, unans = self.hostDiscovery.tcp_syn_ping(self.nonexistent_ip, 80)
    self.assertIsNotNone(resp)
    self.assertEqual(len(resp), 0)

  def test_tcp_connection(self):
    # --- Test an open port ---
    # first we start a simple python HTTP server in the background
    local_ip = "127.0.0.1"
    server_port = int(self.hostDiscovery.custRandshort())
    server = http.server.HTTPServer((local_ip, server_port), http.server.SimpleHTTPRequestHandler)
    server_thread = threading.Thread(target=server.serve_forever)
    server_thread.daemon = True
    server_thread.start()

    # We will test that the TCP connection correctly identifies the host as alive and gets the banner
    self.hostDiscovery.tcp_connection(local_ip, server_port)
    # Now we check if the data was correctly inserted
    self.test_db.cursor.execute("""
      SELECT h.ip, p.port, p.protocol, sr.scan_type, sr.status, sr.reason
      FROM hosts h join host_ports hp ON h.id = hp.host_id
      JOIN ports p ON hp.port_id = p.id
      JOIN scan_results sr ON hp.id = sr.host_port_id
      WHERE h.ip = ? AND p.port = ? AND p.protocol = ?
    """, ("127.0.0.1", server_port, "tcp"))
    result = self.test_db.cursor.fetchone()
    
    self.assertIsNotNone(result)
    r_local_ip, r_port, r_protocol, r_scan_type, r_status, r_reason = result
    self.assertEqual(r_local_ip, "127.0.0.1")
    self.assertEqual(r_port, server_port)
    self.assertEqual(r_protocol, "tcp")
    self.assertEqual(r_scan_type, "SYN")
    self.assertEqual(r_status, "Open")
    self.assertEqual(r_reason, "syn-ack")

    server_thread.join(0.1)  # Stop the server thread after the test
    
    # --- Test a closed port ---
    closed_port = int(self.hostDiscovery.custRandshort())
    self.hostDiscovery.tcp_connection(local_ip, closed_port)
    # Now we check if the data was correctly inserted
    self.test_db.cursor.execute("""
      SELECT h.ip, p.port, p.protocol, sr.scan_type, sr.status, sr.reason
      FROM hosts h join host_ports hp ON h.id = hp.host_id
      JOIN ports p ON hp.port_id = p.id
      JOIN scan_results sr ON hp.id = sr.host_port_id
      WHERE h.ip = ? AND p.port = ? AND p.protocol = ?
    """, ("127.0.0.1", closed_port, "tcp"))
    result = self.test_db.cursor.fetchone()
    
    self.assertIsNotNone(result)
    r_local_ip, r_port, r_protocol, r_scan_type, r_status, r_reason = result
    self.assertEqual(r_local_ip, "127.0.0.1")
    self.assertEqual(r_port, closed_port)
    self.assertEqual(r_protocol, "tcp")
    self.assertEqual(r_scan_type, "SYN")
    self.assertEqual(r_status, "Closed")
    self.assertEqual(r_reason, "tcp-conn-rst")


class TestPortDiscovery(unittest.TestCase):
  def setUp(self):
    self.test_db = DBManager("test_scan.db")
    self.hd = HostDiscovery(db_manager=self.test_db)
    self.pd = PortDiscovery(db_manager=self.test_db, hd=self.hd)

    # Setup 5 web servers
    self.local_ip = "127.0.0.1"
    self.servers = {}
    self.num_servers = 5
    for _ in range (self.num_servers):
      server_port = int(HostDiscovery.custRandshort(BOTTOM_PORT, BOTTOM_PORT + 50))
      while server_port in self.servers:
        server_port = int(HostDiscovery.custRandshort(BOTTOM_PORT, BOTTOM_PORT + 50))
      server = http.server.HTTPServer((self.local_ip, server_port), http.server.SimpleHTTPRequestHandler)
      self.servers[server_port]=server
      server_thread = threading.Thread(target=server.serve_forever)
      server_thread.daemon = True
      server_thread.start()
  
  def tearDown(self):
    # DB tear down
    self.test_db.clear_all()
    self.test_db.close()

    # Web servers tear down
    for server in self.servers.values():
      # This stops the serve_forever loop
      server.shutdown() 
      # This closes the socket
      server.server_close()

  def test_syn_scan(self):
    # Register host in the DB
    self.test_db.insertHost(self.local_ip)

    # simulate a syn scan
    self.pd.syn_scan(self.local_ip, f"{BOTTOM_PORT}-{BOTTOM_PORT + 50}")

    self.test_db.cursor.execute("""
      SELECT h.ip, p.port, p.protocol, sr.scan_type, sr.status, sr.reason 
      FROM hosts h join host_ports hp ON h.id = hp.host_id
      JOIN ports p ON hp.port_id = p.id
      JOIN scan_results sr ON hp.id = sr.host_port_id
      WHERE h.ip = ? AND sr.status = 'Open'
    """, (self.local_ip,))

    for row in self.test_db.cursor.fetchall():
      ip, port, protocol, scan_type, status, reason = row
      self.assertIn(port, self.servers.keys())
      self.assertEqual(status, "Open")
      self.assertEqual(reason, "tcp-syn-ack")
    
    self.assertEqual(len(self.servers), self.num_servers)

  def test_null_scan(self):
    # Register host in the DB
    self.test_db.insertHost(self.local_ip)

    # simulate a null scan
    self.pd.null_scan(self.local_ip, f"{BOTTOM_PORT}-{BOTTOM_PORT + 50}")

    self.test_db.cursor.execute("""
      SELECT h.ip, p.port, p.protocol, sr.scan_type, sr.status, sr.reason 
      FROM hosts h join host_ports hp ON h.id = hp.host_id
      JOIN ports p ON hp.port_id = p.id
      JOIN scan_results sr ON hp.id = sr.host_port_id
      WHERE h.ip = ? AND sr.status = 'Open|Filtered'
    """, (self.local_ip,))

    for row in self.test_db.cursor.fetchall():
      ip, port, protocol, scan_type, status, reason = row
      self.assertIn(port, self.servers.keys())
      self.assertEqual(status, "Open|Filtered")
      self.assertEqual(reason, "null-scan-no-response")
      self.assertEqual(scan_type, "NULL")
    
    self.assertEqual(len(self.servers), self.num_servers)

  def test_fin_scan(self):
    # Register host in the DB
    self.test_db.insertHost(self.local_ip)

    # simulate a null scan
    self.pd.fin_scan(self.local_ip, f"{BOTTOM_PORT}-{BOTTOM_PORT + 50}")

    self.test_db.cursor.execute("""
      SELECT h.ip, p.port, p.protocol, sr.scan_type, sr.status, sr.reason 
      FROM hosts h join host_ports hp ON h.id = hp.host_id
      JOIN ports p ON hp.port_id = p.id
      JOIN scan_results sr ON hp.id = sr.host_port_id
      WHERE h.ip = ? AND sr.status = 'Open|Filtered'
    """, (self.local_ip,))

    for row in self.test_db.cursor.fetchall():
      ip, port, protocol, scan_type, status, reason = row
      self.assertIn(port, self.servers.keys())
      self.assertEqual(status, "Open|Filtered")
      self.assertEqual(reason, "fin-scan-no-response")
      self.assertEqual(scan_type, "FIN")
    
    self.assertEqual(len(self.servers), self.num_servers)

  def test_xmas_scan(self):
    # Register host in the DB
    self.test_db.insertHost(self.local_ip)

    # simulate a null scan
    self.pd.xmas_scan(self.local_ip, f"{BOTTOM_PORT}-{BOTTOM_PORT + 50}")

    self.test_db.cursor.execute("""
      SELECT h.ip, p.port, p.protocol, sr.scan_type, sr.status, sr.reason 
      FROM hosts h join host_ports hp ON h.id = hp.host_id
      JOIN ports p ON hp.port_id = p.id
      JOIN scan_results sr ON hp.id = sr.host_port_id
      WHERE h.ip = ? AND sr.status = 'Open|Filtered'
    """, (self.local_ip,))

    for row in self.test_db.cursor.fetchall():
      ip, port, protocol, scan_type, status, reason = row
      self.assertIn(port, self.servers.keys())
      self.assertEqual(status, "Open|Filtered")
      self.assertEqual(reason, "xmas-scan-icmp-unreachable")
      self.assertEqual(scan_type, "XMAS")
    
    self.assertEqual(len(self.servers), self.num_servers)
  
  def test_ack_scan(self):
    # Register host in the DB
    self.test_db.insertHost(self.local_ip)

    # simulate a null scan
    self.pd.ack_scan(self.local_ip, f"{BOTTOM_PORT}-{BOTTOM_PORT + 50}")

    self.test_db.cursor.execute("""
      SELECT h.ip, p.port, p.protocol, sr.scan_type, sr.status, sr.reason 
      FROM hosts h join host_ports hp ON h.id = hp.host_id
      JOIN ports p ON hp.port_id = p.id
      JOIN scan_results sr ON hp.id = sr.host_port_id
      WHERE h.ip = ? AND sr.status = 'Open|Filtered'
    """, (self.local_ip,))

    for row in self.test_db.cursor.fetchall():
      ip, port, protocol, scan_type, status, reason = row
      self.assertIn(port, self.servers.keys())
      self.assertEqual(status, "Open|Filtered")
      self.assertEqual(reason, "ack-scan-no-response")
      self.assertEqual(scan_type, "ACK")
    
    self.assertEqual(len(self.servers), self.num_servers)      


class TestServiceDiscovery(unittest.TestCase):
  def setUp(self):
    self.test_db = DBManager("test_scan.db")
    self.hd = HostDiscovery(db_manager=self.test_db)
    self.pd = PortDiscovery(db_manager=self.test_db, hd=self.hd)
    self.sd = ServiceDiscovery(db_manager=self.test_db, hd=self.hd, pd=self.pd)

    # Setup web servers
    self.local_ip = "127.0.0.1"
    # self.servers = {}
    # self.num_servers = 5
    # for _ in range (self.num_servers):
    #   server_port = int(HostDiscovery.custRandshort(BOTTOM_PORT, BOTTOM_PORT + 50))
    #   while server_port in self.servers:
    #     server_port = int(HostDiscovery.custRandshort(BOTTOM_PORT, BOTTOM_PORT + 50))
    #   server = http.server.HTTPServer((self.local_ip, server_port), http.server.SimpleHTTPRequestHandler)
    #   self.servers[server_port]=server
    #   server_thread = threading.Thread(target=server.serve_forever)
    #   server_thread.daemon = True
    #   server_thread.start()

  def tearDown(self):
    # DB tear down
    self.test_db.clear_all()
    self.test_db.close()

    # Web servers tear down
    # for server in self.servers.values():
    #   # This stops the serve_forever loop
    #   server.shutdown() 
    #   # This closes the socket
    #   server.server_close()

  def test_version_scan(self):
    # Register host and open ports in the DB
    self.test_db.insertHost(self.local_ip)
    # for port in self.servers.keys():
    #   self.test_db.enterPortScanResult(self.local_ip, port, protocol="tcp", scan_type="SYN", 
    #                                   status="Open", reason="syn-ack")

    # simulate a version scan
    # self.sd.version_scan(self.local_ip, "BOTTOM_PORT-BOTTOM_PORT + 50")
    breakpoint()
    self.sd.version_scan(self.local_ip, 52123)
    # for port in self.servers.keys():
    #   breakpoint()
    #   # self.sd.version_scan(self.local_ip, port)

    self.test_db.cursor.execute("""
      SELECT h.ip, p.port, p.protocol, sr.scan_type, sr.status, sr.reason, sr.service_name, 
            sr.service_version, sr.banner 
      FROM hosts h join host_ports hp ON h.id = hp.host_id
      JOIN ports p ON hp.port_id = p.id
      JOIN scan_results sr ON hp.id = sr.host_port_id
      WHERE h.ip = ? AND sr.status = 'Open'
    """, (self.local_ip,))

    for row in self.test_db.cursor.fetchall():
      ip, port, protocol, scan_type, status, reason, service_name, service_version, banner = row
      print(ip, port, protocol, scan_type, status, reason, service_name, service_version, banner) # Debug print
    #   self.assertIn(port, self.servers.keys())
    #   self.assertEqual(status, "Open")
    #   self.assertEqual(reason, "tcp-syn-ack")
    
    # self.assertEqual(len(self.servers), self.num_servers)



  
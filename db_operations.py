#!/usr/bin/python
# Redo of the db operations

import sqlite3
from os import path


class DBManager:
  def __init__(self, db_path="scan.db"):
    if not path.isfile(db_path):
      DBManager.create_db(db_path)

    self.conn = sqlite3.connect(db_path)
    self.cursor = self.conn.cursor()

  def __delete__(self, instance):
    self.close()

  def close(self):
    self.conn.commit()
    self.conn.close()

  def clear_all(self):
    self.cursor.execute("DELETE FROM scan_results")
    self.cursor.execute("DELETE FROM host_ports")
    self.cursor.execute("DELETE FROM ports")
    self.cursor.execute("DELETE FROM hosts")
    self.cursor.execute("DELETE FROM os_guesses")
    self.conn.commit()

  @classmethod
  def create_db(cls, db_path):
    conn = sqlite3.connect(db_path)

    # Leer el archivo .sql
    with open("create_db.sql", "r") as f:
      sql_script = f.read()

    # Ejecutar el script SQL
    cursor = conn.cursor()
    cursor.executescript(sql_script)
    conn.commit()
    conn.close()

    # print("DB created successfully.")

  def getHostId(self, ip):
    self.cursor.execute("SELECT id FROM hosts WHERE ip = ?", (ip,))
    result = self.cursor.fetchone()
    return result[0] if result else None
  
  def getPortId(self, port, protocol):
    self.cursor.execute("SELECT id FROM ports WHERE port = ? AND protocol = ?", (port, protocol))
    result = self.cursor.fetchone()
    return result[0] if result else None
  
  def getHostPortId(self, host_id, port_id):
    self.cursor.execute("SELECT id FROM host_ports WHERE host_id = ? AND port_id = ?", (host_id, port_id))
    result = self.cursor.fetchone()
    return result[0] if result else None
  
  def insertHost(self, ip, hostname=None):
    self.cursor.execute(
      "INSERT INTO hosts (ip, hostname) VALUES (?, ?)",
      (ip, hostname)
    )
    self.conn.commit()
    return self.cursor.lastrowid
  
  def insertPort(self, port, protocol):
    self.cursor.execute(
      "INSERT INTO ports (port, protocol) VALUES (?, ?)",
      (port, protocol)
    )
    self.conn.commit()
    return self.cursor.lastrowid
  
  def insertHostPort(self, host_id, port_id):
    self.cursor.execute(
      "INSERT INTO host_ports (host_id, port_id) VALUES (?, ?)",
      (host_id, port_id)
    )
    self.conn.commit()
    return self.cursor.lastrowid
  
  def insertPortScanResult(self, host_port_id, status, scan_type=None, reason=None):
    self.cursor.execute(
      "INSERT INTO scan_results (host_port_id, status, scan_type, reason) VALUES (?, ?, ?, ?)",
      (host_port_id, status, scan_type, reason)
    )
    self.conn.commit()
    return self.cursor.lastrowid
  
  def enterPortScanResult(self, IP, PORT, PROTOCOL = "tcp", SCAN_TYPE = None, STATUS = None, 
                          REASON = None):

    host_id = self.getHostId(IP)
    if not host_id:
      host_id = self.insertHost(IP)

    port_id = self.getPortId(PORT, PROTOCOL)
    if not port_id:
      port_id = self.insertPort(PORT, PROTOCOL)

    host_port_id = self.getHostPortId(host_id, port_id)
    if not host_port_id:
      host_port_id = self.insertHostPort(host_id, port_id)

    res = self.insertPortScanResult(host_port_id, STATUS, SCAN_TYPE, REASON)

    if res:
      return True
    return False
  
  def enterServiceInfo(self, IP, PORT, SERVICE_NAME, SERVICE_VERSION=None, PROTOCOL="tcp", BANNER=None):
    host_id = self.getHostId(IP)
    if not host_id:
      raise ValueError("Host not found")

    port_id = self.getPortId(PORT, PROTOCOL)
    if not port_id:
      raise ValueError("Port not found")

    host_port_id = self.getHostPortId(host_id, port_id)
    if not host_port_id:
      raise ValueError("Host-Port combination not found")

    self.cursor.execute(
      "UPDATE scan_results SET service_name = ?, service_version = ?, banner = ? WHERE host_port_id = ?",
      (SERVICE_NAME, SERVICE_VERSION, BANNER, host_port_id)
    )
    self.conn.commit()
    return True

  def addServiceInfo(self, IP, PORT, PROTOCOL="tcp", BANNER=None):
    host_id = self.getHostId(IP)
    if not host_id:
      raise ValueError("Host not found")

    port_id = self.getPortId(PORT, PROTOCOL)
    if not port_id:
      raise ValueError("Port not found")

    host_port_id = self.getHostPortId(host_id, port_id)
    if not host_port_id:
      raise ValueError("Host-Port combination not found")

    self.cursor.execute(
      "SELECT banner FROM scan_results WHERE host_port_id = ?",
      (host_port_id,)
    )
    result = self.cursor.fetchone()
    existing_banner = result[0] if result else ""
    self.cursor.execute(
      "UPDATE scan_results SET banner = ? WHERE host_port_id = ?",
      (existing_banner + BANNER , host_port_id)
    )
    self.conn.commit()
    return True
  
  def enterOSGuess(self, IP, OS_NAME, METHOD=None, CONFIDENCE=0, NOTES=None):
    host_id = self.getHostId(IP)
    if not host_id:
      raise ValueError("Host not found")

    self.cursor.execute(
      "INSERT INTO os_guesses (host_id, os_name, method, confidence, notes) VALUES (?, ?, ?, ?, ?)",
      (host_id, OS_NAME, METHOD, CONFIDENCE, NOTES)
    )
    self.conn.commit()
    return True
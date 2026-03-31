#!/usr/bin/python
# Redo of the db operations

import sqlite3
from os import path
import threading


class DBManager:
  _lock = threading.RLock()

  def __init__(self, db_path="scan.db"):
    if not path.isfile(db_path):
      DBManager.create_db(db_path)

    self.conn = sqlite3.connect(db_path, check_same_thread=False)
    self.cursor = self.conn.cursor()

  def __delete__(self):
    self.close()

  def close(self):
    self.conn.commit()
    self.conn.close()

  def clear_all(self):
    with DBManager._lock:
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

  def getHostId(self, ip):
    with DBManager._lock:
      self.cursor.execute("SELECT id FROM hosts WHERE ip = ?", (ip,))
      result = self.cursor.fetchone()
      return result[0] if result else None

  def getPortId(self, port, protocol):
    with DBManager._lock:
      self.cursor.execute("SELECT id FROM ports WHERE port = ? AND protocol = ?", (port, protocol))
      result = self.cursor.fetchone()
      return result[0] if result else None

  def getHostPortId(self, host_id, port_id):
    with DBManager._lock:
      self.cursor.execute("SELECT id FROM host_ports WHERE host_id = ? AND port_id = ?", (host_id, port_id))
      result = self.cursor.fetchone()
      return result[0] if result else None

  def insertHost(self, ip, hostname=None):
    with DBManager._lock:
      self.cursor.execute(
        "INSERT INTO hosts (ip, hostname) VALUES (?, ?)",
        (ip, hostname)
      )
      self.conn.commit()
      return self.cursor.lastrowid

  def insertPort(self, port, protocol):
    with DBManager._lock:
      self.cursor.execute(
        "INSERT INTO ports (port, protocol) VALUES (?, ?)",
        (port, protocol)
      )
      self.conn.commit()
      return self.cursor.lastrowid

  def insertHostPort(self, host_id, port_id):
    with DBManager._lock:
      self.cursor.execute(
        "INSERT INTO host_ports (host_id, port_id) VALUES (?, ?)",
        (host_id, port_id)
      )
      self.conn.commit()
      return self.cursor.lastrowid

  def insertPortScanResult(self, host_port_id, status, scan_type=None, reason=None):
    with DBManager._lock:
      self.cursor.execute(
        "INSERT INTO scan_results (host_port_id, status, scan_type, reason) VALUES (?, ?, ?, ?)",
        (host_port_id, status, scan_type, reason)
      )
      self.conn.commit()
      return self.cursor.lastrowid

  def enterPortScanResult(self, ip, port, protocol = "tcp", scan_type = None, status = None, reason = None):

    host_id = self.getHostId(ip)
    if not host_id:
      host_id = self.insertHost(ip)

    port_id = self.getPortId(port, protocol)
    if not port_id:
      port_id = self.insertPort(port, protocol)

    host_port_id = self.getHostPortId(host_id, port_id)
    if not host_port_id:
      host_port_id = self.insertHostPort(host_id, port_id)
      res = self.insertPortScanResult(host_port_id, status, scan_type, reason)
    else:
      with DBManager._lock:
        self.cursor.execute(
          "SELECT scan_type FROM scan_results WHERE host_port_id = ?",
          (host_port_id,)
        )
        if self.cursor.fetchone()[0] == scan_type:
          # Only update if any of the fields have changed
          self.cursor.execute(
          "UPDATE scan_results SET status = ?, reason = ? WHERE host_port_id = ? and scan_type = ?",
          (status, reason, host_port_id, scan_type)
          )
        else:
          res = self.insertPortScanResult(host_port_id, status, scan_type, reason)
        self.conn.commit()
        res = self.cursor.rowcount

    if res:
      return True
    return False

  def enterServiceInfo(self, ip, port, service_name, service_version=None, protocol="tcp", banner=None):
    host_id = self.getHostId(ip)
    if not host_id:
      raise ValueError("Host not found")

    port_id = self.getPortId(port, protocol)
    if not port_id:
      raise ValueError("Port not found")

    host_port_id = self.getHostPortId(host_id, port_id)
    if not host_port_id:
      raise ValueError("Host-Port combination not found")
    with DBManager._lock:
      self.cursor.execute(
        "UPDATE scan_results SET service_name = ?, service_version = ?, banner = ? WHERE host_port_id = ?",
        (service_name, service_version, banner, host_port_id)
      )
      self.conn.commit()
      return True

  def addServiceInfo(self, ip, port, protocol="tcp", banner=None):
    host_id = self.getHostId(ip)
    if not host_id:
      raise ValueError("Host not found")

    port_id = self.getPortId(port, protocol)
    if not port_id:
      raise ValueError("port not found")

    host_port_id = self.getHostPortId(host_id, port_id)
    if not host_port_id:
      raise ValueError("Host-port combination not found")

    with DBManager._lock:
      self.cursor.execute(
        "SELECT banner FROM scan_results WHERE host_port_id = ?",
        (host_port_id,)
      )
      result = self.cursor.fetchone()
      existing_banner = result[0] if result else ""
      self.cursor.execute(
        "UPDATE scan_results SET banner = ? WHERE host_port_id = ?",
        (existing_banner + banner , host_port_id)
      )
      self.conn.commit()
      return True

  def enterOSGuess(self, ip, os_name, method=None, confidence=0, notes=None):
    host_id = self.getHostId(ip)
    if not host_id:
      raise ValueError("Host not found")

    try:
      with DBManager._lock:
        self.cursor.execute(
          "INSERT INTO os_guesses (host_id, os_name, method, confidence, notes) VALUES (?, ?, ?, ?, ?)",
          (host_id, os_name, method, confidence, notes)
        )
        self.conn.commit()
        return True
    except sqlite3.IntegrityError:
      # ignoring duplicate entries for the same host_id, os_name and method
      return True

  def getOpenPorts(self, target):
    with DBManager._lock:
      self.cursor.execute("""
        SELECT p.port, sr.status, sr.service_name, sr.service_version
        FROM hosts h
        JOIN host_ports hp ON h.id = hp.host_id
        JOIN ports p ON hp.port_id = p.id
        JOIN scan_results sr ON hp.id = sr.host_port_id
        WHERE h.ip = ? AND sr.status != 'Closed'
        ORDER BY p.port
      """, (target,))
      return self.cursor.fetchall()

  def getOSGuesses(self, ip):
    with DBManager._lock:
      self.cursor.execute("""
        SELECT og.os_name, og.method
        FROM hosts h
        JOIN os_guesses og ON h.id = og.host_id
        WHERE h.ip = ?
      """, (ip,))
      return self.cursor.fetchall()
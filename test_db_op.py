#!/usr/bin/python
# Redo of the db operations

from dbm import sqlite3
from os import path


class TestDBManager:
  def __init__(self, db_path="scan.db"):
    if not path.isfile(db_path):
      TestDBManager.create_db(db_path)

    self.conn = sqlite3.connect(db_path)
    self.cursor = self.conn.cursor()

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

    print("DB created successfully.")

  def getHostId(self, ip):
    self.cursor.execute("SELECT id FROM hosts WHERE ip = ?", (ip,))
    result = self.cursor.fetchone()
    return result[0] if result else None
  
  def getPortId(self, port, protocol):
    self.cursor.execute("SELECT id FROM ports WHERE port = ? AND protocol = ?", (port, protocol))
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
  
  def insertResult(self, host_port_id, status, scan_type=None, reason=None, banner=None):
    self.cursor.execute(
      "INSERT INTO scan_results (host_port_id, status, scan_type, reason, banner) VALUES (?, ?, ?, ?, ?)",
      (host_port_id, status, scan_type, reason, banner)
    )
    self.conn.commit()
    return self.cursor.lastrowid
  


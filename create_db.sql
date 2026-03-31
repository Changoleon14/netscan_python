-- 1. Table for unique Hosts
CREATE TABLE hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL UNIQUE,
    hostname TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 2. Table for unique Port/Protocol definitions
CREATE TABLE ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL, -- e.g., 'TCP' or 'UDP'
    UNIQUE(port, protocol)
);

-- 3. Junction table linking Hosts and Ports
CREATE TABLE host_ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL,
    port_id INTEGER NOT NULL,
    FOREIGN KEY (host_id) REFERENCES hosts(id),
    FOREIGN KEY (port_id) REFERENCES ports(id),
    UNIQUE(host_id, port_id)
);

-- 4. NEW: Table to store multiple scan attempts/methods
CREATE TABLE scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_port_id INTEGER NOT NULL,
    scan_type TEXT NOT NULL, -- e.g., 'Xmas', 'ACK', 'SYN', 'Connect'
    status TEXT NOT NULL,    -- e.g., 'Filtered', 'Open|Filtered', 'Closed'
    reason TEXT,            -- e.g., 'no-response', 'admin-prohibited'
    service_name TEXT,          -- e.g., 'http', 'ssh'
    service_version TEXT,       -- e.g., 'Apache 2.4.41'
    banner TEXT,
    scan_time DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (host_port_id) REFERENCES host_ports(id)
);

-- 5. Table for OS Guesses
CREATE TABLE os_guesses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL,
    os_name TEXT,
    method TEXT,
    confidence INTEGER CHECK(confidence BETWEEN 0 AND 100),
    notes TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(host_id, os_name, method),
    FOREIGN KEY (host_id) REFERENCES hosts(id)
);
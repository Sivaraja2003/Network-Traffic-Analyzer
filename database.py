import csv, os, sqlite3
from collections import defaultdict
from datetime import datetime, timezone

DB_PATH = 'data/traffic.db'
CSV_FILE = 'data/traffic.csv'
PORT_SCAN_THRESHOLD = 10
BURST_THRESHOLD = 20
SUSPICIOUS_PORTS = {21, 22, 23, 25, 3389, 4444}

def get_connection(db_path=DB_PATH):
    d = os.path.dirname(db_path)
    if d: os.makedirs(d, exist_ok=True)
    return sqlite3.connect(db_path)

def init_db(db_path=DB_PATH):
    with get_connection(db_path) as conn:
        c = conn.cursor()
        c.execute('CREATE TABLE IF NOT EXISTS packets (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, src_ip TEXT, dst_ip TEXT, protocol TEXT, src_port INTEGER, dst_port INTEGER, size INTEGER)')
        c.execute('CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, detected_at TEXT, alert_type TEXT, message TEXT)')
        conn.commit()

def import_csv_and_alerts(csv_file=CSV_FILE, db_path=DB_PATH):
    init_db(db_path)
    if not os.path.exists(csv_file):
        print(f'Traffic file not found: {csv_file}')
        return
    rows = []
    counts = defaultdict(int)
    ports_by_ip = defaultdict(set)
    suspicious = set()
    def to_int(v):
        try: return int(float((v or '').strip()))
        except ValueError: return None
    with open(csv_file, 'r', newline='', encoding='utf-8') as f:
        for r in csv.DictReader(f):
            ts = (r.get('Time') or '').strip()
            s_ip = (r.get('Source IP') or 'UNKNOWN').strip()
            d_ip = (r.get('Destination IP') or 'UNKNOWN').strip()
            proto = (r.get('Protocol') or 'UNKNOWN').strip()
            sp = to_int(r.get('Source Port'))
            dp = to_int(r.get('Destination Port'))
            sz = to_int(r.get('Size')) or 0
            rows.append((ts, s_ip, d_ip, proto, sp, dp, sz))
            counts[s_ip] += 1
            if dp is not None:
                ports_by_ip[s_ip].add(dp)
                if dp in SUSPICIOUS_PORTS: suspicious.add((s_ip, d_ip, proto, dp))
    now = datetime.now(timezone.utc).isoformat()
    alerts = []
    for ip, ps in ports_by_ip.items():
        if len(ps) >= PORT_SCAN_THRESHOLD: alerts.append((now, 'PORT_SCAN', f'{ip} contacted {len(ps)} destination ports'))
    for ip, cnt in counts.items():
        if cnt >= BURST_THRESHOLD: alerts.append((now, 'HIGH_VOLUME', f'{ip} sent {cnt} packets'))
    for s_ip, d_ip, proto, port in sorted(suspicious):
        alerts.append((now, 'SUSPICIOUS_PORT', f'{s_ip} -> {d_ip} ({proto}:{port})'))
    with get_connection(db_path) as conn:
        c = conn.cursor()
        c.executemany('INSERT INTO packets (timestamp, src_ip, dst_ip, protocol, src_port, dst_port, size) VALUES (?, ?, ?, ?, ?, ?, ?)', rows)
        c.executemany('INSERT INTO alerts (detected_at, alert_type, message) VALUES (?, ?, ?)', alerts)
        conn.commit()
        p_tot = c.execute('SELECT COUNT(*) FROM packets').fetchone()[0]
        a_tot = c.execute('SELECT COUNT(*) FROM alerts').fetchone()[0]
    print(f'Imported {len(rows)} packets and {len(alerts)} alerts.')
    print(f'Database totals -> packets: {p_tot}, alerts: {a_tot}')

if __name__ == '__main__':
    import_csv_and_alerts()


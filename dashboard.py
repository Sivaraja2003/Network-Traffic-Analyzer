import sqlite3
from flask import Flask, render_template_string

DB_PATH = "data/traffic.db"
app = Flask(__name__)

HTML = """
<!doctype html>
<html>
<head><title>Network Traffic Analyzer</title></head>
<body style="font-family: sans-serif; margin: 2rem;">
  <h1>Network Traffic Analyzer</h1>
  <p><b>Total Packets:</b> {{ total_packets }} | <b>Total Alerts:</b> {{ total_alerts }}</p>
  <h2>Protocols</h2>
  <ul>
    {% for proto, cnt in protocols %}
      <li>{{ proto }}: {{ cnt }}</li>
    {% endfor %}
  </ul>
  <h2>Recent Alerts</h2>
  <table border="1" cellpadding="6">
    <tr><th>Time</th><th>Type</th><th>Message</th></tr>
    {% for t, typ, msg in alerts %}
      <tr><td>{{ t }}</td><td>{{ typ }}</td><td>{{ msg }}</td></tr>
    {% endfor %}
  </table>
  <h2>Recent Packets</h2>
  <table border="1" cellpadding="6">
    <tr><th>Time</th><th>Source</th><th>Destination</th><th>Proto</th><th>Src Port</th><th>Dst Port</th><th>Size</th></tr>
    {% for row in packets %}
      <tr>{% for col in row %}<td>{{ col }}</td>{% endfor %}</tr>
    {% endfor %}
  </table>
</body>
</html>
"""

@app.route("/")
def index():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    total_packets = cur.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    total_alerts = cur.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    protocols = cur.execute(
        "SELECT protocol, COUNT(*) FROM packets GROUP BY protocol ORDER BY COUNT(*) DESC"
    ).fetchall()
    alerts = cur.execute(
        "SELECT detected_at, alert_type, message FROM alerts ORDER BY id DESC LIMIT 20"
    ).fetchall()
    packets = cur.execute(
        "SELECT timestamp, src_ip, dst_ip, protocol, src_port, dst_port, size FROM packets ORDER BY id DESC LIMIT 25"
    ).fetchall()
    conn.close()
    return render_template_string(
        HTML,
        total_packets=total_packets,
        total_alerts=total_alerts,
        protocols=protocols,
        alerts=alerts,
        packets=packets,
    )

if __name__ == "__main__":
    app.run(debug=True)
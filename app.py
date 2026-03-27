from flask import Flask, render_template
from flask_socketio import SocketIO
from scapy.all import sniff, DNS
from detector import analyze_dns

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")

@app.route("/")
def index():
    return render_template("index.html")

def process_packet(packet):
    if packet.haslayer(DNS):
        try:
            if packet[DNS].qd:
                query = packet[DNS].qd.qname.decode()

                result = analyze_dns(query)

                socketio.emit("dns_event", {
                    "domain": query,
                    "alert": result
                })
        except:
            pass

def start_sniffing():
    sniff(prn=process_packet, store=0)  # NO filter (Windows fix)

if __name__ == "__main__":
    import threading
    t = threading.Thread(target=start_sniffing)
    t.daemon = True
    t.start()

    socketio.run(app, host="0.0.0.0", port=5000, allow_unsafe_werkzeug=True)
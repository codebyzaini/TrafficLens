from flask import Flask, render_template, request, redirect, url_for, flash
import threading
import packet_sniffer
import data_manager
app = Flask(__name__)
app.secret_key = 'supersecretkey' 
@app.context_processor
def inject_globals():
    packets = packet_sniffer.get_captured_packets()
    return dict(
        is_monitoring=packet_sniffer.is_monitoring,
        total_packets=len(packets)
    )
@app.route("/")
def home():

    packets = packet_sniffer.get_captured_packets()
    tcp_count = sum(1 for p in packets if p['protocol'] == 'TCP')
    udp_count = sum(1 for p in packets if p['protocol'] == 'UDP')
    icmp_count = sum(1 for p in packets if p['protocol'] == 'ICMP')
    total_size = sum(p['size'] for p in packets)
    avg_size = (total_size / len(packets)) if len(packets) > 0 else 0
    return render_template("home.html", tcp=tcp_count, udp=udp_count, icmp=icmp_count, avg_size=round(avg_size, 2))

@app.route("/start")
def start():

    if not packet_sniffer.is_monitoring:
        packet_sniffer.clear_packets()
        t = threading.Thread(target=packet_sniffer.start_sniffing)
        t.daemon = True
        t.start()
        data_manager.log_event("Monitoring started by user. Previous RAM session cleared.")
        flash("New monitoring session started successfully.")
    return redirect(url_for('home'))

@app.route("/stop")
def stop():
   
    packet_sniffer.is_monitoring = False
    data_manager.log_event("Monitoring stop requested.")
    flash("Monitoring stopped successfully.")
    return redirect(url_for('home'))

@app.route("/traffic")
def traffic():
    
    packets = packet_sniffer.get_captured_packets()
    return render_template("traffic.html", packets=packets)

@app.route("/filter", methods=['GET', 'POST'])
def filter_traffic():
    
    packets = packet_sniffer.get_captured_packets()
    filtered_packets = packets
    if request.method == 'POST':
        protocol = request.form.get('protocol')
        src_ip = request.form.get('src_ip')
        dst_ip = request.form.get('dst_ip')
        
        if protocol and protocol != "ALL":
            filtered_packets = [p for p in filtered_packets if p['protocol'] == protocol]
        if src_ip:
            filtered_packets = [p for p in filtered_packets if src_ip in p['source_ip']]
        if dst_ip:
            filtered_packets = [p for p in filtered_packets if dst_ip in p['destination_ip']]
        data_manager.log_event(f"Applied filter - Protocol: {protocol}, Src: {src_ip}, Dst: {dst_ip}")
    return render_template("filter.html", packets=filtered_packets)

@app.route("/stats")
def stats():

    packets = packet_sniffer.get_captured_packets()
    total = len(packets)
    tcp_count = sum(1 for p in packets if p['protocol'] == 'TCP')
    udp_count = sum(1 for p in packets if p['protocol'] == 'UDP')
    icmp_count = sum(1 for p in packets if p['protocol'] == 'ICMP')
    total_size = sum(p['size'] for p in packets)
    avg_size = (total_size / total) if total > 0 else 0
    return render_template("stats.html", 
                           total=total, tcp=tcp_count, udp=udp_count, 
                           icmp=icmp_count, avg_size=round(avg_size, 2))

@app.route("/save")
def save():
    packets = packet_sniffer.get_captured_packets()
    success, msg = data_manager.save_packets_to_csv(packets)
    flash(msg)
    return redirect(url_for('home'))

@app.route("/load")
def load():
    loaded_packets = data_manager.load_from_csv()
    packet_sniffer.clear_packets()
    packet_sniffer.captured_packets.extend(loaded_packets)
    flash(f"Loaded {len(loaded_packets)} packets from CSV.")
    return redirect(url_for('traffic'))

@app.route("/logs")
def logs():

    logs_data = data_manager.get_logs()
    return render_template("logs.html", logs=logs_data)
if __name__ == "__main__":
    app.run(debug=True, port=5000)

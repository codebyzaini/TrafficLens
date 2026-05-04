from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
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


def _get_packet_metrics(packets):
    total = len(packets)
    tcp_count = sum(1 for p in packets if p['protocol'] == 'TCP')
    udp_count = sum(1 for p in packets if p['protocol'] == 'UDP')
    icmp_count = sum(1 for p in packets if p['protocol'] == 'ICMP')
    total_size = sum(p['size'] for p in packets)
    avg_size = (total_size / total) if total > 0 else 0
    return total, tcp_count, udp_count, icmp_count, round(avg_size, 2)


def _apply_filters(packets, protocol='ALL', src_ip='', dst_ip=''):
    filtered_packets = packets

    if protocol and protocol != 'ALL':
        filtered_packets = [p for p in filtered_packets if p['protocol'] == protocol]
    if src_ip:
        filtered_packets = [p for p in filtered_packets if src_ip in p['source_ip']]
    if dst_ip:
        filtered_packets = [p for p in filtered_packets if dst_ip in p['destination_ip']]

    return filtered_packets


@app.route("/", methods=['GET', 'POST'])
def home():
    packets = packet_sniffer.get_captured_packets()
    total, tcp_count, udp_count, icmp_count, avg_size = _get_packet_metrics(packets)

    filter_state = {
        'protocol': 'ALL',
        'src_ip': '',
        'dst_ip': ''
    }
    filtered_packets = packets

    if request.method == 'POST':
        filter_state['protocol'] = request.form.get('protocol', 'ALL')
        filter_state['src_ip'] = request.form.get('src_ip', '').strip()
        filter_state['dst_ip'] = request.form.get('dst_ip', '').strip()

        filtered_packets = _apply_filters(
            packets,
            protocol=filter_state['protocol'],
            src_ip=filter_state['src_ip'],
            dst_ip=filter_state['dst_ip']
        )

        data_manager.log_event(
            f"Applied filter - Protocol: {filter_state['protocol']}, "
            f"Src: {filter_state['src_ip']}, Dst: {filter_state['dst_ip']}"
        )

    logs_data = data_manager.get_logs()

    return render_template(
        "home.html",
        total=total,
        tcp=tcp_count,
        udp=udp_count,
        icmp=icmp_count,
        avg_size=avg_size,
        packets=packets,
        filtered_packets=filtered_packets,
        logs=logs_data,
        filter_state=filter_state,
    )


@app.route("/api/dashboard")
def dashboard_api():
    packets = packet_sniffer.get_captured_packets()
    protocol = request.args.get('protocol', 'ALL')
    src_ip = request.args.get('src_ip', '').strip()
    dst_ip = request.args.get('dst_ip', '').strip()

    filtered_packets = _apply_filters(
        packets,
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip
    )

    total, tcp_count, udp_count, icmp_count, avg_size = _get_packet_metrics(packets)

    return jsonify({
        'metrics': {
            'total': total,
            'tcp': tcp_count,
            'udp': udp_count,
            'icmp': icmp_count,
            'avg_size': avg_size,
        },
        'filtered_count': len(filtered_packets),
        'packets': list(reversed(filtered_packets)),
        'is_monitoring': packet_sniffer.is_monitoring,
        'total_packets': len(packets),
    })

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
    return redirect(url_for('home', _anchor='traffic-section'))

@app.route("/filter", methods=['GET', 'POST'])
def filter_traffic():
    return redirect(url_for('home', _anchor='filter-section'))

@app.route("/stats")
def stats():
    return redirect(url_for('home', _anchor='analytics-section'))

@app.route("/save")
def save():
    packets = packet_sniffer.get_captured_packets()
    success, msg = data_manager.save_packets_to_csv(packets)
    flash(msg)
    return redirect(url_for('home', _anchor='overview-section'))

@app.route("/load")
def load():
    loaded_packets = data_manager.load_from_csv()
    packet_sniffer.clear_packets()
    packet_sniffer.captured_packets.extend(loaded_packets)
    flash(f"Loaded {len(loaded_packets)} packets from CSV.")
    return redirect(url_for('home', _anchor='traffic-section'))

@app.route("/logs")
def logs():
    return redirect(url_for('home', _anchor='logs-section'))
if __name__ == "__main__":
    app.run(debug=True, port=5000)


from scapy.all import sniff, IP, TCP, UDP, ICMP
import datetime
from ipaddress import ip_address

# GLOBAL STORAGE
captured_packets = []
is_monitoring = False
# SERVICE MAPPING

services = {
    80: "HTTP",
    443: "HTTPS",
    53: "DNS",
    22: "SSH",
    21: "FTP",
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
    67: "DHCP",
    68: "DHCP",
    0: "ICMP / Ping"
}


def get_service_name(src_port, dst_port):
    """
    Try both source and destination ports
    """
    return services.get(dst_port) or services.get(src_port) or "Unknown"


def _is_local_address(address):
    """
    Returns True for local-use addresses (loopback/private/link-local/etc.).
    """
    try:
        ip_obj = ip_address(address)
    except ValueError:
        return False

    return (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _is_local_traffic(src_ip, dst_ip):
    """
    Treat traffic as local if both endpoints are local-use addresses,
    or if either side is loopback.
    """
    try:
        src_obj = ip_address(src_ip)
        dst_obj = ip_address(dst_ip)
    except ValueError:
        return False

    if src_obj.is_loopback or dst_obj.is_loopback:
        return True

    return _is_local_address(src_ip) and _is_local_address(dst_ip)


# MAIN PACKET PROCESSOR
def process_packet(packet):
    global captured_packets

    if not packet.haslayer(IP):
        return

    # Time
    current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # IPs
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    # Ignore local/internal traffic and keep internet-bound flows.
    if _is_local_traffic(src_ip, dst_ip):
        return

    # Size
    packet_size = len(packet)

    # Defaults
    protocol = "Other"
    service = "Unknown"


    # PROTOCOL HANDLING
    if packet.haslayer(TCP):
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        service = get_service_name(src_port, dst_port)

    elif packet.haslayer(UDP):
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        service = get_service_name(src_port, dst_port)

    elif packet.haslayer(ICMP):
        protocol = "ICMP"
        service = "ICMP / Ping"

    # STORE PACKET
    packet_data = {
        "time": current_time,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "protocol": protocol,
        "size": packet_size,
        "service": service
    }

    captured_packets.append(packet_data)

# STOP CONDITION
def should_stop_sniffing(packet):
    return not is_monitoring

# START SNIFFING
def start_sniffing():
    global is_monitoring
    is_monitoring = True

    print("Sniffing started...")

    sniff(
        prn=process_packet,
        store=False,
        stop_filter=should_stop_sniffing,
        filter="ip"   # only IP traffic (cleaner output)
    )

    print("Sniffing stopped.")
    is_monitoring = False
# HELPERS FOR FLASK
def get_captured_packets():
    return captured_packets


def clear_packets():
    global captured_packets
    # Clear the existing list
    captured_packets.clear()
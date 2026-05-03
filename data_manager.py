import csv
import json
import os
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
CSV_FILE = os.path.join(DATA_DIR, "captured_traffic.csv")
SAMPLE_CSV_FILE = os.path.join(DATA_DIR, "sample_traffic.csv")
LOG_FILE = os.path.join(DATA_DIR, "system_logs.json")
if not os.path.exists(DATA_DIR):
    os.makedirs(DATA_DIR)

def save_packets_to_csv(packets_list):
   
    if not packets_list:
        return False, "No packets to save."
    file_exists = os.path.isfile(CSV_FILE)
    
    try:
        with open(CSV_FILE, mode='a', newline='') as file:
            fieldnames = ["time", "source_ip", "destination_ip", "protocol", "size", "service"]
            writer = csv.DictWriter(file, fieldnames=fieldnames)
            if not file_exists:
                writer.writeheader()
            for packet in packets_list:
                writer.writerow(packet)
                
        log_event(f"Saved {len(packets_list)} packets to CSV.")
        return True, f"Successfully saved {len(packets_list)} packets."
    except Exception as e:
        return False, f"Error saving CSV: {str(e)}"


def _normalize_packet_row(row):
    
    size_value = row.get("size") or row.get("packet_size") or 0
    return {
        "time": row.get("time", "").strip(),
        "source_ip": row.get("source_ip", "").strip(),
        "destination_ip": row.get("destination_ip", "").strip(),
        "protocol": row.get("protocol", "").strip(),
        "size": int(size_value),
        "service": row.get("service", "Unknown").strip() or "Unknown",
    }


def load_from_csv():
   
    loaded_packets = []
    if not os.path.exists(SAMPLE_CSV_FILE):
        return loaded_packets
    try:
        with open(SAMPLE_CSV_FILE, mode='r', newline='') as file:
            reader = csv.DictReader(file)
            for row in reader:
                loaded_packets.append(_normalize_packet_row(row))

        log_event(f"Loaded {len(loaded_packets)} packets from CSV.")
    except Exception as e:
        print(f"Error loading CSV: {str(e)}")

    return loaded_packets


def load_packets_from_csv():
    
    return load_from_csv()


def log_event(message):
  
    log_entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "event": message
    }
    logs = []
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, 'r') as file:
                logs = json.load(file)
        except:
            logs = []
    logs.append(log_entry)
    with open(LOG_FILE, 'w') as file:
        json.dump(logs, file, indent=4)


def get_logs():
   
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, 'r') as file:
                return json.load(file)
        except:
            return []
    return []

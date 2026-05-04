
# **TrafficLens — Real-Time Network Traffic Monitoring System**

## **1. Overview**

TrafficLens is a Flask-based web application that captures, analyzes, and visualizes network traffic in real time using Scapy. It provides an interactive dashboard for monitoring TCP, UDP, and ICMP traffic, applying filters, and exporting data.

## **2. Core Functionality**

The system performs four main tasks:

* **Capture**: Collects live packets using Scapy
* **Process**: Extracts metadata (time, IPs, protocol, size, service)
* **Display**: Shows real-time data via a web dashboard
* **Store**: Saves data to CSV and logs events in JSON

## **3. Key Features**

### **Monitoring**

* Real-time packet capture (TCP, UDP, ICMP)
* Background processing (non-blocking UI)
* Start/Stop controls

### **Analysis Dashboard**

* Live packet table
* Protocol statistics (TCP, UDP, ICMP)
* Average packet size

### **Filtering**

* Protocol-based filtering
* Source/Destination IP search
* Real-time results

### **Data Management**

* Export to CSV
* Import from CSV
* Automatic data normalization

### **Logging**

* Tracks system actions (start, stop, filter, save, load)
* Stored in JSON with timestamps

## **4. System Workflow**

### **Live Capture**

Start → Sniffer runs → Packets processed → Stored in memory → Displayed in UI

### **CSV Loading**

Load CSV → Normalize data → Replace current dataset → Display in dashboard

## **5. Project Structure**

```
Realtimepacketsniffer/
├── app.py
├── packet_sniffer.py
├── data_manager.py
├── templates/
├── static/
└── data/
```

* **app.py** → Flask routes & logic
* **packet_sniffer.py** → Packet capture & processing
* **data_manager.py** → CSV + logs handling
* **templates/** → UI pages
* **static/** → Styling
* **data/** → Stored files

## **6. Technologies Used**

* Flask (Web framework)
* Scapy (Packet capture)
* Python 3.8+
* Jinja2 (Templates)
* CSV & JSON (Data storage)
* Threading (Background processing)
## **7. Setup & Execution**

**Requirements:** Python 3.8+, admin privileges

```bash
pip install -r requirements.txt
python app.py
```
Open: `http://localhost:5000`

## **8. Usage**

- **Start** → Begin capture
- **Stop** → Pause capture
- **Save CSV** → Export current capture buffer to CSV
- **Load CSV** → Import sample data into the capture buffer

UI layout: This project now uses a single-page dashboard. The navigation at the top jumps to anchored sections inside the dashboard:

- Overview: Controls and high-level metrics
- Filter: Protocol and endpoint filters (applies inline)
- Traffic: Packet table (results shown in-place)
- Analytics: Charts and visual summaries
- Logs: Audit trail of system events
## **9. Data Format**

### **Packet Structure**

```python
{
  "time": "...",
  "source_ip": "...",
  "destination_ip": "...",
  "protocol": "...",
  "size": ...,
  "service": "..."
}
```

### **Storage**

* CSV → Packet data
* JSON → System logs

## **10. Limitations**

* IPv4 only
* Limited service mapping
* No payload inspection
* Single-user system
* Memory-based storage
* Requires admin privileges

## **12. Summary**
TrafficLens is a lightweight and efficient tool for real-time network monitoring. It combines packet capture with a user-friendly interface, making it suitable for learning, analysis, and basic diagnostics. 

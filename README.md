# TrafficLens

TrafficLens is a Flask-based, single-page network traffic monitoring dashboard. It captures packets with Scapy, summarizes live traffic in a professional UI, supports inline filtering, and keeps the dashboard updated with polling so you do not need to refresh the page manually.

## Overview

The application is built around one main dashboard page with anchored sections for overview, filtering, traffic records, analytics, and logs. Packet capture runs in a background thread, while the UI displays live summaries of the current capture buffer.

TrafficLens focuses on:

- Live packet capture and inspection
- A clean single-page dashboard experience
- Inline traffic filtering without leaving the page
- Live stats and table updates through polling
- CSV export and sample-data import
- Persistent JSON audit logs

## Features

### Live Capture

- Starts and stops packet sniffing from the dashboard
- Captures TCP, UDP, and ICMP traffic
- Runs capture in a background thread so the UI stays responsive

### Single-Page Dashboard

- Overview section with monitoring controls and summary cards
- Filter section for protocol, source IP, and destination IP filtering
- Traffic section with the current packet table
- Analytics section with a protocol distribution chart
- Logs section for audit events

### Live Polling

- Dashboard data refreshes automatically every few seconds
- Stats and traffic rows update without a full page reload
- Filter state is preserved during polling

### Data Management

- Save the current capture buffer to CSV
- Load sample packet data from CSV
- Normalize packet rows on import
- Keep all capture state in memory while the app is running

### Logging

- Records start, stop, filter, save, and load actions
- Stores events in JSON format under the data directory

## Architecture

### Main Modules

- `app.py` handles Flask routes, dashboard rendering, and the JSON polling endpoint
- `packet_sniffer.py` captures and filters packets before storing them in memory
- `data_manager.py` reads and writes CSV data and stores audit logs
- `templates/home.html` renders the full single-page dashboard
- `static/style.css` provides the visual design and responsive layout

### Capture Flow

1. Start capture from the dashboard
2. Scapy listens for IP traffic in a background thread
3. Packets are normalized into a simple dictionary structure
4. Local/internal traffic is excluded
5. Live dashboard sections read from the current in-memory buffer
6. The browser polls the API endpoint for updates

## Packet Rules

TrafficLens stores a packet only when it has an IP layer and is not considered local/internal traffic.

Excluded traffic includes:

- Loopback traffic
- Private-to-private traffic
- Link-local traffic
- Multicast traffic
- Reserved and unspecified addresses

This keeps the dashboard focused on external or broader network activity rather than local chatter.

## Packet Data Shape

Each captured packet is stored with this structure:

```python
{
    "time": "YYYY-MM-DD HH:MM:SS",
    "source_ip": "192.168.1.10",
    "destination_ip": "8.8.8.8",
    "protocol": "TCP",
    "size": 74,
    "service": "DNS"
}
```

## Project Structure

```text
Realtimepacketsniffer/
├── app.py
├── data_manager.py
├── packet_sniffer.py
├── requirements.txt
├── README.md
├── data/
│   ├── captured_traffic.csv
│   ├── sample_traffic.csv
│   └── system_logs.json
├── static/
│   └── style.css
└── templates/
    ├── base.html
    └── home.html
```

## Requirements

- Python 3.8 or newer
- Administrator privileges may be required for packet capture, depending on your OS and network adapter
- Flask
- Scapy

## Installation

Clone the repository and install dependencies:

```bash
git clone https://github.com/codebyzaini/TrafficLens.git
cd TrafficLens
pip install -r requirements.txt
```

## Run the App

Start the Flask development server:

```bash
python app.py
```

Open the dashboard in your browser:

```text
http://localhost:5000
```

## How to Use

1. Open the dashboard.
2. Click Start Capture to begin collecting packets.
3. Watch the overview cards, traffic table, and chart update automatically.
4. Use the filter form to narrow packets by protocol or endpoint.
5. Save the current capture buffer to CSV when needed.
6. Load sample data to populate the dashboard without live capture.
7. Check the logs section for audit history.

## Dashboard Sections

### Overview

Shows capture status, total packet count, protocol counts, and average packet size.

### Filter

Lets you filter the current capture buffer by:

- Protocol
- Source IP substring match
- Destination IP substring match

### Traffic

Displays the filtered packet table in reverse chronological order.

### Analytics

Shows a protocol distribution chart based on the current capture buffer.

### Logs

Shows the event log for capture, filtering, saving, and loading actions.

## Live Polling Endpoint

The dashboard polls a JSON endpoint so the browser can update without reloading the page.

Endpoint:

```text
/api/dashboard
```

It returns:

- Live packet metrics
- The current filtered packet list
- Monitoring state
- Total packet count

The polling request respects the current filter state in the form.

## Storage

TrafficLens writes runtime data under the `data/` directory.

- `captured_traffic.csv` stores exported packet rows
- `sample_traffic.csv` is used for loading sample packets
- `system_logs.json` stores audit events

## Limitations

- IPv4 traffic only
- Packet metadata only, no payload inspection
- In-memory capture buffer resets when the app restarts
- Packet capture behavior depends on local OS permissions and network access

## Troubleshooting

### The app does not start capture

- Run the terminal or editor as administrator
- Make sure Scapy dependencies are installed
- Check that your OS allows packet sniffing on the active interface

### The dashboard stays empty

- Confirm capture has started
- Try loading the sample CSV first
- Verify your network traffic is not all local/internal traffic

### Packets are missing

- TrafficLens intentionally excludes local/internal traffic
- Only IP traffic is recorded

## Development Notes

- The app uses a single Flask dashboard route for the main UI
- Legacy page routes redirect back to dashboard anchors for compatibility
- The UI refreshes live using client-side polling
- Local traffic filtering is implemented in `packet_sniffer.py`

## License

No license file is currently included in this repository.

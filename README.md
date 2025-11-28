# Basic Network Sniffer — Project Source
A compact cybersecurity project that captures and analyzes network packets using Python.
It includes two implementations:
 - `sniffer_scapy.py` : Uses Scapy (recommended) — easy parsing and powerful features.
 - `sniffer_rawsocket.py` : Uses raw sockets and manual header parsing (Linux only, educational).
Also provided:
 - `requirements.txt` : Python dependencies
 - `examples/` : instructions to generate test traffic
 - `utils.py` : common helper functions used by both sniffers
 - `run_examples.sh` : simple commands to test in a local lab
 - `report_template.md` : template for writing your project report
IMPORTANT:
 - Both sniffers require root privileges to capture packets on most systems.
 - Run in a safe lab environment and get permission before capturing traffic on networks you do not own.

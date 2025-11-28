# Testing Instructions
1. Install dependencies:
   sudo pip3 install -r ../requirements.txt
2. Run the Scapy sniffer (recommended):
   sudo python3 ../sniffer_scapy.py -i eth0 -c 20 --filter "tcp" -v --save captured.pcap
3. From another host, generate traffic:
   - ping <sniffer-ip>
   - curl http://<sniffer-ip>/malware
   - for i in {1..6}; do ssh wrong@<sniffer-ip>; done
4. Inspect the saved pcap:
   tcpdump -r captured.pcap -n -v

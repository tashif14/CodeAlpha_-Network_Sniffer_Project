#!/usr/bin/env python3
"""Scapy-based network sniffer with CLI options.
Features:
  - Capture live packets on an interface
  - Filter by BPF filter
  - Print timestamp, src/dst IP, protocol, ports, payload (hex/ASCII)
  - Optionally save to pcap file
Usage examples:
  sudo python3 sniffer_scapy.py -i eth0 -c 50 --filter "tcp" --save out.pcap -v
"""
import argparse
import datetime
import binascii
from scapy.all import sniff, hexdump, rdpcap, wrpcap, conf

def format_payload(payload_bytes, length=64):
    if not payload_bytes:
        return ""
    # show first `length` bytes as hex and ASCII
    hexpart = binascii.hexlify(payload_bytes[:length]).decode('ascii')
    try:
        asciipart = ''.join((chr(b) if 32 <= b <= 126 else '.') for b in payload_bytes[:length])
    except Exception:
        asciipart = ''
    return f"hex={hexpart} ascii='{asciipart}'"

def pkt_summary(pkt, verbose=False):
    ts = datetime.datetime.fromtimestamp(pkt.time).isoformat(sep=' ', timespec='seconds')
    layers = [l.name for l in pkt.layers()]
    proto = layers[1] if len(layers) > 1 else layers[0]
    src = pkt.src if hasattr(pkt, 'src') else (pkt[0].src if hasattr(pkt[0], 'src') else 'N/A')
    dst = pkt.dst if hasattr(pkt, 'dst') else (pkt[0].dst if hasattr(pkt[0], 'dst') else 'N/A')

    info = f"[{ts}] {src} -> {dst} proto={proto} layers={layers}"
    if verbose:
        # attempt to extract ports and payload
        sport = pkt.sport if hasattr(pkt, 'sport') else ''
        dport = pkt.dport if hasattr(pkt, 'dport') else ''
        payload = bytes(pkt.payload.payload) if pkt.payload and pkt.payload.payload else b''
        payload_fmt = format_payload(payload)
        info += f" sport={sport} dport={dport} payload={payload_fmt}"
    return info

def main():
    parser = argparse.ArgumentParser(description='Scapy-based Network Sniffer')
    parser.add_argument('-i','--iface', default=conf.iface, help='Interface to listen on')
    parser.add_argument('-c','--count', type=int, default=0, help='Number of packets to capture (0 = unlimited)')
    parser.add_argument('--filter', default=None, help='BPF filter (e.g. "tcp and port 80")')
    parser.add_argument('--save', default=None, help='Save captured packets to pcap file')
    parser.add_argument('-v','--verbose', action='store_true', help='Verbose output (show payload)')
    args = parser.parse_args()

    packets = []

    def on_packet(pkt):
        try:
            print(pkt_summary(pkt, verbose=args.verbose))
            if args.save is not None:
                packets.append(pkt)
        except Exception as e:
            print('[!] Error printing packet:', e)

    print(f"Starting capture on interface {args.iface} (ctrl-c to stop). BPF filter: {args.filter}")
    try:
        sniff(iface=args.iface, prn=on_packet, filter=args.filter, count=args.count, store=0 if args.save is None else 1)
    except PermissionError:
        print('[!] Permission denied: run as root or use sudo.')
        return
    except KeyboardInterrupt:
        print('\n[+] Capture interrupted by user.')
    finally:
        if args.save and packets:
            try:
                wrpcap(args.save, packets)
                print(f"Saved {len(packets)} packets to {args.save}")
            except Exception as e:
                print('[!] Failed to write pcap:', e)

if __name__ == '__main__':
    main()

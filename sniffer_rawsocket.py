#!/usr/bin/env python3
"""Raw-socket based sniffer (educational).
Linux only (uses AF_PACKET). Requires root.
Parses Ethernet, IPv4, and TCP/UDP/ICMP headers manually.
Usage:
  sudo python3 sniffer_rawsocket.py -i eth0 -c 20 -v
"""
import argparse
import socket
import struct
import datetime
import binascii

def mac_addr(bytes_addr):
    return ':'.join('{:02x}'.format(b) for b in bytes_addr)

def ipv4_addr(addr_bytes):
    return '.'.join(map(str, addr_bytes))

def parse_ethernet_header(data):
    dest_mac, src_mac, proto = struct.unpack('!6s6sH', data[:14])
    return mac_addr(dest_mac), mac_addr(src_mac), socket.htons(proto), data[14:]

def parse_ipv4_header(data):
    version_ihl = data[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0xF) * 4
    ttl, proto, src, target = struct.unpack('!8xBB2x4s4s', data[:20])
    return version, ihl, ttl, proto, ipv4_addr(src), ipv4_addr(target), data[ihl:]

def parse_tcp_header(data):
    (src_port, dest_port, sequence, acknowledgement, offset_reserved_flags) = struct.unpack('!HHLLH', data[:14])
    offset = (offset_reserved_flags >> 12) * 4
    return src_port, dest_port, offset, data[offset:]

def parse_udp_header(data):
    src_port, dest_port, size = struct.unpack('!HHH', data[:6])
    return src_port, dest_port, data[8:]

def parse_icmp_header(data):
    icmp_type, code, checksum = struct.unpack('!BBH', data[:4])
    return icmp_type, code, data[4:]

def hexdump(data, length=64):
    if not data:
        return ''
    h = binascii.hexlify(data[:length]).decode('ascii')
    return h

def main():
    parser = argparse.ArgumentParser(description='Raw socket sniffer (Linux only)')
    parser.add_argument('-i','--iface', default='eth0', help='Interface to bind to')
    parser.add_argument('-c','--count', type=int, default=0, help='Number of packets to capture (0 = unlimited)')
    parser.add_argument('-v','--verbose', action='store_true', help='Verbose output (show payload hex)')
    args = parser.parse_args()

    try:
        conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        conn.bind((args.iface, 0))
    except PermissionError:
        print('[!] Permission denied: run as root or use sudo.')
        return
    except Exception as e:
        print('[!] Failed to create raw socket:', e)
        return

    count = 0
    print(f"Listening on {args.iface}... (ctrl-c to stop)")
    try:
        while True:
            raw_data, addr = conn.recvfrom(65535)
            dest_mac, src_mac, eth_proto, data = parse_ethernet_header(raw_data)
            ts = datetime.datetime.now().isoformat(sep=' ', timespec='seconds')
            line = f"[{ts}] {src_mac} -> {dest_mac} eth_proto={eth_proto}"
            if eth_proto == 8:  # IPv4
                version, ihl, ttl, proto, src_ip, dst_ip, payload = parse_ipv4_header(data)
                line += f" {src_ip} -> {dst_ip} ip_proto={proto} ttl={ttl} ihl={ihl}"
                if proto == 6:  # TCP
                    try:
                        src_port, dst_port, offset, tcp_payload = parse_tcp_header(payload)
                        line += f" TCP {src_port} -> {dst_port} payload_hex={hexdump(tcp_payload)}"
                    except Exception as e:
                        line += f" TCP parse_error:{e}"
                elif proto == 17:  # UDP
                    try:
                        src_port, dst_port, udp_payload = parse_udp_header(payload)
                        line += f" UDP {src_port} -> {dst_port} payload_hex={hexdump(udp_payload)}"
                    except Exception as e:
                        line += f" UDP parse_error:{e}"
                elif proto == 1:  # ICMP
                    try:
                        icmp_type, code, icmp_payload = parse_icmp_header(payload)
                        line += f" ICMP type={icmp_type} code={code} payload_hex={hexdump(icmp_payload)}"
                    except Exception as e:
                        line += f" ICMP parse_error:{e}"
            print(line)
            count += 1
            if args.count and count >= args.count:
                break
    except KeyboardInterrupt:
        print('\n[+] Stopped by user.')
    finally:
        conn.close()

if __name__ == '__main__':
    main()

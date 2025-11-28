#!/bin/bash
# Example commands to generate traffic (run on separate machine or VM in same network)
echo '1) Ping test (ICMP):'
ping -c 4 192.168.1.10
echo '\n2) HTTP request (to trigger TCP payload display):'
curl -I http://192.168.1.10/
echo '\n3) Simple TCP connection (ssh attempt):'
timeout 3 bash -c 'cat < /dev/null > /dev/tcp/192.168.1.10/22' || true

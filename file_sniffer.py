from scapy.all import *
import datetime

log_file = f"network_capture_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"

def save_packets(packet):
    print(f"Saving packet to {log_file}")
    wrpcap(log_file, packet, append=True)

print(f"💾 Saving ALL traffic to: {log_file}")
sniff(iface="eth0", prn=save_packets, count=30, store=1)
print(f"✅ COMPLETE! Check: ls -la *.pcap")

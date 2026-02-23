from scapy.all import *

print("🔍 Starting BASIC packet capture on YOUR eth0 (10.0.2.15)")
print("📡 Capturing 10 packets... Press Ctrl+C to stop early")
print("-" * 60)

def packet_callback(packet):
    print(f"✅ Packet #{len([p for p in []])}: {packet.summary()}")  

sniff(iface="eth0", prn=packet_callback, count=10)

from scapy.all import *

print("🔍 Step 2: HTTP ONLY sniffer on YOUR eth0 (10.0.2.15)")
print("🌐 Only showing HTTP traffic (port 80)")
print("-" * 60)

def http_callback(packet):
    if packet.haslayer(TCP):
      
        if packet[TCP].dport == 80 or packet[TCP].sport == 80:
            print(f"✅ HTTP PACKET: {packet.summary()}")

sniff(iface="eth0", prn=http_callback, filter="tcp port 80", count=20)

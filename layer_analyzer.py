from scapy.all import *

print("🔍 Step 3: LAYER ANALYSIS on YOUR eth0 (10.0.2.15)")
print("📊 Breaking down Ethernet → IP → TCP layers")
print("-" * 70)

def analyze_layers(packet):
    print(f"\n📦 Packet: {packet.summary()}")
    
    if packet.haslayer(Ether):
        print(f"   🖧 MAC Src: {packet[Ether].src}")
        print(f"   🖧 MAC Dst: {packet[Ether].dst}")
    
    if packet.haslayer(IP):
        print(f"   🌐 IPv4 Src: {packet[IP].src} → Dst: {packet[IP].dst}")
    elif packet.haslayer(IPv6):
        print(f"   🌐 IPv6 Src: {packet[IPv6].src} → Dst: {packet[IPv6].dst}")
    
    if packet.haslayer(TCP):
        print(f"   🔌 TCP {packet[TCP].sport} → {packet[TCP].dport}")
        print(f"   🚩 Flags: {packet[TCP].flags}")
    
    if packet.haslayer(Raw):
        payload = bytes(packet[Raw])[:50]
        print(f"   📄 Payload: {payload.hex()}...")

sniff(iface="eth0", prn=analyze_layers, count=8)

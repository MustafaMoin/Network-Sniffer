from scapy.all import *

print("🔍 Step 4: HTTP REQUEST/RESPONSE Parser")
print("🌐 Extracting GET/POST + Response codes")
print("="*70)

def http_parser(packet):
    if packet.haslayer(TCP) and packet.haslayer(Raw):
        payload = bytes(packet[Raw]).decode('utf-8', errors='ignore')
        
        if any(method in payload for method in ['GET ', 'POST ', 'HEAD ']):
            url = payload.split()[1] if len(payload.split()) > 1 else "N/A"
            print(f"🌐 HTTP REQUEST: {payload.split()[0]} {url}")
        
        if 'HTTP/1.' in payload:
            status = payload.split()[1] if len(payload.split()) > 1 else "N/A"
            print(f"📥 HTTP RESPONSE: {status} {payload.split()[2][:50]}")

sniff(iface="eth0", prn=http_parser, filter="tcp port 80", count=15)

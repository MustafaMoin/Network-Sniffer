
"""
 PROFESSIONAL NETWORK SNIFFER - CYBERSECURITY INTERN PROJECT
Target: eth0 (10.0.2.15)
"""
from scapy.all import *
import datetime
import sys

class ProSniffer:
    def __init__(self, iface="eth0"):
        self.iface = iface
        self.count = 0
        print(f"🚀 PRO SNIFFER STARTED on {iface}")
    
    def analyze(self, packet):
        self.count += 1
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        
        print(f"\n[{ts}] #{self.count} {packet.summary()}")
        
        if packet.haslayer(IP) or packet.haslayer(IPv6):
            if packet.haslayer(IP):
                print(f"  IP: {packet[IP].src} → {packet[IP].dst}")
            else:
                print(f"  IP: {packet[IPv6].src} → {packet[IPv6].dst}")
            
            if packet.haslayer(TCP):
                print(f"  TCP: {packet[TCP].sport} → {packet[TCP].dport}")
    
    def run(self, count=25):
        sniff(iface=self.iface, prn=self.analyze, count=count)

if __name__ == "__main__":
    sniffer = ProSniffer("eth0")
    sniffer.run(25)

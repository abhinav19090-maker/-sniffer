from scapy.all import sniff
from datetime import datetime
# import time 

def process_packet(packet):
    print("\n" + "="*60)
    print("📦 New Packet Captured at", datetime.now())

    # Check if packet has IP layer
    if packet.haslayer("IP"):
        ip_layer = packet["IP"]

        print(f"🌐 Source IP      : {ip_layer.src}")
        print(f"🎯 Destination IP : {ip_layer.dst}")
        print(f"📡 Protocol       : {ip_layer.proto}")

    # Check TCP
    if packet.haslayer("TCP"):
        tcp_layer = packet["TCP"]
        print(f"🔌 TCP Port (Src): {tcp_layer.sport}")
        print(f"🔌 TCP Port (Dst): {tcp_layer.dport}")

    # Check UDP
    elif packet.haslayer("UDP"):
        udp_layer = packet["UDP"]
        print(f"📶 UDP Port (Src): {udp_layer.sport}")
        print(f"📶 UDP Port (Dst): {udp_layer.dport}")

    print("="*60)


print("🚀 Starting Network Sniffer... (Capturing 25 packets)\n")
# Capture packets
sniff(prn=process_packet)
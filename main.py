from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP

def process_packet(packet):
    # Default values
    src = dst = proto = "Unknown"

    # IPv4
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
        proto = packet[IP].proto

    # IPv6
    elif packet.haslayer(IPv6):
        src = packet[IPv6].src
        dst = packet[IPv6].dst
        proto = packet[IPv6].nh

    # ARP
    elif packet.haslayer(ARP):
        src = packet[ARP].psrc
        dst = packet[ARP].pdst
        proto = "ARP"

    # TCP/UDP mapping for readability
    if packet.haslayer(TCP):
        proto = "TCP"
    elif packet.haslayer(UDP):
        proto = "UDP"
    elif packet.haslayer(ICMP):
        proto = "ICMP"

    print(f"{proto} Packet: {src} → {dst}")

print("Starting packet capture (Press Ctrl+C to stop)...")
sniff(prn=process_packet, store=False)
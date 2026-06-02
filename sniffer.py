from scapy.all import sniff, IP, TCP, UDP

def packet_callback(packet):
    # Check if the packet has an IP layer
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        protocol = "Unknown"

        if packet.haslayer(TCP):
            protocol = "TCP"
        elif packet.haslayer(UDP):
            protocol = "UDP"

        print(f"[+] Protocol: {protocol} | Src: {ip_layer.src} -> Dst: {ip_layer.dst}")

print("[*] Starting Scapy Sniffer...")
# Sniff indefinitely, calling packet_callback for each packet
sniff(prn=packet_callback, store=0)

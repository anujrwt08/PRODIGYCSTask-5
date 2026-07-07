from scapy.all import sniff, IP, TCP, UDP, Raw

def process_packet(packet):
    if packet.haslayer(IP):
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        protocol = packet[IP].proto
        
        print(f"Source IP: {ip_src} | Destination IP: {ip_dst} | Protocol: {protocol}")
        
        if packet.haslayer(Raw):
            print(f"Payload: {packet[Raw].load}")
            
        print("-" * 60)

def main():
    print("--- Network Packet Analyzer ---")
    print("Press Ctrl+C to stop sniffing.")
    try:
        sniff(prn=process_packet, store=False)
    except KeyboardInterrupt:
        print("\nPacket sniffing stopped.")
    except PermissionError:
        print("Permission denied. Please run the script with administrative/root privileges.")

if __name__ == "__main__":
    main()
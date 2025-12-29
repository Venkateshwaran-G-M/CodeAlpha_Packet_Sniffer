from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

def process_packet(packet):
    print("\nNew packet captured!\n")
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        print(f"{src_ip} -> {dst_ip}")
        print(f"Source IP:      {src_ip}")
        print(f"Destination IP: {dst_ip}")

        if packet.haslayer(TCP):
            print("\nProtocol: TCP")
            s_port = packet[TCP].sport
            d_port = packet[TCP].dport
            print(f"Source port:      {s_port} ({src_ip}:{s_port})")
            print(f"Destination port: {d_port} ({dst_ip}:{d_port})")
        elif packet.haslayer(UDP):
            print("Protocol: UDP")
            s_port = packet[UDP].sport
            d_port = packet[UDP].dport
            print(f"Source port:       {s_port} ({src_ip}:{s_port})")
            print(f"Destinatioon port: {d_port} ({dst_ip}:{d_port})")
        else:
            print("Protocol: Other")
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            try:
                readable_data = payload.decode('utf-8', errors='ignore')
                print(f"Payload (decoded): {readable_data}")
            except:
                print("Payload present but not readable")

print("Starting packet capture... Press Ctrl+C to stop.")
sniff(prn=process_packet, store=False)
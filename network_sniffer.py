from scapy.all import sniff, IP

def packet_callback(packet):
    if packet.haslayer(IP):

        protocol = packet[IP].proto

        if protocol == 6:
            proto_name = "TCP"
        elif protocol == 17:
            proto_name = "UDP"
        elif protocol == 1:
            proto_name = "ICMP"
        else:
            proto_name = str(protocol)

        print("\n==========================")
        print(f"Source IP      : {packet[IP].src}")
        print(f"Destination IP : {packet[IP].dst}")
        print(f"Protocol       : {proto_name}")

sniff(prn=packet_callback, count=20)
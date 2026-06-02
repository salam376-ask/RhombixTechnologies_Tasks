import socket

import struct

import sys



def main():

    # Create a raw socket to capture all network packets (Linux compatible)

    # For Windows, additional IOCTL configurations are required.

    try:

        # socket.ntohs(0x0003) captures all protocols (ETH_P_ALL)

        sniffer_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))

    except PermissionError:

        print("[-] Error: Permission denied. Please run this script with sudo/root privileges.")

        sys.exit(1)

    except AttributeError:

        print("[-] Error: AF_PACKET is native to Linux. For Windows, consider using Scapy.")

        sys.exit(1)



    print("[*] Network Sniffer initialized. Capturing packets... Press Ctrl+C to stop.")



    try:

        while True:

            # Receive raw data from the network interface

            raw_data, addr = sniffer_socket.recvfrom(65535)

            

            # Unpack the Ethernet Header (First 14 bytes)

            eth_header = raw_data[:14]

            eth_data = struct.unpack('!6s6sH', eth_header)

            

            # Protocol 0x0800 signifies Internet Protocol (IPv4)

            eth_protocol = socket.ntohs(eth_data[2])

            

            if eth_protocol == 8:

                # Parse IP Header (Next 20 bytes)

                ip_header = raw_data[14:34]

                ip_data = struct.unpack('!BBHHHBBH4s4s', ip_header)

                

                # Extract Version and Header Length

                version_ihl = ip_data[0]

                version = version_ihl >> 4

                ihl = (version_ihl & 0xF) * 4

                

                # Extract Protocol Type and IP Addresses

                protocol_type = ip_data[6]

                src_ip = socket.inet_ntoa(ip_data[8])

                dest_ip = socket.inet_ntoa(ip_data[9])

                

                # Map common protocols for readability

                protocol_name = "Unknown"

                if protocol_type == 6:

                    protocol_name = "TCP"

                elif protocol_type == 17:

                    protocol_name = "UDP"

                elif protocol_type == 1:

                    protocol_name = "ICMP"

                

                print(f"\n[+] IPv4 Packet Captured:")

                print(f"    |- Version: {version} | Header Length: {ihl} bytes")

                print(f"    |- Protocol: {protocol_name} ({protocol_type})")

                print(f"    |- Source IP:      {src_ip}")

                print(f"    |- Destination IP: {dest_ip}")

                

    except KeyboardInterrupt:

        print("\n[*] Stopping network sniffer. Goodbye!")

        sys.exit(0)



if __name__ == "__main__":

    main()

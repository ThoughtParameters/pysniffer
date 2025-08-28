# src/pysniffer/__main__.py

import argparse
from .sniffer import PacketSniffer


def main():
    """
    Main function to run the packet sniffer from the command line.
    """
    parser = argparse.ArgumentParser(
        description="PySniffer - A simple Python packet sniffer.",
        epilog='Example: pysniffer -i eth0 -f "tcp port 80" -c 100',
    )
    parser.add_argument(
        "-i",
        "--interface",
        type=str,
        help="Network interface to sniff on (e.g., eth0, wlan0).",
    )
    parser.add_argument(
        "-f",
        "--filter",
        type=str,
        default="",
        help="BPF filter for capturing packets (e.g., 'tcp and port 80').",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 for unlimited).",
    )
    parser.add_argument(
        "-s",
        "--save-file",
        type=str,
        help="Save captured packets to a .pcap file.",
    )

    args = parser.parse_args()

    sniffer = PacketSniffer(
        interface=args.interface,
        packet_filter=args.filter,
        count=args.count,
        save_file=args.save_file,
    )
    sniffer.start_sniffing()


if __name__ == "__main__":
    main()

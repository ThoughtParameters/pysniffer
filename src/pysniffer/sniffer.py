# src/pysniffer/sniffer.py

import sys
from typing import Optional

from scapy.all import sniff, Packet, wrpcap, load_contrib, DNS
from scapy.layers.l2 import ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from rich.console import Console
from rich.table import Table
from rich.live import Live


# Load Scapy's HTTP layer
load_contrib("http")
from scapy.layers.http import HTTPRequest  # noqa: E402


class PacketSniffer:
    """
    A class to sniff network packets and display them in a formatted table.
    """

    def __init__(
        self,
        interface: Optional[str] = None,
        packet_filter: str = "",
        count: int = 0,
        save_file: Optional[str] = None,
    ):
        """
        Initializes the PacketSniffer.

        Args:
            interface (Optional[str]): The network interface to sniff on.
                If None, Scapy will try to find a default.
            packet_filter (str): BPF filter string for the sniffer.
            count (int): Number of packets to capture. 0 for infinity.
            save_file (Optional[str]): File path to save captured packets.
        """
        self.interface = interface
        self.packet_filter = packet_filter
        self.count = count
        self.save_file = save_file
        self.console = Console()
        self.table = self._create_table()
        self.packet_list = []

    def _create_table(self) -> Table:
        """Creates the table structure for displaying packets."""
        table = Table(
            title="PySniffer Live Packet Capture",
            caption="Press Ctrl+C to stop sniffing",
            show_header=True,
            header_style="bold magenta",
            box=None,
        )
        table.add_column("No.", style="dim", width=6)
        table.add_column("Time", style="green")
        table.add_column("Source IP", style="yellow")
        table.add_column("Dest. IP", style="yellow")
        table.add_column("Protocol", style="cyan")
        table.add_column("Length", style="blue")
        table.add_column("Info", style="white")
        return table

    def _process_packet(self, packet: Packet) -> None:
        """
        Callback function to process each captured packet.
        """
        self.packet_list.append(packet)
        num = len(self.packet_list)

        # Default values
        src_ip, dst_ip, proto, info = "N/A", "N/A", "N/A", ""

        if packet.haslayer(ARP):
            arp_layer = packet[ARP]
            src_ip = arp_layer.psrc
            dst_ip = arp_layer.pdst
            proto = "ARP"
            if arp_layer.op == 1:  # who-has
                info = f"Who has {arp_layer.pdst}? Tell {arp_layer.psrc}"
            elif arp_layer.op == 2:  # is-at
                info = f"{arp_layer.psrc} is at {arp_layer.hwsrc}"

        elif packet.haslayer(IP):
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst

            if packet.haslayer(TCP):
                tcp_layer = packet[TCP]
                proto = "TCP"
                # Bitwise AND to check for flags
                flags = ""
                if tcp_layer.flags & 0x02:
                    flags += "S"  # SYN
                if tcp_layer.flags & 0x10:
                    flags += "A"  # ACK
                if tcp_layer.flags & 0x01:
                    flags += "F"  # FIN
                if tcp_layer.flags & 0x04:
                    flags += "R"  # RST
                if tcp_layer.flags & 0x08:
                    flags += "P"  # PSH
                if tcp_layer.flags & 0x20:
                    flags += "U"  # URG
                info = f"Src Port: {tcp_layer.sport}, "
                info += f"Dst Port: {tcp_layer.dport}, Flags: {flags}"

                if packet.haslayer(HTTPRequest):
                    http_layer = packet[HTTPRequest]
                    proto = "HTTP"
                    method = http_layer.Method.decode()
                    host = http_layer.Host.decode()
                    path = http_layer.Path.decode()
                    info = f"Request: {method} {host}{path}"

            elif packet.haslayer(UDP):
                udp_layer = packet[UDP]
                proto = "UDP"
                info = f"Src Port: {udp_layer.sport}, Dst Port: {udp_layer.dport}"

                if packet.haslayer(DNS):
                    dns_layer = packet[DNS]
                    proto = "DNS"
                    if dns_layer.qr == 0:  # Query
                        qname = dns_layer.qd.qname.decode()
                        info = f"Query for {qname}"
                    elif dns_layer.qr == 1:  # Response
                        qname = dns_layer.qd.qname.decode()
                        info = f"Response for {qname}"

            elif packet.haslayer(ICMP):
                icmp_layer = packet[ICMP]
                proto = "ICMP"
                info = f"Type: {icmp_layer.type}, Code: {icmp_layer.code}"

            else:
                proto_num = ip_layer.proto
                proto_map = {1: "ICMP", 6: "TCP", 17: "UDP"}
                proto = proto_map.get(proto_num, str(proto_num))

        self.table.add_row(
            str(num),
            f"{packet.time:.6f}",
            src_ip,
            dst_ip,
            proto,
            str(len(packet)),
            info,
        )

    def start_sniffing(self) -> None:
        """
        Starts the packet sniffing process and displays packets in real-time.
        """
        try:
            self.console.print("[bold green]Starting packet sniffer...[/bold green]")
            with Live(
                self.table, console=self.console, screen=False, refresh_per_second=4
            ):
                sniff(
                    iface=self.interface,
                    prn=self._process_packet,
                    filter=self.packet_filter,
                    count=self.count,
                    store=False,  # Do not store packets in memory (we handle it)
                )

        except PermissionError:
            self.console.print("[bold red]Error: Permission denied.[/bold red]")
            self.console.print("Run with root/administrator privileges.")
            sys.exit(1)
        except Exception as e:
            self.console.print(f"[bold red]An unexpected error: {e}[/bold red]")
            sys.exit(1)
        finally:
            self.console.print("\n[bold yellow]Sniffing stopped.[/bold yellow]")
            if self.save_file:
                self.save_packets()

    def save_packets(self):
        """Saves the captured packets to a pcap file."""
        if not self.packet_list:
            self.console.print("[bold yellow]No packets to save.[/bold yellow]")
            return

        try:
            save_msg = (
                f"\n[bold green]Saving {len(self.packet_list)} packets to "
                f"{self.save_file}...[/bold green]"
            )
            self.console.print(save_msg)
            wrpcap(self.save_file, self.packet_list)
            self.console.print("[bold green]Packets saved.[/bold green]")
        except Exception as e:
            self.console.print(f"[bold red]Error saving: {e}[/bold red]")

    def get_packets(self):
        """Returns the list of captured packets."""
        return self.packet_list

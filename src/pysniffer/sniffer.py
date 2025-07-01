# src/pysniffer/sniffer.py

import sys
from typing import Optional, Callable

from scapy.all import sniff, Packet
from scapy.layers.inet import IP, TCP, UDP, ICMP
from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.text import Text

class PacketSniffer:
    """
    A class to sniff network packets and display them in a formatted table.
    """

    def __init__(self, interface: Optional[str] = None, packet_filter: str = "", count: int = 0):
        """
        Initializes the PacketSniffer.

        Args:
            interface (Optional[str]): The network interface to sniff on.
                                       If None, Scapy will try to find a default.
            packet_filter (str): BPF filter string to apply to the sniffer.
            count (int): Number of packets to capture. 0 means infinity.
        """
        self.interface = interface
        self.packet_filter = packet_filter
        self.count = count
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

        if packet.haslayer(IP):
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            proto_num = ip_layer.proto
            
            # Map protocol number to name
            proto_map = {1: "ICMP", 6: "TCP", 17: "UDP"}
            proto = proto_map.get(proto_num, str(proto_num))

            if packet.haslayer(TCP):
                tcp_layer = packet[TCP]
                info = f"Seq: {tcp_layer.seq}, Ack: {tcp_layer.ack}, Win: {tcp_layer.window}"
            elif packet.haslayer(UDP):
                udp_layer = packet[UDP]
                info = f"Src Port: {udp_layer.sport}, Dst Port: {udp_layer.dport}"
            elif packet.haslayer(ICMP):
                icmp_layer = packet[ICMP]
                info = f"Type: {icmp_layer.type}, Code: {icmp_layer.code}"

        self.table.add_row(
            str(num),
            f"{packet.time:.6f}",
            src_ip,
            dst_ip,
            proto,
            str(len(packet)),
            info
        )

    def start_sniffing(self) -> None:
        """
        Starts the packet sniffing process and displays packets in real-time.
        """
        try:
            self.console.print("[bold green]Starting packet sniffer...[/bold green]")
            with Live(self.table, console=self.console, screen=False, refresh_per_second=4) as live:
                sniff(
                    iface=self.interface,
                    prn=self._process_packet,
                    filter=self.packet_filter,
                    count=self.count,
                    store=False  # Do not store packets in memory (we handle it)
                )

        except PermissionError:
            self.console.print("[bold red]Error: Permission denied.[/bold red]")
            self.console.print("Please run the script with root/administrator privileges.")
            sys.exit(1)
        except Exception as e:
            self.console.print(f"[bold red]An unexpected error occurred: {e}[/bold red]")
            sys.exit(1)
        finally:
            self.console.print("\n[bold yellow]Sniffing stopped.[/bold yellow]")

    def get_packets(self):
        """Returns the list of captured packets."""
        return self.packet_list


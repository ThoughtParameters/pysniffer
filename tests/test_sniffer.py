# tests/test_sniffer.py

import unittest
from unittest.mock import patch, MagicMock
from src.pysniffer.sniffer import PacketSniffer
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.packet import Packet

import io

from rich.console import Console

class TestPacketSniffer(unittest.TestCase):
    """
    Unit tests for the PacketSniffer class.
    """

    def setUp(self):
        """Set up a PacketSniffer instance for testing."""
        self.sniffer = PacketSniffer(interface="test_iface", packet_filter="tcp", count=10)

    def test_init(self):
        """Test the constructor."""
        self.assertEqual(self.sniffer.interface, "test_iface")
        self.assertEqual(self.sniffer.packet_filter, "tcp")
        self.assertEqual(self.sniffer.count, 10)
        self.assertIsNotNone(self.sniffer.console)
        self.assertIsNotNone(self.sniffer.table)

    def test_create_table(self):
        """Test the table creation method."""
        table = self.sniffer._create_table()
        self.assertEqual(len(table.columns), 7)
        self.assertEqual(table.columns[0].header, "No.")
        self.assertEqual(table.columns[2].header, "Source IP")
        self.assertEqual(table.columns[4].header, "Protocol")

    def test_process_packet_ip_tcp(self):
        """Test processing of an IP/TCP packet."""
        # Create a mock TCP packet
        packet = IP(src="192.168.1.1", dst="8.8.8.8")/TCP(sport=12345, dport=443)
        packet.time = 1234567890.123456

        self.sniffer._process_packet(packet)
        
        self.assertEqual(len(self.sniffer.packet_list), 1)
        self.assertEqual(self.sniffer.table.row_count, 1)

        output = io.StringIO()
        console = Console(file=output)
        console.print(self.sniffer.table)
        
        rendered = output.getvalue()  # Trigger the console output

        lines = rendered.splitlines()

        columns = lines[-3].split(" ")
        columns = [col.strip() for col in columns if col.strip()]

        self.assertEqual(columns[0], "1")  # No.
        self.assertEqual(columns[1], "1234567890.1…")  # Time
        self.assertEqual(columns[2], "192.168.1.1")  # Source IP
        self.assertEqual(columns[3], "8.8.8.8")  # Destination IP
        self.assertEqual(columns[4], "TCP")
        self.assertEqual(columns[5], "40")  # Length (TCP header + IP header)

    def test_process_packet_ip_udp(self):
        """Test processing of an IP/UDP packet."""
        packet = IP(src="192.168.1.2", dst="8.8.4.4")/UDP(sport=54321, dport=53)
        packet.time = 1234567891.123456
        self.sniffer._process_packet(packet)

        output = io.StringIO()
        console = Console(file=output)
        console.print(self.sniffer.table)
        
        rendered = output.getvalue()  # Trigger the console output

        lines = rendered.splitlines()

        columns = lines[-4].split(" ")
        columns = [col.strip() for col in columns if col.strip()]

        self.assertEqual(columns[4], "UDP")
    
    def test_process_packet_ip_icmp(self):
        """Test processing of an IP/ICMP packet."""
        packet = IP(src="192.168.1.3", dst="1.1.1.1")/ICMP()
        packet.time = 1234567892.123456
        self.sniffer._process_packet(packet)

        output = io.StringIO()
        console = Console(file=output)
        console.print(self.sniffer.table)
        
        rendered = output.getvalue()  # Trigger the console output

        lines = rendered.splitlines()

        columns = lines[-3].split(" ")
        columns = [col.strip() for col in columns if col.strip()]

        self.assertEqual(columns[4], "ICMP")

    @patch('src.pysniffer.sniffer.sniff')
    @patch('src.pysniffer.sniffer.Live')
    def test_start_sniffing(self, mock_live, mock_sniff):
        """Test the main sniffing loop."""
        # Mock the Live context manager
        mock_live_instance = MagicMock()
        mock_live.return_value.__enter__.return_value = mock_live_instance

        self.sniffer.start_sniffing()

        mock_sniff.assert_called_once_with(
            iface="test_iface",
            prn=self.sniffer._process_packet,
            filter="tcp",
            count=10,
            store=False
        )
        mock_live.assert_called_once()
        
    @patch('src.pysniffer.sniffer.sniff', side_effect=PermissionError)
    @patch('src.pysniffer.sniffer.sys.exit')
    def test_start_sniffing_permission_error(self, mock_exit, mock_sniff):
        """Test handling of PermissionError."""
        self.sniffer.start_sniffing()
        mock_exit.assert_called_once_with(1)

if __name__ == '__main__':
    unittest.main()

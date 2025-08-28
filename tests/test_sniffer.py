# tests/test_sniffer.py

import unittest
from unittest.mock import patch, MagicMock
from src.pysniffer.sniffer import PacketSniffer
from scapy.all import rdpcap
from scapy.layers.inet import IP, TCP, UDP, ICMP
import os


class TestPacketSniffer(unittest.TestCase):
    """
    Unit tests for the PacketSniffer class.
    """

    def setUp(self):
        """Set up a PacketSniffer instance for testing."""
        self.sniffer = PacketSniffer(
            interface="test_iface", packet_filter="tcp", count=10
        )

    def test_init(self):
        """Test the constructor."""
        self.assertEqual(self.sniffer.interface, "test_iface")
        self.assertEqual(self.sniffer.packet_filter, "tcp")
        self.assertEqual(self.sniffer.count, 10)
        self.assertIsNone(self.sniffer.save_file)
        self.assertIsNotNone(self.sniffer.console)
        self.assertIsNotNone(self.sniffer.table)

    def test_init_with_save_file(self):
        """Test constructor with save_file."""
        sniffer = PacketSniffer(save_file="test.pcap")
        self.assertEqual(sniffer.save_file, "test.pcap")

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
        packet = IP(src="192.168.1.1", dst="8.8.8.8") / TCP(
            sport=12345, dport=443, flags="S"
        )
        packet.time = 1234567890.123456

        self.sniffer._process_packet(packet)

        self.assertEqual(len(self.sniffer.packet_list), 1)
        self.assertEqual(self.sniffer.table.row_count, 1)

        # Check the table content directly
        self.assertEqual(self.sniffer.table.columns[2]._cells[0], "192.168.1.1")
        self.assertEqual(self.sniffer.table.columns[3]._cells[0], "8.8.8.8")
        self.assertEqual(self.sniffer.table.columns[4]._cells[0], "TCP")
        self.assertIn("Flags: S", self.sniffer.table.columns[6]._cells[0])

    def test_process_packet_ip_udp(self):
        """Test processing of an IP/UDP packet."""
        packet = IP(src="192.168.1.2", dst="8.8.4.4") / UDP(
            sport=54321, dport=53
        )
        packet.time = 1234567891.123456
        self.sniffer._process_packet(packet)

        self.assertEqual(self.sniffer.table.columns[4]._cells[0], "UDP")

    def test_process_packet_ip_icmp(self):
        """Test processing of an IP/ICMP packet."""
        packet = IP(src="192.168.1.3", dst="1.1.1.1") / ICMP()
        packet.time = 1234567892.123456
        self.sniffer._process_packet(packet)

        self.assertEqual(self.sniffer.table.columns[4]._cells[0], "ICMP")

    @patch("src.pysniffer.sniffer.sniff")
    @patch("src.pysniffer.sniffer.Live")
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
            store=False,
        )
        mock_live.assert_called_once()

    @patch("src.pysniffer.sniffer.sniff", side_effect=PermissionError)
    @patch("src.pysniffer.sniffer.sys.exit")
    def test_start_sniffing_permission_error(self, mock_exit, mock_sniff):
        """Test handling of PermissionError."""
        self.sniffer.start_sniffing()
        mock_exit.assert_called_once_with(1)

    @patch("src.pysniffer.sniffer.wrpcap")
    def test_save_packets(self, mock_wrpcap):
        """Test the packet saving functionality."""
        sniffer = PacketSniffer(save_file="test.pcap")
        # Add a mock packet
        sniffer.packet_list.append(IP() / TCP())

        sniffer.save_packets()

        mock_wrpcap.assert_called_once_with("test.pcap", sniffer.packet_list)


class TestPacketProcessingFromPcap(unittest.TestCase):
    """
    Tests the processing of various packet types from a sample pcap file.
    """

    def setUp(self):
        """Set up the sniffer and load packets from pcap."""
        self.sniffer = PacketSniffer()
        pcap_file = os.path.join(
            os.path.dirname(__file__), "test_packets.pcap"
        )
        self.packets = rdpcap(pcap_file)

    def test_process_arp_packet(self):
        """Test processing of an ARP packet."""
        arp_packet = self.packets[0]
        self.sniffer._process_packet(arp_packet)
        self.assertEqual(self.sniffer.table.row_count, 1)
        # To get the cell value, we need to render the table or access
        # internal structures. This is a simplified check on the protocol.
        self.assertEqual(self.sniffer.table.columns[4]._cells[0], "ARP")

    def test_process_tcp_packet(self):
        """Test processing of a TCP packet."""
        tcp_packet = self.packets[2]
        self.sniffer._process_packet(tcp_packet)
        self.assertEqual(self.sniffer.table.columns[4]._cells[0], "TCP")
        self.assertIn("Flags: S", self.sniffer.table.columns[6]._cells[0])

    def test_process_udp_packet(self):
        """Test processing of a UDP packet."""
        udp_packet = self.packets[3]
        self.sniffer._process_packet(udp_packet)
        self.assertEqual(self.sniffer.table.columns[4]._cells[0], "UDP")

    def test_process_icmp_packet(self):
        """Test processing of an ICMP packet."""
        icmp_packet = self.packets[4]
        self.sniffer._process_packet(icmp_packet)
        self.assertEqual(self.sniffer.table.columns[4]._cells[0], "ICMP")

    def test_process_dns_query_packet(self):
        """Test processing of a DNS query packet."""
        dns_query_packet = self.packets[5]
        self.sniffer._process_packet(dns_query_packet)
        self.assertEqual(self.sniffer.table.columns[4]._cells[0], "DNS")
        self.assertIn(
            "Query for google.com.", self.sniffer.table.columns[6]._cells[0]
        )

    def test_process_dns_response_packet(self):
        """Test processing of a DNS response packet."""
        dns_response_packet = self.packets[6]
        self.sniffer._process_packet(dns_response_packet)
        self.assertEqual(self.sniffer.table.columns[4]._cells[0], "DNS")
        self.assertIn(
            "Response for www.example.com.",
            self.sniffer.table.columns[6]._cells[0],
        )

    def test_process_http_request_packet(self):
        """Test processing of an HTTP request packet."""
        http_packet = self.packets[7]
        self.sniffer._process_packet(http_packet)
        self.assertEqual(self.sniffer.table.columns[4]._cells[0], "HTTP")
        self.assertIn(
            "Request: GET example.com/",
            self.sniffer.table.columns[6]._cells[0]
        )


if __name__ == "__main__":
    unittest.main()

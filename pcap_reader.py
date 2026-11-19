"""Open a pcap file, parse every packet and keep the results in memory.

This module covers task 1 of the coursework. The pcap file is opened,
every packet is decoded with dpkt and the information that the other
modules need is stored in a list of PacketInfo objects. After that the
file is closed and the rest of the program only works with the list,
so the file does not have to be read again.

Both the classic pcap format and the newer pcapng format are supported.
"""

import socket
import sys
from dataclasses import dataclass
from typing import Any, BinaryIO

import dpkt  # type: ignore[import-untyped]

# Link layer types that this module knows how to decode.
# The numbers come from https://www.tcpdump.org/linktypes.html
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_IP = (12, 14, 101)
LINKTYPE_LINUX_SLL = 113
SUPPORTED_LINKTYPES = (LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL) + LINKTYPE_RAW_IP


@dataclass
class PacketInfo:
    """The parts of one packet that are used by the analysis.

    A dataclass is used because every packet has the same fields, and
    writing packet.src_ip is easier to read than packet[3]. The IP
    addresses are None for packets that are not IP (for example ARP).
    """

    timestamp: float
    length: int
    protocol: str
    src_ip: str | None
    dst_ip: str | None
    payload: bytes


def ip_to_text(raw_address: bytes) -> str:
    """Convert a packed IPv4 or IPv6 address into a readable string.

    Based on the dpkt example "Print Packets":
    https://dpkt.readthedocs.io/en/latest/print_packets.html
    """
    if len(raw_address) == 4:
        return socket.inet_ntoa(raw_address)
    return socket.inet_ntop(socket.AF_INET6, raw_address)


def get_network_layer(buffer: bytes, datalink: int) -> Any:
    """Remove the link layer header and return the network layer object.

    The return type is Any because dpkt can return many different
    classes here (IP, IP6, ARP, ...) or plain bytes if it does not
    recognise the protocol.
    """
    if datalink == LINKTYPE_ETHERNET:
        return dpkt.ethernet.Ethernet(buffer).data
    if datalink == LINKTYPE_LINUX_SLL:
        return dpkt.sll.SLL(buffer).data
    if datalink in LINKTYPE_RAW_IP:
        return dpkt.ip.IP(buffer)
    raise ValueError(f"link layer type {datalink} is not supported")


def get_protocol_name(network_layer: Any) -> str:
    """Work out a name for the traffic type of a packet.

    The name is taken from the dpkt class name, so new protocols are
    added automatically (TCP, UDP, IGMP, ICMP, ICMP6, ARP, ...).
    """
    if isinstance(network_layer, (dpkt.ip.IP, dpkt.ip6.IP6)):
        transport_layer = network_layer.data
        # dpkt leaves the data as bytes if it can not decode it,
        # for example IP fragments or unusual protocols.
        if isinstance(transport_layer, bytes):
            return f"IP protocol {network_layer.p}"
        return type(transport_layer).__name__
    if isinstance(network_layer, bytes):
        return "Unknown"
    return type(network_layer).__name__


def parse_packet(timestamp: float, buffer: bytes,
                 datalink: int) -> PacketInfo:
    """Decode one packet and put the useful information in a PacketInfo."""
    network_layer = get_network_layer(buffer, datalink)
    protocol = get_protocol_name(network_layer)

    src_ip = None
    dst_ip = None
    payload = b""
    if isinstance(network_layer, (dpkt.ip.IP, dpkt.ip6.IP6)):
        src_ip = ip_to_text(network_layer.src)
        dst_ip = ip_to_text(network_layer.dst)
        transport_layer = network_layer.data
        # Keep the TCP/UDP payload so that emails and URLs can be
        # searched later without decoding the packet again.
        if isinstance(transport_layer, (dpkt.tcp.TCP, dpkt.udp.UDP)):
            payload = bytes(transport_layer.data)

    # len() of the whole buffer, as asked for in the coursework
    return PacketInfo(timestamp, len(buffer), protocol,
                      src_ip, dst_ip, payload)


def open_reader(pcap_file: BinaryIO) -> Any:
    """Return a dpkt reader for a pcap or pcapng file.

    dpkt raises ValueError if the file header is wrong, so the classic
    pcap reader is tried first and then the pcapng reader.
    """
    try:
        return dpkt.pcap.Reader(pcap_file)
    except ValueError:
        pcap_file.seek(0)
        return dpkt.pcapng.Reader(pcap_file)


def read_pcap(filename: str) -> list[PacketInfo]:
    """Open and parse a pcap file and return a list of packets.

    An empty list is returned if the file can not be read. Packets that
    are damaged are skipped and counted.
    """
    packets: list[PacketInfo] = []
    skipped = 0
    try:
        # "with" makes sure the file is closed again
        with open(filename, "rb") as pcap_file:
            print(f"[*] Opened file {filename}")
            reader = open_reader(pcap_file)
            datalink = reader.datalink()
            # check this once here, otherwise every packet would fail
            if datalink not in SUPPORTED_LINKTYPES:
                raise ValueError(f"link layer type {datalink} "
                                 "is not supported")
            for timestamp, buffer in reader:
                try:
                    packets.append(parse_packet(timestamp, buffer, datalink))
                except (dpkt.UnpackError, ValueError) as error:
                    skipped += 1
                    print(f"[!] Skipped a damaged packet: {error}",
                          file=sys.stderr)
        print(f"[*] Closed file {filename}")
    except FileNotFoundError:
        print(f"[!] Error: the file {filename} does not exist",
              file=sys.stderr)
    except PermissionError:
        print(f"[!] Error: no permission to read {filename} "
              "(or it is a folder)", file=sys.stderr)
    except IsADirectoryError:
        print(f"[!] Error: {filename} is a folder, not a file",
              file=sys.stderr)
    except ValueError as error:
        print(f"[!] Error: {filename} is not a valid pcap file ({error})",
              file=sys.stderr)
    except dpkt.NeedData:
        print(f"[!] Error: {filename} is empty, too short or not a "
              "pcap file",
              file=sys.stderr)

    if packets:
        print(f"[*] Parsed {len(packets)} packets successfully "
              f"({skipped} skipped)")
    return packets

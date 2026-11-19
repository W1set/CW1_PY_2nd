"""Count how many packets were sent between each pair of IP addresses.

This module covers task 4 of the coursework. The dictionary key is a
tuple (source IP, destination IP). Because a tuple keeps its order,
("A", "B") and ("B", "A") are different keys, so traffic from A to B is
counted separately from traffic from B to A.
"""

from pcap_reader import PacketInfo

IpPair = tuple[str, str]


def count_ip_pairs(packets: list[PacketInfo]) -> dict[IpPair, int]:
    """Return a dictionary {(source IP, destination IP): packet count}."""
    pair_counts: dict[IpPair, int] = {}
    for packet in packets:
        # non-IP packets (for example ARP) have no IP addresses
        if packet.src_ip is None or packet.dst_ip is None:
            continue
        pair = (packet.src_ip, packet.dst_ip)
        pair_counts[pair] = pair_counts.get(pair, 0) + 1
    return pair_counts


def sort_ip_pairs(pair_counts: dict[IpPair, int]) -> list[tuple[IpPair, int]]:
    """Return the pairs as a list sorted by packet count, largest first."""
    return sorted(pair_counts.items(), key=lambda item: item[1],
                  reverse=True)


def print_ip_pairs(sorted_pairs: list[tuple[IpPair, int]]) -> None:
    """Print the IP pairs and counts in aligned columns."""
    print("\n=== Task 4: Packets per IP address pair ===")
    if not sorted_pairs:
        print("No IP packets found")
        return

    # make the columns as wide as the longest address (IPv6 is long)
    width = len("Destination IP")
    for (source, destination), _ in sorted_pairs:
        width = max(width, len(source), len(destination))

    header = (f"{'Source IP':<{width}}  ->  "
              f"{'Destination IP':<{width}}  Packets")
    print(header)
    print("-" * len(header))
    for (source, destination), count in sorted_pairs:
        print(f"{source:<{width}}  ->  {destination:<{width}}  {count:>7}")

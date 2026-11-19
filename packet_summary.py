"""Summarise the packets in a table with one row for each traffic type.

This module covers task 2 of the coursework. The traffic types are not
hardcoded: a new row is added for every protocol name that appears in
the capture.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from pcap_reader import PacketInfo


@dataclass
class TypeSummary:
    """Running totals for one traffic type."""

    count: int
    first_timestamp: float
    last_timestamp: float
    total_length: int

    def mean_length(self) -> float:
        """Return the mean packet length in bytes."""
        return self.total_length / self.count


def format_timestamp(timestamp: float) -> str:
    """Turn a pcap timestamp (seconds since 1970) into a readable string.

    UTC is used so that the output is the same on every computer.
    """
    time = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    return time.strftime("%Y-%m-%d %H:%M:%S.%f")


def summarise_packets(packets: list[PacketInfo]) -> dict[str, TypeSummary]:
    """Count packets, first/last timestamp and total length per type."""
    summary: dict[str, TypeSummary] = {}
    for packet in packets:
        if packet.protocol not in summary:
            # first packet of this type, so start a new row
            summary[packet.protocol] = TypeSummary(
                1, packet.timestamp, packet.timestamp, packet.length)
        else:
            row = summary[packet.protocol]
            row.count += 1
            row.total_length += packet.length
            # min/max in case the packets are not in time order
            row.first_timestamp = min(row.first_timestamp, packet.timestamp)
            row.last_timestamp = max(row.last_timestamp, packet.timestamp)
    return summary


def print_summary_table(summary: dict[str, TypeSummary]) -> None:
    """Print the summary as a table, biggest traffic type first."""
    header = (f"{'Type':<14}{'Packets':>9}   {'First timestamp (UTC)':<29}"
              f"{'Last timestamp (UTC)':<29}{'Mean length':>12}")
    print("\n=== Task 2: Packet summary ===")
    print(header)
    print("-" * len(header))

    # sort the rows by number of packets, largest first
    rows = sorted(summary.items(), key=lambda item: item[1].count,
                  reverse=True)
    for protocol, row in rows:
        print(f"{protocol:<14}{row.count:>9}   "
              f"{format_timestamp(row.first_timestamp):<29}"
              f"{format_timestamp(row.last_timestamp):<29}"
              f"{row.mean_length():>12.2f}")

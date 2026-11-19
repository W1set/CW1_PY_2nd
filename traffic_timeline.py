"""Plot the number of packets against time and flag heavy traffic.

This module covers task 6 of the coursework.
    a) The packets are grouped into time intervals of equal length.
       For every interval the start time and the number of packets are
       stored. The threshold for very heavy traffic is the mean number
       of packets per interval plus two standard deviations.
    b) The counts are plotted as a line chart, the threshold is drawn as
       a horizontal line and the intervals above it are marked in red.

References:
    statistics module (mean and stdev):
    https://docs.python.org/3/library/statistics.html
    Formatting dates on the x axis (matplotlib docs):
    https://matplotlib.org/stable/api/dates_api.html#matplotlib.dates.DateFormatter
"""

import statistics
import sys
from datetime import datetime, timezone
from typing import Any

import matplotlib.pyplot as plt
from matplotlib.dates import DateFormatter, date2num

from packet_summary import format_timestamp
from pcap_reader import PacketInfo

# How many standard deviations above the mean count as "heavy traffic"
STANDARD_DEVIATIONS = 2


def group_packets_by_interval(packets: list[PacketInfo],
                              interval: float) -> tuple[list[float],
                                                        list[int]]:
    """Count the packets in each time interval.

    Returns two lists of the same length: the start time of every
    interval and the number of packets in it. Intervals without packets
    are kept with a count of 0 so that the timeline has no gaps.
    """
    if interval <= 0:
        raise ValueError("the time interval must be greater than 0")

    start_time = min(packet.timestamp for packet in packets)
    end_time = max(packet.timestamp for packet in packets)
    number_of_intervals = int((end_time - start_time) // interval) + 1

    counts = [0] * number_of_intervals
    for packet in packets:
        # which interval does this packet belong to?
        index = int((packet.timestamp - start_time) // interval)
        counts[index] += 1

    start_times = []
    for index in range(number_of_intervals):
        start_times.append(start_time + index * interval)
    return start_times, counts


def calculate_threshold(counts: list[int]) -> float:
    """Return the mean plus two standard deviations of the counts.

    The sample standard deviation needs at least two values, so with
    only one interval the threshold is just the mean.
    """
    mean = statistics.mean(counts)
    if len(counts) < 2:
        return float(mean)
    return mean + STANDARD_DEVIATIONS * statistics.stdev(counts)


def find_heavy_intervals(start_times: list[float], counts: list[int],
                         threshold: float) -> list[tuple[float, int]]:
    """Return (start time, count) for every interval above the threshold."""
    heavy = []
    for start, count in zip(start_times, counts):
        if count > threshold:
            heavy.append((start, count))
    return heavy


def print_timeline_info(counts: list[int], interval: float,
                        threshold: float,
                        heavy: list[tuple[float, int]]) -> None:
    """Print the statistics and the intervals with heavy traffic."""
    print("\n=== Task 6: Packets over time ===")
    print(f"Interval length: {interval} seconds")
    print(f"Number of intervals: {len(counts)}")
    print(f"Mean packets per interval: {statistics.mean(counts):.2f}")
    print(f"Heavy traffic threshold (mean + {STANDARD_DEVIATIONS} "
          f"standard deviations): {threshold:.2f}")
    print(f"Intervals with heavy traffic: {len(heavy)}")
    for start, count in heavy:
        print(f"    {format_timestamp(start)} UTC  ->  {count} packets")


def to_plot_dates(timestamps: list[float]) -> Any:
    """Convert pcap timestamps into the numbers matplotlib uses for dates.

    With these numbers matplotlib can show real times on the x axis.
    """
    times = []
    for timestamp in timestamps:
        times.append(datetime.fromtimestamp(timestamp, tz=timezone.utc))
    return date2num(times)


def plot_timeline(start_times: list[float], counts: list[int],
                  threshold: float, interval: float,
                  output_file: str) -> bool:
    """Draw the line chart, save it as a PNG file and show it on screen.

    Returns True if the PNG file was saved.
    """
    figure, axes = plt.subplots(figsize=(13, 6))
    axes.plot(to_plot_dates(start_times), counts, marker="o", markersize=4,
              label=f"Packets per {interval} s interval")
    axes.axhline(threshold, color="red", linestyle="--",
                 label=f"Heavy traffic threshold ({threshold:.1f})")

    # mark the intervals above the threshold with red dots
    heavy = find_heavy_intervals(start_times, counts, threshold)
    heavy_starts = [start for start, _ in heavy]
    heavy_counts = [count for _, count in heavy]
    axes.scatter(to_plot_dates(heavy_starts), heavy_counts, color="red",
                 s=60, zorder=3, label="Heavy traffic")

    first_day = datetime.fromtimestamp(start_times[0], tz=timezone.utc)
    axes.set_title(f"Number of packets over time on {first_day:%d %B %Y} "
                   f"(interval = {interval} seconds)")
    axes.set_xlabel("Interval start time (UTC)")
    axes.set_ylabel("Number of packets")
    axes.xaxis.set_major_formatter(DateFormatter("%H:%M:%S"))
    axes.grid(True, alpha=0.3)
    axes.legend()
    figure.autofmt_xdate()
    figure.tight_layout()

    saved = False
    try:
        figure.savefig(output_file, dpi=150)
        print(f"[*] Timeline plot saved to {output_file}")
        saved = True
    except OSError as error:
        print(f"[!] Could not save {output_file}: {error}", file=sys.stderr)

    print("[*] Showing the timeline plot - close the window to continue")
    plt.show()
    plt.close(figure)
    return saved

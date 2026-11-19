"""PCAP analyser - CSN08114 coursework.

This is the main script. It reads a packet capture and runs all tasks:
    1. open, parse and close the pcap file           (pcap_reader)
    2. summary table of the traffic types            (packet_summary)
    3. emails, image URLs and image file names       (content_extractor)
    4. packet counts for each IP address pair        (ip_traffic)
    5. directed, weighted network graph              (network_graph)
    6. packets over time with a heavy traffic limit  (traffic_timeline)

Usage:
    python pcap_analyser.py                 uses the default file below
    python pcap_analyser.py other.pcap      uses another pcap file

All settings that might change are kept at the top of this file.
"""

import os
import sys

from content_extractor import (find_emails, find_image_urls, get_filenames,
                               print_extracted_data)
from ip_traffic import count_ip_pairs, print_ip_pairs, sort_ip_pairs
from network_graph import build_graph, draw_graph, print_graph_info
from packet_summary import print_summary_table, summarise_packets
from pcap_reader import PacketInfo, read_pcap
from traffic_timeline import (calculate_threshold, find_heavy_intervals,
                              group_packets_by_interval, plot_timeline,
                              print_timeline_info)

# ----- settings -----
DEFAULT_PCAP_FILE = "evidence-packet-analysis.pcap"
OUTPUT_FOLDER = "output"
GRAPH_FILE_NAME = "network_graph.png"
TIMELINE_FILE_NAME = "traffic_timeline.png"
# Length of one time interval for task 6, in seconds
TIME_INTERVAL = 5.0


def get_pcap_filename() -> str:
    """Use the file name from the command line, or the default one."""
    if len(sys.argv) > 1:
        return sys.argv[1]
    return DEFAULT_PCAP_FILE


def create_output_folder(folder: str) -> bool:
    """Make the folder for the PNG files. Returns True if it is ready."""
    try:
        os.makedirs(folder, exist_ok=True)
        return True
    except OSError as error:
        print(f"[!] Could not create folder {folder}: {error}",
              file=sys.stderr)
        return False


def run_email_and_image_task(packets: list[PacketInfo]) -> None:
    """Task 3: find the emails, image URLs and image file names."""
    to_emails, from_emails = find_emails(packets)
    image_urls = find_image_urls(packets)
    image_filenames = get_filenames(image_urls)
    print_extracted_data(to_emails, from_emails, image_urls,
                         image_filenames)


def run_timeline_task(packets: list[PacketInfo], output_file: str) -> None:
    """Task 6: group the packets by time, find heavy traffic and plot it."""
    try:
        start_times, counts = group_packets_by_interval(packets,
                                                        TIME_INTERVAL)
    except ValueError as error:
        print(f"[!] Can not make the timeline: {error}", file=sys.stderr)
        return
    threshold = calculate_threshold(counts)
    heavy = find_heavy_intervals(start_times, counts, threshold)
    print_timeline_info(counts, TIME_INTERVAL, threshold, heavy)
    plot_timeline(start_times, counts, threshold, TIME_INTERVAL,
                  output_file)


def main() -> None:
    """Run every task of the pcap analyser one after the other."""
    pcap_filename = get_pcap_filename()

    # Task 1 - the packets are read once and reused by every task
    packets = read_pcap(pcap_filename)
    if not packets:
        print("[!] No packets to analyse, stopping.", file=sys.stderr)
        sys.exit(1)

    # Task 2
    print_summary_table(summarise_packets(packets))

    # Task 3
    run_email_and_image_task(packets)

    # Task 4 - pair_counts is kept because task 5 needs it as well
    pair_counts = count_ip_pairs(packets)
    print_ip_pairs(sort_ip_pairs(pair_counts))

    # PNG files go into one folder; if it can not be made use the
    # current folder instead
    output_folder = OUTPUT_FOLDER
    if not create_output_folder(output_folder):
        output_folder = "."

    # Task 5
    graph = build_graph(pair_counts)
    print_graph_info(graph)
    draw_graph(graph, os.path.join(output_folder, GRAPH_FILE_NAME))

    # Task 6
    run_timeline_task(packets,
                      os.path.join(output_folder, TIMELINE_FILE_NAME))

    print("\n[*] Analysis finished")


if __name__ == "__main__":
    main()

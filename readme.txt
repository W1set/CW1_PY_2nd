PCAP analyser - CSN08114 coursework
===================================

Requirements
------------
Python 3.10 or higher.

Third party packages (all from PyPI):
    pip install dpkt networkx matplotlib

The rest (socket, re, urllib, os, statistics, datetime, dataclasses)
is part of the Python standard library.

How to run
----------
Put evidence-packet-analysis.pcap in the same folder and run:
    python pcap_analyser.py

Another pcap/pcapng file can be given on the command line:
    python pcap_analyser.py other_file.pcap

The two PNG files are saved in the folder "output". The graph and the
plot are also shown on screen; close each window to let the script
continue.

Files
-----
pcap_analyser.py      main script, runs all tasks
pcap_reader.py        task 1 - open, parse and close the pcap file
packet_summary.py     task 2 - summary table per traffic type
content_extractor.py  task 3 - emails, image URLs, image file names
ip_traffic.py         task 4 - packet count per IP address pair
network_graph.py      task 5 - directed weighted network graph
traffic_timeline.py   task 6 - packets over time and heavy traffic
dependency_diagram.png         made with: pyreverse -o png
evidence_pycodestyle.txt, evidence_pylint.txt, evidence_mypy.txt

"""Draw a directed, weighted network graph of the IP address pairs.

This module covers task 5 of the coursework. Every IP address becomes a
node and every (source, destination) pair becomes an edge with the
number of packets as its weight. A DiGraph is used, so A -> B and B -> A
are two separate edges. The edges are drawn as curves so that the two
directions do not lie on top of each other.

References:
    Curved edges with connectionstyle "arc3,rad=..." (networkx docs):
    https://networkx.org/documentation/stable/reference/generated/networkx.drawing.nx_pylab.draw_networkx_edges.html
    Colour bar without an image, using ScalarMappable (matplotlib docs):
    https://matplotlib.org/stable/api/cm_api.html#matplotlib.cm.ScalarMappable
"""

import math
import sys
from typing import Any

import matplotlib.pyplot as plt
from matplotlib.cm import ScalarMappable
from matplotlib.colors import LogNorm
import networkx as nx  # type: ignore[import-untyped]

from ip_traffic import IpPair

NODE_SIZE = 900
# Curve the edges so that A -> B and B -> A are drawn as two lines
EDGE_STYLE = "arc3,rad=0.15"
MIN_EDGE_WIDTH = 1.0
MAX_EDGE_WIDTH = 6.0
COLOUR_MAP = plt.get_cmap("plasma")


def build_graph(pair_counts: dict[IpPair, int]) -> nx.DiGraph:
    """Create a directed graph with the packet counts as edge weights."""
    graph = nx.DiGraph()
    for (source, destination), count in pair_counts.items():
        graph.add_edge(source, destination, weight=count)
    return graph


def print_graph_info(graph: nx.DiGraph) -> None:
    """Print the number of nodes/edges and the connectivity of the graph."""
    print("\n=== Task 5: Network graph information ===")
    print(f"Number of nodes: {graph.number_of_nodes()}")
    print(f"Number of edges: {graph.number_of_edges()}")
    try:
        print(f"Weakly connected: {nx.is_weakly_connected(graph)}")
    except nx.NetworkXPointlessConcept:
        print("[!] The graph is empty, so connectivity can not be checked",
              file=sys.stderr)
        return

    # biggest component first
    components = sorted(nx.weakly_connected_components(graph),
                        key=len, reverse=True)
    print(f"Number of weakly connected components: {len(components)}")
    for number, component in enumerate(components, start=1):
        print(f"  Component {number} ({len(component)} nodes):")
        for address in sorted(component):
            print(f"      {address}")


def get_edge_width(weight: int, max_weight: int) -> float:
    """Scale an edge weight to a line width.

    A log scale is used because a few pairs have hundreds of packets
    and many only have one or two, so a normal scale would make most
    lines look the same.
    """
    if max_weight <= 1:
        return MIN_EDGE_WIDTH
    fraction = math.log(weight) / math.log(max_weight)
    return MIN_EDGE_WIDTH + fraction * (MAX_EDGE_WIDTH - MIN_EDGE_WIDTH)


def get_layout(graph: nx.DiGraph) -> dict[str, Any]:
    """Place the nodes in circles around the busiest IP address.

    Most traffic in a capture usually goes to or from one computer, so
    that node is put in the middle. Its neighbours go on an inner
    circle and every other node on an outer circle. This is easier to
    read than spring_layout, which put most nodes on top of each other.
    """
    # the busiest node is the one with the most packets in and out
    busiest = max(graph.nodes,
                  key=lambda node: graph.degree(node, weight="weight"))
    neighbours = set(nx.all_neighbors(graph, busiest))
    inner_circle = sorted(neighbours)
    outer_circle = sorted(set(graph.nodes) - neighbours - {busiest})

    shells = [[busiest]]
    for circle in (inner_circle, outer_circle):
        if circle:
            shells.append(circle)
    return nx.shell_layout(graph, nlist=shells)


def draw_graph(graph: nx.DiGraph, output_file: str) -> bool:
    """Draw the graph, save it as a PNG file and show it on screen.

    Returns True if the PNG file was saved.
    """
    if graph.number_of_nodes() == 0:
        print("[!] No IP traffic, so there is no graph to draw",
              file=sys.stderr)
        return False

    edges = list(graph.edges(data="weight"))
    weights = [weight for _, _, weight in edges]
    max_weight = max(weights)
    widths = [get_edge_width(weight, max_weight) for weight in weights]
    # log colour scale for the same reason as the line widths
    norm = LogNorm(vmin=1, vmax=max(max_weight, 2))
    colours = [COLOUR_MAP(norm(weight)) for weight in weights]

    figure, axes = plt.subplots(figsize=(16, 11))
    positions = get_layout(graph)

    nx.draw_networkx_nodes(graph, positions, ax=axes, node_size=NODE_SIZE,
                           node_color="lightblue", edgecolors="black")
    nx.draw_networkx_labels(graph, positions, ax=axes, font_size=8)
    nx.draw_networkx_edges(graph, positions, ax=axes,
                           edgelist=[(src, dst) for src, dst, _ in edges],
                           width=widths, edge_color=colours,
                           arrows=True, arrowstyle="-|>", arrowsize=15,
                           node_size=NODE_SIZE, connectionstyle=EDGE_STYLE)
    edge_labels = {(src, dst): weight for src, dst, weight in edges}
    nx.draw_networkx_edge_labels(graph, positions, ax=axes,
                                 edge_labels=edge_labels, font_size=7,
                                 connectionstyle=EDGE_STYLE)

    colour_bar = ScalarMappable(norm=norm, cmap=COLOUR_MAP)
    figure.colorbar(colour_bar, ax=axes, label="Packets sent (log scale)")
    axes.set_title("Packets sent between IP addresses "
                   "(arrow = direction, thicker/brighter = more packets)")
    axes.axis("off")
    figure.tight_layout()

    saved = False
    try:
        figure.savefig(output_file, dpi=150)
        print(f"[*] Network graph saved to {output_file}")
        saved = True
    except OSError as error:
        print(f"[!] Could not save {output_file}: {error}", file=sys.stderr)

    print("[*] Showing the network graph - close the window to continue")
    plt.show()
    plt.close(figure)
    return saved

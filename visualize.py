import matplotlib.pyplot as plt
import networkx as nx

def draw_graph(G):

    if len(G.nodes) == 0:
        print("No suspicious graph data available")
        return

    pos = nx.spring_layout(G, k=0.5)

    nx.draw(
        G,
        pos,
        with_labels=True,
        node_size=2500,
        node_color="lightblue",
        font_size=8,
        arrows=True
    )

    plt.title("APT Attack Chain (Filtered)")
    plt.show()
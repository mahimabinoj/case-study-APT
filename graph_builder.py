import networkx as nx

def build_graph(events):

    G = nx.DiGraph()

    suspicious_keywords = ["powershell", "cmd.exe", "certutil", "lsass", "reg.exe"]

    for event in events:

        if event["event_id"] == 1:

            msg = event["message"]

            parent = None
            child = None

            if "ParentImage:" in msg:
                parent = msg.split("ParentImage:")[1].split("\n")[0].strip()

            if "Image:" in msg:
                child = msg.split("Image:")[1].split("\n")[0].strip()

            if parent and child:

                msg_lower = msg.lower()

                if any(k in msg_lower for k in suspicious_keywords):
                    G.add_edge(parent, child)

                elif child in G.nodes:
                    G.add_edge(parent, child)

    return G
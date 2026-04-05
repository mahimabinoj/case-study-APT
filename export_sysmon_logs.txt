from parser import parse_logs
from graph_builder import build_graph
from rule_engine import detect
from visualize import draw_graph

def main()

    events = parse_logs(sysmon_logs.json)

    G = build_graph(events)

    alerts = detect(events)

    if alerts
        print(n=== DETECTIONS ===n)
        for alert in alerts
            print(Alert, alert[alert])
            print(Technique, alert[mitre][technique])
            print(Technique Name, alert[mitre][name])
            print(Tactic, alert[mitre][tactic])
            print()
    else
        print(No threats detected)

    draw_graph(G)


if __name__ == __main__
    main()
import json

def parse_logs(file_path):

    with open(file_path, "r", encoding="utf-8-sig") as f:
        logs = json.load(f)

    if isinstance(logs, dict):
        logs = [logs]

    events = []

    for log in logs:
        event = {
            "time": log.get("TimeCreated", ""),
            "event_id": log.get("Id"),
            "message": log.get("Message", "")
        }
        events.append(event)

    return events
from datetime import datetime, timezone
import json
from pathlib import Path

LOG_FILE = Path("security_events.jsonl")


def log_security_event(
    threat_id: str,
    attack_type: str,
    endpoint: str,
    client_ip: str,
    payload_preview: str,
    action_taken: str,
) -> dict:
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "threat_id": threat_id,
        "attack_type": attack_type,
        "endpoint": endpoint,
        "client_ip": client_ip,
        "payload_preview": payload_preview[:120],
        "action_taken": action_taken,
    }
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")
    print(f"[SECURITY ALERT] {threat_id} ({attack_type}) blocked at {endpoint} -> {action_taken}")
    return event
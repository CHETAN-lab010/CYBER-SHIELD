"""Local JSON history for completed passive audits."""
import json
from pathlib import Path
from datetime import datetime, timezone

DEFAULT_PATH = Path.home() / ".cyber-shield" / "history.json"

def save_result(result: dict, path=DEFAULT_PATH) -> str:
    if not isinstance(result, dict):
        raise TypeError("Result must be a dictionary.")
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    entries = load_history(target)
    entries.append({
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "result": result,
    })
    target.write_text(
        json.dumps(entries[-100:], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return str(target)

def load_history(path=DEFAULT_PATH) -> list:
    target = Path(path).expanduser()
    if not target.exists():
        return []
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("History file must contain a JSON list.")
    return data[-100:]

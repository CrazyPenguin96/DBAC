from __future__ import annotations

from pathlib import Path
import json
import threading
from typing import Dict, Any


class JsonlLogger:
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()

    def write(self, record: Dict[str, Any]):
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        with self.lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")

    def clear(self):
        with self.lock:
            self.path.write_text("", encoding="utf-8")

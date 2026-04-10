from __future__ import annotations

from pathlib import Path
from typing import Any, Dict
import yaml


BASE_DIR = Path(__file__).resolve().parents[1]
POLICY_FILE = BASE_DIR / "policies" / "policies.yaml"


def load_policies() -> Dict[str, Any]:
    with POLICY_FILE.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)

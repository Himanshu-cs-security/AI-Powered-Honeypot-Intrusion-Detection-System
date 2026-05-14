"""
core/config.py — Hierarchical configuration management.
Reads config.yaml, then overrides with AIDD_ prefixed environment variables.
"""
import os
import re
from pathlib import Path

ROOT = Path(__file__).parent.parent

try:
    import yaml
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False

def _load_yaml():
    cfg_path = ROOT / "config.yaml"
    if not _HAS_YAML or not cfg_path.exists():
        return {}
    with open(cfg_path, encoding="utf-8") as f:
        raw = f.read()
    def _expand(m):
        return os.environ.get(m.group(1), m.group(0))
    raw = re.sub(r"\$\{([^}]+)\}", _expand, raw)
    return yaml.safe_load(raw) or {}

def _flatten(d: dict, prefix="") -> dict:
    out = {}
    for k, v in d.items():
        key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            out.update(_flatten(v, key))
        else:
            out[key] = v
    return out

class Config:
    def __init__(self):
        flat = _flatten(_load_yaml())
        for k, v in os.environ.items():
            if k.startswith("AIDD_"):
                dotkey = k[5:].lower()
                parts = dotkey.split("_", 1)
                if len(parts) == 2:
                    dotkey = parts[0] + "." + parts[1].replace("_", ".")
                flat[dotkey] = v
        self._data = flat

    def get_str(self, key: str, default: str = "") -> str:
        v = self._data.get(key, default)
        return str(v) if v is not None else default

    def get_int(self, key: str, default: int = 0) -> int:
        try:
            return int(self._data.get(key, default))
        except (ValueError, TypeError):
            return default

    def get_float(self, key: str, default: float = 0.0) -> float:
        try:
            return float(self._data.get(key, default))
        except (ValueError, TypeError):
            return default

    def get_bool(self, key: str, default: bool = False) -> bool:
        v = self._data.get(key, default)
        if isinstance(v, bool): return v
        if isinstance(v, str): return v.lower() in ("true","1","yes","on")
        return bool(v)

    def get_list(self, key: str, default=None) -> list:
        v = self._data.get(key, default or [])
        return list(v) if isinstance(v, (list, tuple)) else ([v] if v else [])

config = Config()
"""wbc config loader (PoC): parses targets.functions from a YAML file."""
from dataclasses import dataclass, field
from typing import List
import yaml


@dataclass
class Config:
    functions: List[str] = field(default_factory=list)


def load_config(path: str) -> Config:
    with open(path, "r") as f:
        doc = yaml.safe_load(f) or {}
    targets = doc.get("targets") or {}
    functions = targets.get("functions") or []
    return Config(functions=list(functions))

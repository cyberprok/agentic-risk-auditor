from __future__ import annotations

from importlib import resources
from typing import Any, Dict, List
import yaml


def load_yaml_resource(package: str, name: str) -> Dict[str, Any]:
    with resources.files(package).joinpath(name).open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_all_rules() -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    rules_dir = resources.files("cyberprok_auditor.rules")
    for file in sorted(rules_dir.iterdir()):
        if file.name.endswith(".yaml"):
            with file.open("r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
                rules.extend(data.get("rules", []))
    return rules


def load_framework_mapping() -> Dict[str, Any]:
    return load_yaml_resource("cyberprok_auditor.knowledge_base", "framework_mapping.yaml").get("framework_mapping", {})

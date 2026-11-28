"""
Configuration Manager for 4T-RECON.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import json
import os
from pathlib import Path
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "project_name": "4T-RECON",
    "version": "1.0.0",
    "programmer": "PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO",
    "database_path": "4trecon.db",
    "safety": {
        "require_authorization": True,
        "allow_private_lab": False,
        "max_ports": 20,
        "network_timeout": 6.0,
        "max_response_bytes": 1048576,  # 1MB
        "max_subdomains": 100,
    },
    "scanners": {
        "dns_record_types": ["A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA"],
        "common_ports": [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 8080, 8443],
    },
}


def get_config_path() -> Path:
    env_path = os.getenv("TTRECON_CONFIG")
    if env_path:
        return Path(env_path)
    # Check current directory then user home
    local_cfg = Path("4trecon.json")
    if local_cfg.exists():
        return local_cfg
    home_cfg = Path.home() / ".config" / "4trecon" / "config.json"
    return home_cfg


def load_config() -> dict[str, Any]:
    cfg = DEFAULT_CONFIG.copy()
    path = get_config_path()
    if path.exists():
        try:
            with open(path, "r", encoding="utf-8") as f:
                user_data = json.load(f)
                # Shallow merge
                for k, v in user_data.items():
                    if isinstance(v, dict) and k in cfg and isinstance(cfg[k], dict):
                        cfg[k].update(v)
                    else:
                        cfg[k] = v
        except Exception:
            pass  # Fallback to defaults
    return cfg

import json
import logging
from datetime import datetime
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "alertas.log"
JSONL_FILE = BASE_DIR / "alertas.jsonl"

logger = logging.getLogger("mitm-detect")
logger.setLevel(logging.WARNING)

# Evita duplicar handlers si el módulo se importa más de una vez
if not logger.handlers:
    _handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    _handler.setFormatter(logging.Formatter("%(asctime)s | %(message)s"))
    logger.addHandler(_handler)


def registrar_alerta(alerta: dict):
    # Log legible pa gente con ojos :P
    logger.warning(
        f"{alerta['rule']} | ip={alerta['ip']} | "
        f"esperada={alerta['expected_mac']} | atacante={alerta['attacker_mac']} | "
        f"{alerta['description']}"
    )
    # Una línea JSON por alerta
    registro = dict(alerta)
    registro["fecha"] = datetime.fromtimestamp(alerta["timestamp"]).isoformat(timespec="seconds")
    with open(JSONL_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(registro, ensure_ascii=False) + "\n")
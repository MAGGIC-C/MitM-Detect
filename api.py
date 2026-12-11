import json
from pathlib import Path
from flask import Flask, jsonify, request

# Misma ruta que usa logger_alertas.py (ejecutar ambos desde la misma carpeta)
JSONL_FILE = Path(__file__).resolve().parent / "alertas.jsonl"

app = Flask(__name__)


def leer_alertas():
    if not JSONL_FILE.exists():
        return []
    alertas = []
    with open(JSONL_FILE, encoding="utf-8") as f:
        for linea in f:
            linea = linea.strip()
            if not linea:
                continue
            try:
                alertas.append(json.loads(linea))
            except json.JSONDecodeError:
                continue  # línea a medio escribir
    return alertas


@app.get("/alertas")
def alertas():
    # El cliente manda el timestamp de la última alerta que ya tiene
    desde = request.args.get("desde", 0, type=float)
    return jsonify([a for a in leer_alertas() if a["timestamp"] > desde])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
import queue
import threading
import time
from datetime import datetime

import requests
import ttkbootstrap as ttk
from ttkbootstrap.constants import *

API_URL = "http://127.0.0.1:5000/alertas"
INTERVALO = 1.0  # segundos entre consultas

COLORES = {
    "IP_MAC_CHANGED": "#e74c3c",
    "MAC_MULTI_IP": "#f39c12",
}


class App(ttk.Window):
    def __init__(self):
        super().__init__(themename="darkly")
        self.title("MitM-Detect - Alertas en tiempo real")
        self.geometry("1100x500")

        self.cola = queue.Queue()
        self.ultimo_ts = 0.0
        self.total = 0
        self.activo = True

        self._construir_ui()

        threading.Thread(target=self._consultar, daemon=True).start()
        self.after(300, self._procesar_cola)
        self.protocol("WM_DELETE_WINDOW", self._cerrar)

    def _construir_ui(self):
        barra = ttk.Frame(self, padding=10)
        barra.pack(fill=X)

        self.lbl_estado = ttk.Label(barra, text="Conectando...", bootstyle=WARNING)
        self.lbl_estado.pack(side=LEFT)

        self.lbl_total = ttk.Label(barra, text="Alertas: 0")
        self.lbl_total.pack(side=LEFT, padx=20)

        ttk.Button(barra, text="Limpiar vista", bootstyle=SECONDARY,
                   command=self._limpiar).pack(side=RIGHT)

        columnas = ("hora", "regla", "ip", "esperada", "atacante", "descripcion")
        self.tabla = ttk.Treeview(self, columns=columnas, show="headings", bootstyle=DARK)
        anchos = (80, 130, 110, 140, 140, 480)
        titulos = ("Hora", "Regla", "IP", "MAC esperada", "MAC atacante", "Descripción")
        for col, titulo, ancho in zip(columnas, titulos, anchos):
            self.tabla.heading(col, text=titulo)
            self.tabla.column(col, width=ancho, anchor=W)

        for regla, color in COLORES.items():
            self.tabla.tag_configure(regla, foreground=color)

        scroll = ttk.Scrollbar(self, orient=VERTICAL, command=self.tabla.yview)
        self.tabla.configure(yscrollcommand=scroll.set)
        scroll.pack(side=RIGHT, fill=Y, padx=(0, 5), pady=(0, 10))
        self.tabla.pack(fill=BOTH, expand=True, padx=(10, 0), pady=(0, 10))

    # Hilo de red: nunca toca la interfaz, solo mete datos en la cola
    def _consultar(self):
        while self.activo:
            try:
                r = requests.get(API_URL, params={"desde": self.ultimo_ts}, timeout=2)
                r.raise_for_status()
                nuevas = r.json()
                if nuevas:
                    self.ultimo_ts = max(a["timestamp"] for a in nuevas)
                self.cola.put(("ok", nuevas))
            except requests.RequestException:
                self.cola.put(("error", None))
            time.sleep(INTERVALO)

    # Hilo principal: vacía la cola y actualiza la interfaz
    def _procesar_cola(self):
        try:
            while True:
                estado, datos = self.cola.get_nowait()
                if estado == "error":
                    self.lbl_estado.config(text="● Sin conexión con la API", bootstyle=DANGER)
                else:
                    self.lbl_estado.config(text="● Conectado", bootstyle=SUCCESS)
                    for alerta in sorted(datos, key=lambda a: a["timestamp"]):
                        self._agregar(alerta)
        except queue.Empty:
            pass
        self.after(300, self._procesar_cola)

    def _agregar(self, a):
        hora = datetime.fromtimestamp(a["timestamp"]).strftime("%H:%M:%S")
        self.tabla.insert(
            "", 0,  # la más reciente arriba
            values=(hora, a["rule"], a["ip"], a["expected_mac"] or "-",
                    a["attacker_mac"], a["description"]),
            tags=(a["rule"],),
        )
        self.total += 1
        self.lbl_total.config(text=f"Alertas: {self.total}")

    def _limpiar(self):
        self.tabla.delete(*self.tabla.get_children())
        self.total = 0
        self.lbl_total.config(text="Alertas: 0")

    def _cerrar(self):
        self.activo = False
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
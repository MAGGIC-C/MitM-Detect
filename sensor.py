import socket
import struct
from pathlib import Path
import psutil

# Detectar interfaz wifi activa
def detectInterface ():
    
    return (
        # Devuelve las interfaces del equipo
        next((nombre for nombre, info in psutil.net_if_stats().items()  
            # Comprueba por cada una que la interfaz este UP, y revisa si es wireless entrando en la carpeta de interfaces de linux
            if info.isup and Path(f"/sys/class/net/{nombre}/wireless").exists() ),
            # Toma la primera que este Up y sea wireless, si ninguna cumple devuelve None
            None,
        )
    )

interfaz = detectInterface()
ETH_P_ARP = 0x0806

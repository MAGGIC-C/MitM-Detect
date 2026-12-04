import socket
import threading
import time
import struct

# FUnción que convierta la dirección mac a bytes
# aa:bb:cc:dd:ee:ff a 6 bytes
def mac_a_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", ""))

#Función para construir la trama arp en la cual se empaqueta la cabecera Ethernet (14 bytes) + mensaje arp (38 bytes)

def crear_trama_arp(mac_origen: str, ip_origen: str, mac_destino: str, ip_destino:str, operacion: int) -> bytes:
    srt_mac = mac_a_bytes(mac_origen)
    dst_mac = mac_a_bytes(mac_destino)
    src_ip = socket.inet_aton(ip_origen)
    dst_ip = socket.inet_aton(ip_destino)

    eth_header = struct.pack


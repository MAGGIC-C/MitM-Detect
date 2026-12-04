import socket
import threading
import time
import struct

ETH_P_ARP = 0x0806
ARP_REQUEST = 1
ARP_REPLY = 2
lock = threading.Lock()

# FUnción que convierta la dirección mac a bytes
# aa:bb:cc:dd:ee:ff a 6 bytes
def mac_a_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", ""))

#Función para construir la trama arp en la cual se empaqueta la cabecera Ethernet (14 bytes) + mensaje arp (38 bytes)

def construir_trama(mac_src: str, ip_src: str, mac_dst: str, ip_dst: str, op: int) -> bytes:
    """Arma 14B Ethernet + 28B ARP tal como los lee sensor.py."""
    mac_src_b = bytes.fromhex(mac_src.replace(":", ""))
    mac_dst_b = bytes.fromhex(mac_dst.replace(":", ""))
    ip_src_b = socket.inet_aton(ip_src)
    ip_dst_b = socket.inet_aton(ip_dst)

    # Cabecera Ethernet (14 bytes)
    eth = struct.pack("!6s6sH", mac_dst_b, mac_src_b, ETH_P_ARP)

    # Paquete ARP (28 bytes): bytes [8:14] = mac_src_b, bytes [14:18] = ip_src_b
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,        # htype: Ethernet
        0x0800,   # ptype: IPv4
        6,        # hlen: MAC 6 bytes
        4,        # plen: IP 4 bytes
        op,       # op: 1 = Request, 2 = Reply
        mac_src_b,
        ip_src_b,
        mac_dst_b,
        ip_dst_b,
    )
    return eth + arp

# Función para enviar la trama
def enviar_trama(sock: socket.socket, trama: bytes):
    with lock: 
        sock.send(trama)

#RN esta función simulamos un cliente normak
def simular_cliente(sock: socket.socket, ip: str, mac:str, gateway: str):
    for n in range(3):
        trama = construir_trama(mac, ip, "ff:ff:ff:ff:ff:ff", )
        enviar_trama(sock, trama)
        print(f"[CLIENTE] {ip} ({mac}) -> ARP Request")
        time.sleep(0.5)

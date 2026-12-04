import socket
import threading
import time
import struct
from pathlib import Path
import psutil

ETH_P_ARP = 0x0806
ARP_REQUEST = 1
ARP_REPLY = 2
lock = threading.Lock()

def detectInterface():
    return next(
        (
            nombre
            for nombre, info in psutil.net_if_stats().items()
            if info.isup and Path(f"/sys/class/net/{nombre}/wireless").exists()
        ),
        None,
    )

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
        trama = construir_trama(mac, ip, "ff:ff:ff:ff:ff:ff", gateway, ARP_REQUEST)
        enviar_trama(sock, trama)
        print(f"[CLIENTE] {ip} ({mac}) -> ARP Request")
        time.sleep(0.5)

def simular_cambio_mac_ip(sock: socket.socket, ip_objetivo: str, macs: list[str]):
    time.sleep(0.4)
    for mac in macs: 
        trama = construir_trama(mac, ip_objetivo, "ff:ff:ff:ff:ff:ff", ip_objetivo, ARP_REPLY)
        enviar_trama(sock, trama)
        print(f"[CAMBIO MAC] {ip_objetivo} anunciado con MAC {mac}")
        time.sleep(0.5)

def simular_una_mac_varias_ips(sock: socket.socket, mac_atacante: str, ips: list[str]):
    time.sleep(0.6)
    for ip in ips:
        trama = construir_trama(mac_atacante, ip, "ff:ff:ff:ff:ff:ff", ip, ARP_REPLY)
        enviar_trama(sock, trama)
        print(f"[MULTI-IP] MAC {mac_atacante} reclama IP {ip}")
        time.sleep(0.3)

sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
sock.bind(("eth0", 0))

gateway = "192.168.1.1"
hilos = [
    threading.Thread(target=simular_cliente, args=(sock, "192.168.1.10", "02:00:00:00:00:10", gateway)),
    threading.Thread(target=simular_cliente, args=(sock, "192.168.1.11", "02:00:00:00:00:11", gateway)),
    threading.Thread(target=simular_cambio_mac_ip, args=(sock, "192.168.1.20", ["02:00:00:00:00:20", "02:00:00:00:00:99"])),
    threading.Thread(target=simular_una_mac_varias_ips, args=(sock, "02:00:00:00:00:aa", ["192.168.1.51", "192.168.1.52", "192.168.1.53", "192.168.1.54"])),
]

for h in hilos:
    h.start()
for h in hilos:
    h.join()

sock.close()
print("[TEST] Finalizado")
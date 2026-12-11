import socket
import struct
from detector import ARPDetector 
import sys
from logger_alertas import registrar_alerta
import os
import subprocess
from pathlib import Path

# Constantes de Linux para interfaces
SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
IFF_PROMISC = 0x100

BASE_DIR = Path(__file__).resolve().parent
VENV_PYTHON = BASE_DIR / "venv" / "bin" / "python"

def get_ip_gateway():
  # Obtiene la IP del gateway predeterminado leyendo /proc/net/route.
  with open("/proc/net/route") as fh:
    for line in fh:
      fields = line.strip().split()
      # La bandera 2 (RTF_GATEWAY) y destino 00000000 indican la ruta por defecto
      if fields[1] != "00000000" or not int(fields[3], 16) & 2:
        continue
      return socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
  return None

def get_mac_gateway(ip_gateway):
    if not ip_gateway:
        return None
    with open("/proc/net/arp") as fh:
        next(fh)  # Saltar la cabecera
        for line in fh:
            fields = line.strip().split()
            if fields[0] == ip_gateway:
                return fields[3]
    return None

def activar_promiscuo(sock: socket.socket, interfaz: str):
    # struct packet_mreq: ifindex (int), type (ushort), alen (ushort), address (8 bytes)
    mreq = struct.pack("iHH8s", socket.if_nametoindex(interfaz), PACKET_MR_PROMISC, 0, b"")
    sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)

def iniciar_api():
    python = str(VENV_PYTHON) if VENV_PYTHON.exists() else sys.executable
    log = open(BASE_DIR / "api.log", "a")
    return subprocess.Popen(
        [python, str(BASE_DIR / "api.py")],
        cwd=BASE_DIR,
        stdout=log,
        stderr=log,
        user=os.environ.get("SUDO_USER"),  # la API corre sin root
    )

# Interfaz Wifi a usar se obtiene por argumento de linea de comandos
interfaz = sys.argv[1]
if len(sys.argv) < 2:
    print("Uso: sudo python3 sensor.py <interfaz>")
    sys.exit(1)
interfaz = sys.argv[1]

ip_gateway = get_ip_gateway()
mac_gateway = get_mac_gateway(ip_gateway)

if interfaz == None:
    exit(1)

print(f"[INFO] Escuchando en la interfaz: {interfaz}")
api = iniciar_api()
print("[INFO] API iniciada en http://127.0.0.1:5000")

# Se crea el detector 
detector = ARPDetector()
if ip_gateway and mac_gateway:
    detector.trust(ip_gateway, mac_gateway)
    print(f"[INFO] Gateway confiable: {ip_gateway} -> {mac_gateway}")
else:
    print("[AVISO] No se pudo obtener la MAC del gateway; no se protegerá de entrada.")

# Protocolo Ethernet ARP
# Constante  que representa el tipo de protocolo
# [ MAC destino (6 bytes) | MAC origen (6 bytes) | EtherType (2 bytes) | payload... ]
ETH_P_ARP = 0x0806

SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1

# Se crea el socket RAW en la capa de enlace (Caapa 2) AF.PACKET
# SOCK_RAW es un socket crudo que racibe y envia tramas completas incluyendo la cabecera ethernet
# htons Filtra el trafico para que solo reciba ARP
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))

# Hace bind a la interfaz, asigna un puerto libre disponible al pasar 0 (purto efimero)
sock.bind((interfaz, 0))

activar_promiscuo(sock, interfaz)
print(f"[INFO] Interfaz {interfaz} en modo promiscuo")

try:
    while True:
        # El programa se bloquea con recvfrom
        # cando llega una trama devuelve en frame los bytes crudos de ethernet + pyload
        # addr es la info de la interfaz de origenm que no se usa pero se necesita porque revc from siempre devuelve dos cosas
        # 65535 es el tamaño maximo del buffer
        frame, addr = sock.recvfrom(65535)

        # extrae la informacion despues del byte 14 de la trama
        # lo que es el paquete ARP 28 bytes
        datosARP = frame[14:42]
        # Si la trama no mide exacmante eso (no es ARP o esta truncada) la descarta
        if len(datosARP) < 28:
            continue

        # Analisis de los primeros 8 bytes de arp
            # 0-1 2bytes htype tipo de hardware 1=ethernet
            # 2-3 2bytes ptype tipo de protocolo 
            # 4 1byte hlen longitud de direccion de hardware
            # 5 1byte plen longitud de dirección de protocolo
            # 6-7 2bytes op operacion 1=request 2=reply
        # "!HHBBH" formato ue le dice a struct como interpretar los bytes
            # ! orden de bytes en red (big-endian)
            # H unsigned short - htype,ptype,op
            # B unsigned char - hlen,plen
        # struct.unpack devuelve una tupla con los 5 valores convertidos a enteros
        htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", datosARP[:8])

        if op in (1,2):
            src_mac = datosARP[8:14]
            src_ip = socket.inet_ntoa(datosARP[14:18])
            tipo = "Request" if op == 1 else "Reply"

            # convertir mac a string
            mac_str = src_mac.hex(':')
            alerta = detector.analyze(src_ip, mac_str)
            print(f"ARP {tipo}: {src_ip} is at {src_mac.hex(':')}")
            if alerta:
                registrar_alerta(alerta)
                print("\n" + "="*50)
                print(f"ALERTA: {alerta['rule']}")
                print(f"   {alerta['description']}")
                print(f"   MAC Atacante/Sospechosa: {alerta['attacker_mac']}")
                print("="*50 + "\n")

except KeyboardInterrupt:
    print("\n[INFO] Detenido por el usuario.")
finally:
    api.terminate()
    sock.close()
    print("[INFO] Socket cerrado correctamente.")


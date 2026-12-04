import socket
import struct
from pathlib import Path
import psutil
from detector import ARPDetector 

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

# Interfaz Wifi a usar
interfaz = detectInterface()
if interfaz == None:
    exit(1)

print(f"[INFO] Escuchando en la interfaz: {interfaz}")

# Se crea el detector 
detector = ARPDetector()

# Protocolo Ethernet ARP
# Constante  que representa el tipo de protocolo
# [ MAC destino (6 bytes) | MAC origen (6 bytes) | EtherType (2 bytes) | payload... ]
ETH_P_ARP = 0x0806

# Se crea el socket RAW en la capa de enlace (Caapa 2) AF.PACKET
# SOCK_RAW es un socket crudo que racibe y envia tramas completas incluyendo la cabecera ethernet
# htons Filtra el trafico para que solo reciba ARP
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))

# Hace bind a la interfaz, asigna un puerto libre disponible al pasar 0 (purto efimero)
sock.bind((interfaz, 0))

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
                print("\n" + "="*50)
                print(f"ALERTA: {alerta['rule']}")
                print(f"   {alerta['description']}")
                print(f"   MAC Atacante/Sospechosa: {alerta['attacker_mac']}")
                print("="*50 + "\n")

except KeyboardInterrupt:
    print("\n[INFO] Detenido por el usuario.")
finally:
    sock.close()
    print("[INFO] Socket cerrado correctamente.")


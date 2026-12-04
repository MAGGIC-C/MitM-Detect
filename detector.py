import time 

class ARPDetector: 
    def __init__(self, max_ips_per_mac=3, cooldown=30):
        self.registry = {} # Se crea la tabla arp vacía
        self.mac_to_ips {} # mac -> set de ips 
        self.max_ips_per_mac = max_ips_per_mac 
        self.cooldown = cooldown
        self._last_alert = {}

    def trust(self, ip, mac): 
        """Se añade una dirección MAC confiable de primera instancia"""
        now = time.time()
        mac = mac.lower()
        self.registry[ip] = {"mac": mac, "first_seen": now, "last_seen": now}
        self.mac_to_ips.setdefault(mac, set()).add(ip)
    
    def analyze(self, sender_ip, sender_mac):
        """Analiza el paquete ARP y se encarga de devolver un dict de alerta o None""" 
        if sender_ip == "0.0.0.0": 
            return None

        mac = sender.mac.lower()
        now = time.time()
        known = self.registry.get(sender_ip)

        # Se registra la nueva ip 
        if known is None:
            self.registry[seder_ip] = {"mac": mac, "first_seen": now, "last_seen": now}
            self.mac_to_ips.setdefault(mac,set()).add(sender.ip)
            return self._check_multi_ipc(mac,sender_ip)

        # IP ya conocida con la misma MAC no envía alerta, todo ok
        if known["mac"] == mac:
            known["last_seen"] = now
            return None

        # IP ya conocida con otra MAC: envía alerta
        return self._raise(
            "IP_MAC_CHANGED", sender_ip, known["mac"], mac,
            f"La IP {sender_ip} estaba asociada a {known['mac']} y ahora la anuncia {mac}"
        )

    def _check_multi_ip(self, mac, ip):
        ips = self.mac_to_ips[mac]
        if len(ips) > self.max_ips_per_mac:
            return self._raise(
                "MAC_MULTI_IP", ip, None, mac,
                f"La MAC {mac} reclama {len(ips)} IPs distintas: {sorted(ips)}",
            )
        return None 

    def _raise(self, rule, ip, expected_mac, attacker_mac, description):
        key = (rule, attacker_mac)
        now = time.time()
        if now - self._last_alert.get(key,0) < self.cooldown:
            return None # Suprime la alerta es caso de repetirse 
        self._last_alert[key] = now 
        return {
            "rule": rule.
            "ip": ip,
            "expected_mac": expected_mac,
            "attacker_mac": attacker_mac,
            "description": description,
            "timestamp" : now,
        }

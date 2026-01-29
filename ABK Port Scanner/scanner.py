import nmap

class NetworkScanner:
    def __init__(self, result_callback, status_callback, progress_callback):
        self.result_callback = result_callback
        self.status_callback = status_callback
        self.progress_callback = progress_callback
        try:
            self.nm = nmap.PortScanner()
        except:
            print("Fehler: Nmap ist nicht installiert!")

    def run_scan(self, target):
        # 1. Schritt: Wer ist online? (0-20%)
        self.status_callback("Suche aktive Geräte (Ping-Scan)...")
        self.progress_callback(10)
        self.nm.scan(hosts=target, arguments='-sn -T4')
        hosts = self.nm.all_hosts()
        
        total = len(hosts)
        if total == 0:
            self.status_callback("Keine Geräte gefunden.")
            self.progress_callback(100)
            return

        # 2. Schritt: Detail-Scan pro Gerät (20-100%)
        for i, host in enumerate(hosts):
            self.status_callback(f"Analysiere Details für {host}...")
            
            # -sV versucht Dienste und Namen aufzulösen
            # --version-light macht es schneller
            self.nm.scan(host, arguments='-sV -T4 -F --version-light')
            
            if host in self.nm.all_hosts():
                data = self.nm[host]
                
                # Namen auflösen (Nmap Hostname oder Reverse DNS)
                hostname = data.hostname()
                if not hostname:
                    hostname = "Gerät"

                mac = data.get('addresses', {}).get('mac', 'N/A')
                vendor = data.get('vendor', {}).get(mac, 'N/A')

                # Dienste auflösen
                svcs = []
                for proto in data.all_protocols():
                    for port in data[proto].keys():
                        name = data[proto][port].get('name', 'unknown')
                        svcs.append(f"{port}/{name}")

                res = {
                    "ip": host,
                    "name": hostname,
                    "vendor": vendor,
                    "mac": mac,
                    "services": ", ".join(svcs) if svcs else "Keine offenen Ports"
                }
                self.result_callback([res])

            # Fortschritt berechnen
            p = 20 + int(((i + 1) / total) * 80)
            self.progress_callback(p)

        self.status_callback(f"Scan fertig! {total} Geräte analysiert.")
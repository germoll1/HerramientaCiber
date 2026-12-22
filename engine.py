"""Reglas de alerta basadas en indicios, con supresión temporal de duplicados."""

import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone


class AlertEngine:
    def __init__(self, api_callback, cooldown=60):
        """Conecta el motor con un receptor de alertas y prepara sus reglas.

        - api_callback: recibe cada alerta validada para persistirla o mostrarla.
        - cooldown: segundos mínimos entre indicios pasivos iguales por conexión.
        La memoria de deduplicación está limitada a 4096 entradas. Los resultados
        de escaneos distintos siempre se analizan de nuevo.
        """
        self.api_callback = api_callback
        self.cooldown = cooldown
        self._recent = OrderedDict()
        self._lock = threading.Lock()
        # CAMBIO: un puerto abierto indica un servicio a revisar, no una CVE confirmada.
        self.PUERTOS_PELIGROSOS = {21: "FTP", 23: "Telnet", 445: "SMB", 3389: "RDP"}

    def _generar_alerta(self, tipo, severidad, origen, destino, detalles, dedup_key=None):
        """Construye una alerta UTC y la envía al consumidor configurado.

        - tipo/severidad: clasificación del indicio, no confirmación de explotación.
        - origen/destino/detalles: contexto legible para la tabla del panel.
        - dedup_key: clave opcional que agrupa repeticiones durante cooldown.
        Devuelve True si se entregó, False si era repetida o el receptor la rechazó.
        """
        if dedup_key is not None:
            now = time.monotonic()
            with self._lock:
                previous = self._recent.get(dedup_key)
                if previous is not None and now - previous < self.cooldown:
                    return False
                self._recent[dedup_key] = now
                self._recent.move_to_end(dedup_key)
                while len(self._recent) > 4096:
                    self._recent.popitem(last=False)
        alert = {"id_tipo": tipo, "timestamp": datetime.now(timezone.utc).isoformat(),
                 "severidad": severidad, "origen": origen, "destino": destino, "detalles": detalles}
        accepted = self.api_callback(alert)
        if accepted is False and dedup_key is not None:
            # CAMBIO: una cola llena no debe impedir reintentar el siguiente indicio.
            with self._lock:
                self._recent.pop(dedup_key, None)
        return accepted is not False

    def analyze_scan_results(self, scan_data):
        """Evalúa puertos TCP abiertos y comunica fallos del escaneo.

        - scan_data: diccionario final del scanner con hosts_detectados o error.
        Los servicios sensibles generan recomendaciones de revisión. HTTP en 80
        puede ser una redirección legítima a HTTPS y se describe como tal.
        """
        if "error" in scan_data:
            self._generar_alerta("ERROR_ESCANEO", "BAJA", "NetworkScanner", scan_data.get("target", ""),
                                 "El escaneo no pudo completarse: " + str(scan_data["error"]))
            return
        for host in scan_data.get("hosts_detectados", []):
            for port in host.get("puertos_abiertos", []):
                if port.get("protocolo") != "tcp":
                    continue
                number = port["puerto"]
                if number in self.PUERTOS_PELIGROSOS:
                    self._generar_alerta("SERVICIO_SENSIBLE_EXPUESTO", "MEDIA", "NetworkScanner", host["ip"],
                        f"Puerto TCP {number} ({self.PUERTOS_PELIGROSOS[number]}) abierto desde este equipo. "
                        "Revisar necesidad, restricciones de acceso y configuración. No confirma una vulnerabilidad.")
                if number == 80 and "http" in port.get("servicio", "").lower():
                    self._generar_alerta("SERVICIO_HTTP_DETECTADO", "BAJA", "NetworkScanner", host["ip"],
                        "Servicio compatible con HTTP en TCP/80. Verificar redirección a HTTPS y evitar datos sensibles sin cifrar.")

    def analyze_live_packet(self, packet_data):
        """Busca indicios pasivos en metadatos TCP sin inspeccionar credenciales.

        - packet_data: origen, destino, protocolo y puertos extraídos por el sniffer.
        Agrupa ambos sentidos de una conexión durante 60 segundos por defecto.
        Se elimina la regla de longitud >1400: ese tamaño por sí solo es normal y
        no permite inferir exfiltración. No se conserva ni analiza el payload.
        """
        if packet_data.get("protocolo") != "TCP":
            return
        sport, dport = packet_data.get("puerto_origen"), packet_data.get("puerto_destino")
        src, dst = packet_data.get("origen", ""), packet_data.get("destino", "")
        for port, service in ((21, "FTP"), (23, "Telnet")):
            if port not in (sport, dport):
                continue
            endpoints = tuple(sorted(((src, sport or 0), (dst, dport or 0))))
            self._generar_alerta(f"INDICIO_TRAFICO_{service.upper()}", "MEDIA", src, dst,
                f"Tráfico TCP asociado al puerto {port} ({service}). Verificar el protocolo y su cifrado; "
                "el puerto por sí solo no demuestra exposición de credenciales.", dedup_key=(port, endpoints))

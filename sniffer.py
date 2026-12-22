"""Captura pasiva con arranque verificable y parada independiente del tráfico."""

import logging
import threading
import time
from collections import deque
from datetime import datetime, timezone

from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP


class NetworkSniffer:
    def __init__(self, alert_callback):
        """Prepara el capturador sin abrir interfaces.

        - alert_callback: función que recibe los metadatos de cada paquete IP.
        Un bloqueo serializa start/stop; los eventos coordinan el arranque real y
        cancelan aperturas demoradas. El estado es consultable desde la API.
        """
        self.alert_callback = alert_callback
        self._lock = threading.RLock()
        self._capture = None
        self._ready = threading.Event()
        self._cancel = threading.Event()
        self._state = "stopped"
        self._error = None
        self._interface = None
        self._filter = None
        # CAMBIO: historial acotado de metadatos, independiente de las reglas de alerta.
        # Su bloqueo es separado: stop puede esperar al hilo sin bloquear la captura.
        self._packet_lock = threading.Lock()
        self._packets = deque(maxlen=500)
        self._packet_count = 0
        self._byte_count = 0

    def _packet_handler(self, packet):
        """Extrae metadatos IPv4/IPv6 y los entrega al motor de alertas.

        No conserva payloads ni objetos Scapy. Guarda hasta 500 metadatos con fecha,
        incluso cuando el paquete no dispara una alerta. Informa origen, destino,
        protocolo, puertos y longitud. Un error del consumidor queda registrado
        sin derribar silenciosamente el hilo de captura.
        """
        layer = IP if packet.haslayer(IP) else IPv6 if packet.haslayer(IPv6) else None
        if layer is None:
            return
        transport = TCP if packet.haslayer(TCP) else UDP if packet.haslayer(UDP) else None
        data = {"origen": packet[layer].src, "destino": packet[layer].dst,
                "protocolo": "TCP" if transport == TCP else "UDP" if transport == UDP else "OTHER",
                "puerto_origen": packet[transport].sport if transport else None,
                "puerto_destino": packet[transport].dport if transport else None,
                "longitud": len(packet)}
        with self._packet_lock:
            self._packet_count += 1
            self._byte_count += data["longitud"]
            self._packets.append({**data, "id": self._packet_count,
                "timestamp": datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat()})
        try:
            self.alert_callback(data)
        except Exception as exc:
            self._error = f"Error al analizar un paquete: {exc}"
            logging.exception(self._error)

    def packets(self):
        """Devuelve contadores y los últimos 500 metadatos IP, primero el más reciente.

        Las copias se obtienen bajo un bloqueo breve y no exponen objetos mutables
        internos. El total cuenta todos los paquetes procesados desde el último
        inicio; descartados_historial indica los reemplazados por el límite de 500,
        no pérdidas del controlador. Detener conserva los datos para analizarlos.
        """
        with self._packet_lock:
            return {"total_paquetes": self._packet_count, "total_bytes": self._byte_count,
                    "limite": self._packets.maxlen,
                    "descartados_historial": max(0, self._packet_count - len(self._packets)),
                    "paquetes": [dict(packet) for packet in reversed(self._packets)]}

    def _on_started(self):
        """Recibe de Scapy la confirmación de que la interfaz ya está abierta.

        Si start agotó su espera o se solicitó stop durante la apertura, detiene
        inmediatamente la captura tardía. No toma el bloqueo de start para evitar
        un interbloqueo entre el hilo de Scapy y el hilo que espera este evento.
        """
        self._ready.set()
        if self._cancel.is_set():
            self._capture.stop(join=False)

    def _refresh(self):
        """Actualiza el estado si el hilo terminó, normalmente o por excepción.

        Se llama con el bloqueo adquirido. Conserva el último error para que una
        falla de interfaz, permisos, Npcap o filtro aparezca en el panel.
        """
        if self._capture is not None and not self._capture.thread.is_alive():
            exception = getattr(self._capture, "exception", None)
            if exception:
                self._error = str(exception)
                self._state = "failed"
            elif self._state not in {"failed", "stopped"}:
                self._state = "stopped"

    def status(self):
        """Devuelve estado, error, interfaz y filtro de la captura actual.

        Consulta el hilo real antes de responder; por eso no muestra running si
        Scapy terminó después de un arranque inicialmente exitoso.
        """
        with self._lock:
            self._refresh()
            return {"status": self._state, "error": self._error,
                    "interface": self._interface, "filter_bpf": self._filter}

    @property
    def is_running(self):
        """Indica si la captura está confirmada como activa.

        Mantiene un acceso sencillo para consumidores del módulo, calculándolo
        desde status en lugar de una bandera que puede quedar desactualizada.
        """
        return self.status()["status"] == "running"

    def start(self, interface=None, filter_bpf="ip or ip6"):
        """Abre la captura y espera hasta tres segundos su confirmación real.

        - interface: nombre de interfaz; None usa la predeterminada, no todas.
        - filter_bpf: filtro de captura BPF, por defecto IPv4 e IPv6.
        Devuelve el estado confirmado o genera RuntimeError. Una apertura tardía
        se cancela y bloquea nuevos arranques mientras su hilo permanezca vivo.
        """
        with self._lock:
            self._refresh()
            if self._capture is not None and self._capture.thread.is_alive():
                raise RuntimeError("Ya existe una captura activa o pendiente de detener.")
            self._ready.clear()
            self._cancel.clear()
            self._error = None
            self._state = "starting"
            # CAMBIO: cada nuevo inicio abre una sesión visible de captura desde cero.
            with self._packet_lock:
                self._packets.clear()
                self._packet_count = self._byte_count = 0
            self._interface, self._filter = interface, filter_bpf
            # CAMBIO: AsyncSniffer puede detenerse aunque no llegue ningún paquete.
            self._capture = AsyncSniffer(iface=interface, filter=filter_bpf, store=False,
                                        prn=self._packet_handler, started_callback=self._on_started)
            try:
                self._capture.start()
            except Exception as exc:
                self._state, self._error = "failed", str(exc)
                self._capture = None
                raise RuntimeError(self._error) from exc
            deadline = time.monotonic() + 3
            while not self._ready.wait(0.05):
                if not self._capture.thread.is_alive() or time.monotonic() >= deadline:
                    self._cancel.set()
                    self._error = str(getattr(self._capture, "exception", None) or "La interfaz no confirmó el arranque en 3 segundos.")
                    self._state = "failed"
                    raise RuntimeError(self._error)
            self._state = "running"
            result = self.status()
            if result["status"] != "running":
                raise RuntimeError(result["error"] or "La captura terminó durante el arranque.")
            return result

    def stop(self):
        """Solicita la parada y espera hasta tres segundos la salida del hilo.

        No depende de recibir tráfico. Si la interfaz sigue abriéndose o el hilo
        no termina a tiempo, devuelve stopping y prohíbe duplicar la captura.
        Las llamadas posteriores permiten comprobar su finalización efectiva.
        """
        with self._lock:
            self._refresh()
            if self._capture is None or not self._capture.thread.is_alive():
                return self.status()
            self._cancel.set()
            self._state = "stopping"
            if self._ready.is_set() and self._capture.running:
                try:
                    self._capture.stop(join=False)
                except Exception as exc:
                    self._error = f"No se pudo solicitar la parada: {exc}"
            self._capture.thread.join(timeout=3)
            return self.status()

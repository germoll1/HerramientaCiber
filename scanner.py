"""Escáner activo: validación de destinos, trabajos limitados y resultados consultables."""

import copy
import ipaddress
import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import nmap


class NetworkScanner:
    # CAMBIO: cada perfil declara su cobertura; intenso también incluye RDP y bases de datos.
    PROFILES = {
        "fast": "-F",
        "intense": "-sV -p 1-1024,1433,1521,3306,3389,5432,5900,6379,8000,8080,8443,9200,27017",
    }

    def __init__(self, max_workers=2, max_pending=4, timeout=120, allowed_networks=None):
        """Prepara el administrador sin iniciar escaneos ni invocar Nmap.

        - max_workers: máximo de procesos de escaneo simultáneos.
        - max_pending: máximo total de trabajos activos y pendientes.
        - timeout: límite en segundos de cada ejecución de Nmap.
        - allowed_networks: CIDR permitidos; por defecto redes privadas y loopback.
        Los últimos 100 trabajos se conservan en memoria hasta reiniciar la API.
        """
        default = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128,fc00::/7"
        networks = allowed_networks if allowed_networks is not None else os.getenv("CYBER_ALLOWED_NETWORKS", default).split(",")
        self.allowed_networks = [ipaddress.ip_network(value.strip()) for value in networks]
        self.timeout = timeout
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="scanner")
        self._slots = threading.BoundedSemaphore(max_pending)
        self._lock = threading.RLock()
        self._jobs = {}
        self._closed = False

    def validate_target(self, target):
        """Valida una IP o subred y devuelve su representación normalizada.

        Rechaza nombres, argumentos de consola y subredes de más de 256 direcciones.
        El destino completo debe pertenecer a uno de los CIDR configurados; un error
        genera ValueError antes de ocupar un hilo o ejecutar un proceso externo.
        """
        try:
            network = ipaddress.ip_network(target.strip(), strict=False)
        except ValueError as exc:
            raise ValueError("Ingresá una IP o subred CIDR válida; no se aceptan nombres ni opciones de Nmap.") from exc
        if network.num_addresses > 256:
            raise ValueError("El destino no puede superar 256 direcciones por escaneo.")
        if not any(network.version == allowed.version and network.subnet_of(allowed) for allowed in self.allowed_networks):
            raise ValueError("El destino no está en las redes permitidas por CYBER_ALLOWED_NETWORKS.")
        return str(network.network_address) if network.num_addresses == 1 else str(network)

    def scan(self, target, speed="fast", callback=print):
        """Encola un escaneo y devuelve inmediatamente su identificador y estado.

        - target: IP/subred admitida por validate_target.
        - speed: fast o intense; cualquier otro valor produce ValueError.
        - callback: recibe el resultado final o un diccionario con error.
        Si la cola está llena o el servicio está cerrándose, genera RuntimeError.
        """
        target = self.validate_target(target)
        if speed not in self.PROFILES:
            raise ValueError("El perfil debe ser fast o intense.")
        with self._lock:
            if self._closed:
                raise RuntimeError("El scanner está cerrándose.")
            if not self._slots.acquire(blocking=False):
                raise RuntimeError("Ya hay cuatro escaneos activos o pendientes. Esperá a que termine alguno.")
            # CAMBIO: historial acotado; nunca se elimina un trabajo todavía activo.
            for old_id in list(self._jobs):
                if len(self._jobs) < 100:
                    break
                if self._jobs[old_id]["status"] in {"completed", "failed"}:
                    del self._jobs[old_id]
            job_id = uuid.uuid4().hex
            job = {"id": job_id, "target": target, "speed": speed, "status": "pending",
                   "timestamp": datetime.now(timezone.utc).isoformat(), "error": None, "result": None}
            self._jobs[job_id] = job
            initial = copy.deepcopy(job)
            try:
                self._executor.submit(self._execute_scan, job_id, callback)
            except Exception:
                del self._jobs[job_id]
                self._slots.release()
                raise
            return initial

    def _execute_scan(self, job_id, callback):
        """Ejecuta un trabajo con un PortScanner exclusivo y guarda su resultado.

        Nmap tiene un timeout global; los errores del ejecutable y del callback se
        reflejan en el trabajo. El cupo se libera siempre, incluso si Nmap falla.
        Esta función se ejecuta únicamente dentro del grupo limitado de hilos.
        """
        with self._lock:
            job = self._jobs[job_id]
            job["status"] = "running"
            target, speed, timestamp = job["target"], job["speed"], job["timestamp"]
        result = {"target": target, "timestamp": timestamp, "hosts_detectados": []}
        error = None
        try:
            try:
                nm = nmap.PortScanner()
                arguments = self.PROFILES[speed]
                if ipaddress.ip_network(target).version == 6:
                    arguments += " -6"
                # CAMBIO: evita escaneos indefinidos; no se reciben opciones arbitrarias del usuario.
                nm.scan(hosts=target, arguments=arguments, timeout=self.timeout)
                for host in nm.all_hosts():
                    record = nm[host]
                    host_info = {"ip": host, "hostname": record.hostname(), "estado": record.state(), "puertos_abiertos": []}
                    for proto in record.all_protocols():
                        for port, info in record[proto].items():
                            if info["state"] == "open":
                                host_info["puertos_abiertos"].append({"puerto": port, "protocolo": proto,
                                    "servicio": info.get("name", "unknown"), "version": info.get("version", "")})
                    result["hosts_detectados"].append(host_info)
            except Exception as exc:
                error = str(exc) or type(exc).__name__
                result["error"] = error
            try:
                callback(result)
            except Exception as exc:
                error = f"{error + '; ' if error else ''}Error al procesar resultados: {exc}"
            with self._lock:
                job.update(status="failed" if error else "completed", error=error, result=result,
                           finished_at=datetime.now(timezone.utc).isoformat())
        finally:
            self._slots.release()

    def get_job(self, job_id):
        """Devuelve una copia del trabajo solicitado o None si no existe.

        La copia evita que la API o el frontend modifiquen el estado compartido.
        El bloqueo mantiene consistente la lectura mientras otro hilo escribe.
        """
        with self._lock:
            return copy.deepcopy(self._jobs.get(job_id))

    def list_jobs(self):
        """Devuelve resúmenes recientes, primero el más nuevo, sin resultados pesados.

        Incluye identificador, destino, estado y error; los hosts y puertos completos
        se consultan aparte con get_job para mantener liviano el polling del panel.
        """
        with self._lock:
            return [{key: value for key, value in job.items() if key != "result"}
                    for job in reversed(list(self._jobs.values()))]

    def shutdown(self):
        """Rechaza nuevos trabajos y espera los ya aceptados antes de cerrar.

        Cada ejecución sigue limitada por timeout. Esperar permite que sus callbacks
        terminen antes de cerrar el escritor de alertas durante el apagado de la API.
        """
        with self._lock:
            self._closed = True
        self._executor.shutdown(wait=True)

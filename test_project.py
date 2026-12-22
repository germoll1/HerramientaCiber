"""Pruebas aisladas: no abren interfaces, no ejecutan Nmap y no modifican la base real."""

import ast
import os
import tempfile
import threading
import time
from pathlib import Path

import pytest

# CAMBIO: definir la ruta antes de importar la persistencia evita tocar el historial real.
_temporary_db = tempfile.TemporaryDirectory(prefix="herramientaciber-test-")
os.environ["CYBER_DB_PATH"] = str(Path(_temporary_db.name) / "tests.db")
os.environ["CYBER_RETENTION_DAYS"] = "0"
os.environ.pop("CYBER_ALLOWED_NETWORKS", None)
os.environ.pop("CYBER_FRONTEND_ORIGINS", None)

from fastapi.testclient import TestClient
from scapy.all import IP, IPv6, TCP, UDP, Raw

import api_manager
import database
import scanner as scanner_module
import sniffer as sniffer_module
from engine import AlertEngine
from scanner import NetworkScanner
from sniffer import NetworkSniffer


@pytest.fixture(scope="session", autouse=True)
def close_test_database():
    """Libera conexiones SQLite antes de borrar la base temporal al finalizar.

    En Windows un archivo abierto no puede eliminarse; dispose cierra el pool
    después de los fixtures de cliente y permite limpiar sin tocar la base real.
    """
    yield
    database.engine.dispose()
    _temporary_db.cleanup()


class FakeCapture:
    """Sustituye AsyncSniffer por un hilo ocioso que termina mediante un evento."""

    def __init__(self, **kwargs):
        """Guarda callbacks y prepara una captura sin interfaces ni sockets."""
        self.kwargs = kwargs
        self.running = False
        self.exception = None
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run)

    def _run(self):
        """Confirma el arranque y espera la parada sin recibir ningún paquete."""
        self.running = True
        self.kwargs["started_callback"]()
        self.done.wait(10)
        self.running = False

    def start(self):
        """Inicia solamente el hilo sintético usado por las pruebas."""
        self.thread.start()

    def stop(self, join=True):
        """Despierta el hilo sin tráfico y opcionalmente espera su finalización."""
        self.done.set()
        if join:
            self.thread.join()


class FakeHost(dict):
    """Registro mínimo compatible con un host devuelto por python-nmap."""

    def hostname(self):
        """Devuelve un nombre fijo para verificar la serialización del resultado."""
        return "equipo-prueba"

    def state(self):
        """Marca el host sintético como disponible."""
        return "up"

    def all_protocols(self):
        """Entrega los protocolos presentes en el registro sintético."""
        return list(self.keys())


class FakeNmap:
    """Implementación de Nmap que solo construye datos locales de prueba."""

    def scan(self, hosts, arguments, timeout):
        """Guarda el destino y parámetros sin lanzar procesos ni enviar paquetes."""
        self.target = hosts
        self.arguments = arguments
        assert timeout > 0

    def all_hosts(self):
        """Devuelve exclusivamente el destino asignado a esta instancia."""
        return [self.target]

    def __getitem__(self, host):
        """Proporciona un puerto abierto y otro cerrado para probar su filtrado."""
        assert host == self.target
        return FakeHost(tcp={3389: {"state": "open", "name": "ms-wbt-server", "version": "test"},
                             22: {"state": "closed", "name": "ssh"}})


def wait_job(scanner, job_id):
    """Espera hasta tres segundos un trabajo sintético y devuelve su estado terminal."""
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        job = scanner.get_job(job_id)
        if job["status"] in {"completed", "failed"}:
            return job
        time.sleep(0.01)
    pytest.fail("El trabajo sintético no finalizó a tiempo")


@pytest.fixture
def client(monkeypatch):
    """Arranca la API con dobles de captura/Nmap y SQLite temporal vacío por prueba."""
    monkeypatch.setattr(sniffer_module, "AsyncSniffer", FakeCapture)
    monkeypatch.setattr(scanner_module.nmap, "PortScanner", FakeNmap)
    database.init_db()
    with database.SessionLocal.begin() as db:
        db.query(database.AlertaModel).delete()
    with TestClient(api_manager.app, base_url="http://127.0.0.1", client=("127.0.0.1", 42000)) as test_client:
        yield test_client


def test_sniffer_stops_without_packets_and_restarts(monkeypatch):
    """Reproduce la parada en una red silenciosa y descarta hilos solapados al reiniciar."""
    monkeypatch.setattr(sniffer_module, "AsyncSniffer", FakeCapture)
    capture = NetworkSniffer(lambda packet: None)  # Callback nulo: no hay paquetes en este caso.
    assert capture.start()["status"] == "running"
    old_thread = capture._capture.thread
    with pytest.raises(RuntimeError):
        capture.start()
    assert capture.stop()["status"] == "stopped"
    assert not old_thread.is_alive()
    assert capture.start()["status"] == "running"
    assert capture.stop()["status"] == "stopped"


def test_sniffer_start_failure_is_visible(monkeypatch):
    """Un filtro o interfaz inválidos deben producir failed y permitir reintentar."""
    class BrokenCapture(FakeCapture):
        def _run(self):
            """Simula una excepción antes de confirmar que la captura está lista."""
            self.exception = RuntimeError("Interfaz inválida")
    monkeypatch.setattr(sniffer_module, "AsyncSniffer", BrokenCapture)
    capture = NetworkSniffer(lambda packet: None)  # No se procesan paquetes durante el error simulado.
    with pytest.raises(RuntimeError, match="Interfaz inválida"):
        capture.start()
    assert capture.status()["status"] == "failed"
    assert not capture.is_running
    monkeypatch.setattr(sniffer_module, "AsyncSniffer", FakeCapture)
    assert capture.start()["status"] == "running"
    capture.stop()


def test_sniffer_runtime_failure_updates_status(monkeypatch):
    """Una excepción posterior al arranque no debe dejar el estado running."""
    monkeypatch.setattr(sniffer_module, "AsyncSniffer", FakeCapture)
    capture = NetworkSniffer(lambda packet: None)  # Consumidor vacío para aislar el ciclo de vida.
    capture.start()
    capture._capture.exception = RuntimeError("Interfaz desconectada")
    capture._capture.done.set()
    capture._capture.thread.join()
    assert capture.status()["status"] == "failed"
    assert "desconectada" in capture.status()["error"]


def test_sniffer_delayed_start_cannot_leave_or_duplicate_capture(monkeypatch):
    """Una apertura tardía se cancela y bloquea reinicios hasta que termine el hilo."""
    release = threading.Event()
    class DelayedCapture(FakeCapture):
        def _run(self):
            """Espera una señal antes de confirmar el arranque demorado."""
            release.wait(5)
            super()._run()
    monkeypatch.setattr(sniffer_module, "AsyncSniffer", DelayedCapture)
    capture = NetworkSniffer(lambda packet: None)  # La prueba no entrega paquetes al consumidor.
    try:
        with pytest.raises(RuntimeError, match="3 segundos"):
            capture.start()
        with pytest.raises(RuntimeError, match="pendiente"):
            capture.start()
    finally:
        release.set()
        capture._capture.thread.join(timeout=2)
    assert not capture._capture.thread.is_alive()
    assert not capture.is_running


def test_ipv4_ipv6_and_udp_metadata():
    """Paquetes sintéticos IPv4/TCP e IPv6/UDP deben generar metadatos sin payload."""
    records = []
    capture = NetworkSniffer(records.append)
    capture._packet_handler(IP(src="127.0.0.1", dst="127.0.0.2") / TCP(sport=21, dport=1234))
    capture._packet_handler(IPv6(src="::1", dst="::2") / UDP(sport=53, dport=1234) / Raw(b"test"))
    assert [record["protocolo"] for record in records] == ["TCP", "UDP"]
    assert records[1]["origen"] == "::1"
    assert "payload" not in records[1]


@pytest.mark.parametrize("target", ["8.8.8.8", "192.168.0.0/16", "127.0.0.1 --script all", "localhost", "", "::/0"])
def test_scanner_rejects_invalid_or_unapproved_targets(target):
    """Destinos externos, enormes o ambiguos se rechazan antes de iniciar un trabajo."""
    scanner = NetworkScanner()
    try:
        with pytest.raises(ValueError):
            scanner.scan(target)
        assert scanner.list_jobs() == []
    finally:
        scanner.shutdown()


def test_scanner_profiles_and_ipv6(monkeypatch):
    """El perfil ampliado incluye RDP y los destinos IPv6 activan la opción -6."""
    instances = []
    def make_nmap():
        """Registra cada instancia simulada para comprobar sus opciones finales."""
        instance = FakeNmap()
        instances.append(instance)
        return instance
    monkeypatch.setattr(scanner_module.nmap, "PortScanner", make_nmap)
    scanner = NetworkScanner()
    try:
        job = scanner.scan("::1", "intense", lambda result: None)  # No se necesitan alertas en esta prueba.
        result = wait_job(scanner, job["id"])
        assert result["status"] == "completed"
        assert "3389" in instances[0].arguments and "-6" in instances[0].arguments
        assert len(result["result"]["hosts_detectados"][0]["puertos_abiertos"]) == 1
        with pytest.raises(ValueError):
            scanner.scan("127.0.0.1", "desconocido")
    finally:
        scanner.shutdown()


def test_scanner_missing_nmap_reports_failure(monkeypatch):
    """Nmap ausente produce un trabajo fallido y un callback con error explícito."""
    def missing():
        """Simula el ejecutable ausente sin buscar ni ejecutar Nmap en el equipo."""
        raise scanner_module.nmap.PortScannerError("Nmap no instalado")
    monkeypatch.setattr(scanner_module.nmap, "PortScanner", missing)
    scanner = NetworkScanner()
    results = []
    try:
        job = scanner.scan("127.0.0.1", callback=results.append)
        assert wait_job(scanner, job["id"])["status"] == "failed"
        assert "Nmap no instalado" in results[0]["error"]
    finally:
        scanner.shutdown()


def test_scanner_parallel_results_do_not_mix(monkeypatch):
    """Dos escaneos solapados deben mantener destinos y objetos Nmap separados."""
    barrier = threading.Barrier(2)
    class ParallelNmap(FakeNmap):
        def scan(self, hosts, arguments, timeout):
            """Solapa ambas llamadas para detectar contaminación entre instancias."""
            super().scan(hosts, arguments, timeout)
            barrier.wait(timeout=2)
    monkeypatch.setattr(scanner_module.nmap, "PortScanner", ParallelNmap)
    scanner = NetworkScanner()
    try:
        jobs = [scanner.scan(target, callback=lambda result: None) for target in ("127.0.0.1", "127.0.0.2")]
        for job in jobs:
            final = wait_job(scanner, job["id"])
            assert final["status"] == "completed"
            assert final["result"]["hosts_detectados"][0]["ip"] == job["target"]
    finally:
        scanner.shutdown()


def test_scanner_timeout_and_callback_errors_are_visible(monkeypatch):
    """El timeout externo y fallos del consumidor se conservan en el estado terminal."""
    class TimeoutNmap(FakeNmap):
        def scan(self, hosts, arguments, timeout):
            """Simula el límite temporal de Nmap sin lanzar un proceso real."""
            raise scanner_module.nmap.PortScannerTimeout("Tiempo agotado")
    def broken_callback(result):
        """Simula un fallo del motor posterior al resultado del scanner."""
        raise RuntimeError("Consumidor fallido")
    monkeypatch.setattr(scanner_module.nmap, "PortScanner", TimeoutNmap)
    scanner = NetworkScanner()
    try:
        job = scanner.scan("127.0.0.1", callback=broken_callback)
        result = wait_job(scanner, job["id"])
        assert result["status"] == "failed"
        assert "Tiempo agotado" in result["error"]
        assert "Consumidor fallido" in result["error"]
    finally:
        scanner.shutdown()


def test_scanner_capacity_and_shutdown(monkeypatch):
    """El cupo impide crecimiento ilimitado y shutdown rechaza nuevos trabajos."""
    entered, release = threading.Event(), threading.Event()
    class WaitingNmap(FakeNmap):
        def scan(self, hosts, arguments, timeout):
            """Mantiene ocupado el único cupo hasta que la prueba permita terminar."""
            super().scan(hosts, arguments, timeout)
            entered.set()
            release.wait(3)
    monkeypatch.setattr(scanner_module.nmap, "PortScanner", WaitingNmap)
    scanner = NetworkScanner(max_workers=1, max_pending=1)
    try:
        scanner.scan("127.0.0.1", callback=lambda result: None)  # Callback sin efectos para comprobar solo los cupos.
        assert entered.wait(1)
        with pytest.raises(RuntimeError):
            scanner.scan("127.0.0.2")
    finally:
        release.set()
        scanner.shutdown()
    with pytest.raises(RuntimeError):
        scanner.scan("127.0.0.1")


def test_engine_does_not_flag_normal_large_packets():
    """Cien paquetes TCP/443 de 1500 bytes no deben generar falsas alertas por tamaño."""
    alerts = []
    engine = AlertEngine(alerts.append)
    for _ in range(100):
        engine.analyze_live_packet({"protocolo": "TCP", "origen": "127.0.0.1", "destino": "127.0.0.2",
                                   "puerto_origen": 443, "puerto_destino": 12000, "longitud": 1500})
    assert alerts == []


def test_engine_deduplicates_both_directions_and_expires(monkeypatch):
    """Una conexión genera un indicio por ventana y vuelve a alertar al vencerla."""
    alerts = []
    engine = AlertEngine(alerts.append)
    packet = {"protocolo": "TCP", "origen": "127.0.0.1", "destino": "127.0.0.2", "puerto_origen": 50000, "puerto_destino": 21}
    monkeypatch.setattr("engine.time.monotonic", lambda: 100)  # Reloj fijo para evitar esperas reales.
    for _ in range(100):
        engine.analyze_live_packet(packet)
    engine.analyze_live_packet({**packet, "origen": packet["destino"], "destino": packet["origen"], "puerto_origen": 21, "puerto_destino": 50000})
    assert len(alerts) == 1
    monkeypatch.setattr("engine.time.monotonic", lambda: 161)  # Avanza la ventana de deduplicación.
    engine.analyze_live_packet(packet)
    assert len(alerts) == 2
    assert "no demuestra" in alerts[0]["detalles"]


def test_writer_drains_on_close_and_preserves_timestamp(client):
    """El cierre debe guardar todas las alertas aceptadas con la fecha del evento."""
    writer = database.AlertWriter()
    writer.start()
    for _ in range(70):
        assert writer.enqueue({"id_tipo": "TEST", "timestamp": "2026-01-01T03:00:00+03:00", "severidad": "BAJA",
                               "origen": "a", "destino": "b", "detalles": "prueba"})
    writer.stop()
    assert writer.status()["saved"] == 70
    with database.SessionLocal() as db:
        row = db.query(database.AlertaModel).filter_by(id_tipo="TEST").first()
        assert row.timestamp.hour == 0
    assert writer.enqueue({}) is False
    assert writer.status()["dropped"] == 1


def test_writer_exposes_failed_transactions():
    """Un fallo de SQLite debe incrementar failed sin incrementar saved."""
    class BrokenFactory:
        def begin(self):
            """Simula disco inaccesible antes de iniciar la transacción."""
            raise RuntimeError("Disco inaccesible")
    writer = database.AlertWriter(session_factory=BrokenFactory())
    writer.start()
    writer.enqueue({"id_tipo": "TEST"})
    writer.stop()
    assert writer.status()["failed"] == 1
    assert writer.status()["saved"] == 0
    assert "Disco inaccesible" in writer.status()["error"]


def test_api_pagination_and_global_counts(client):
    """La página limita filas mientras las métricas incluyen el historial completo."""
    with database.SessionLocal.begin() as db:
        for index in range(55):
            db.add(database.AlertaModel(id_tipo="TEST", severidad="MEDIA", origen="a", destino="b", detalles=str(index)))
    response = client.get("/alerts?limit=10&offset=50")
    data = response.json()
    assert response.status_code == 200
    assert len(data["alertas"]) == 5 and data["total_alertas"] == 55
    assert data["conteos"]["MEDIA"] == 55
    assert data["alertas"][0]["timestamp"].endswith("+00:00")
    assert client.get("/alerts?limit=1000").status_code == 422


def test_api_rejects_foreign_origin_and_missing_header(client):
    """Una web ajena o POST sin cabecera no puede controlar captura ni escaneo."""
    assert client.post("/scan/run", json={"target": "127.0.0.1"}).status_code == 403
    assert client.post("/sniffer/stop", headers={"Origin": "https://example.org", "X-Cyber-Client": "dashboard"}).status_code == 403
    assert client.get("/alerts", headers={"Host": "example.org"}).status_code == 400
    response = client.options("/scan/run", headers={"Origin": "http://localhost", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "X-Cyber-Client,Content-Type"})
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost"


def test_api_rejects_remote_client():
    """La restricción local se mantiene aunque otro proceso use una interfaz pública."""
    with TestClient(api_manager.app, base_url="http://127.0.0.1", client=("192.0.2.10", 40000)) as remote:
        assert remote.get("/status").status_code == 403


def test_api_scan_and_capture_lifecycle(client):
    """Recorre los endpoints con capturas y escaneos simulados hasta su finalización."""
    headers = {"X-Cyber-Client": "dashboard"}
    accepted = client.post("/scan/run", json={"target": "127.0.0.1"}, headers=headers)
    assert accepted.status_code == 202
    job_id = accepted.json()["id"]
    wait_job(api_manager.app.state.scanner, job_id)
    assert client.get(f"/scan/{job_id}").json()["status"] == "completed"
    assert client.get("/scan/no-existe").status_code == 404
    assert client.post("/scan/run", json={"target": "8.8.8.8"}, headers=headers).status_code == 422
    assert client.post("/scan/run", json={"target": "127.0.0.1", "speed": "otro"}, headers=headers).status_code == 422
    assert client.post("/sniffer/start", json={}, headers=headers).json()["status"] == "running"
    assert client.post("/sniffer/start", json={}, headers=headers).status_code == 409
    assert client.post("/sniffer/stop", headers=headers).json()["status"] == "stopped"
    assert client.get("/status").json()["sniffer"]["status"] == "stopped"
    assert client.get("/").status_code == 200
    assert client.get("/cybersecurity.db").status_code == 404


def test_every_python_function_has_documentation():
    """Verifica que todas las funciones de los módulos entregados tengan docstring."""
    for path in Path(__file__).parent.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8-sig"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert ast.get_docstring(node), f"Falta explicación en {path.name}:{node.name}"


def test_packets_visible_without_alerts_and_bounded(monkeypatch):
    """HTTPS sin alertas debe ser visible; el historial conserva solo 500 metadatos."""
    monkeypatch.setattr(sniffer_module, "AsyncSniffer", FakeCapture)
    alerts = []
    capture = NetworkSniffer(AlertEngine(alerts.append).analyze_live_packet)
    capture.start()
    packet = IP(src="127.0.0.1", dst="127.0.0.2") / TCP(sport=50000, dport=443)
    for _ in range(505):
        capture._packet_handler(packet)
    data = capture.packets()
    assert data["total_paquetes"] == 505
    assert data["total_bytes"] == 505 * len(packet)
    assert data["descartados_historial"] == 5
    assert len(data["paquetes"]) == 500
    assert data["paquetes"][0]["id"] == 505
    assert alerts == []
    data["paquetes"][0]["origen"] = "modificado"
    assert capture.packets()["paquetes"][0]["origen"] == "127.0.0.1"
    capture.stop()
    assert capture.packets()["total_paquetes"] == 505
    capture.start()
    assert capture.packets()["total_paquetes"] == 0
    capture.stop()


def test_packets_endpoint_retains_ipv6_after_stop(client):
    """El endpoint muestra tráfico UDP/IPv6 y lo conserva al detener, sin payload."""
    headers = {"X-Cyber-Client": "dashboard"}
    assert client.get("/sniffer/packets").json()["paquetes"] == []
    client.post("/sniffer/start", headers=headers, json={})
    api_manager.app.state.sniffer._packet_handler(IPv6(src="::1", dst="::2") / UDP(sport=53, dport=10000))
    client.post("/sniffer/stop", headers=headers)
    data = client.get("/sniffer/packets").json()
    assert data["total_paquetes"] == 1
    assert data["paquetes"][0]["protocolo"] == "UDP"
    assert data["paquetes"][0]["timestamp"].endswith("+00:00")
    assert "payload" not in data["paquetes"][0]

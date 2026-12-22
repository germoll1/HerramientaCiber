"""API local del panel: ciclo de vida, consultas paginadas y control de trabajos."""

import ipaddress
import os
from contextlib import asynccontextmanager
from datetime import timezone
from pathlib import Path
from typing import Literal

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from database import AlertaModel, AlertWriter, SessionLocal, init_db
from engine import AlertEngine
from scanner import NetworkScanner
from sniffer import NetworkSniffer

BASE_DIR = Path(__file__).resolve().parent
# CAMBIO: solo orígenes locales explícitos; no se habilitan credenciales ni comodines.
FRONTEND_ORIGINS = [origin.strip() for origin in os.getenv("CYBER_FRONTEND_ORIGINS",
    "http://localhost,http://127.0.0.1,http://localhost:8000,http://127.0.0.1:8000").split(",") if origin.strip()]


@asynccontextmanager
async def lifespan(application):
    """Inicializa los componentes al arrancar y los cierra en orden inverso.

    La importación del módulo no abre la base ni inicia hilos. Durante el apagado
    se detiene la captura, se esperan los escaneos y finalmente se drenan las
    alertas. Las operaciones bloqueantes se ejecutan fuera del bucle de la API.
    """
    init_db()
    writer = AlertWriter()
    scanner = NetworkScanner()
    engine = AlertEngine(api_callback=writer.enqueue)
    sniffer = NetworkSniffer(alert_callback=engine.analyze_live_packet)
    application.state.writer = writer
    application.state.scanner = scanner
    application.state.engine = engine
    application.state.sniffer = sniffer
    writer.start()
    try:
        yield
    finally:
        try:
            await run_in_threadpool(sniffer.stop)
        finally:
            try:
                await run_in_threadpool(scanner.shutdown)
            finally:
                await run_in_threadpool(writer.stop)


app = FastAPI(title="CyberSecurity Core API", version="2.0.0",
              description="Herramienta local de captura y escaneo con estados verificables.", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=FRONTEND_ORIGINS,
                   allow_credentials=False, allow_methods=["GET", "POST"],
                   allow_headers=["Content-Type", "X-Cyber-Client"])
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]"])


@app.middleware("http")
async def protect_local_access(request: Request, call_next):
    """Limita el servicio a clientes locales y bloquea órdenes desde sitios ajenos.

    Comprueba IP del cliente, Origin si existe y una cabecera obligatoria en POST.
    La cabecera fuerza preflight en navegadores; no es una contraseña. Este modo
    está diseñado para un solo usuario local, sin exposición a la red ni proxy.
    """
    try:
        local = request.client is not None and ipaddress.ip_address(request.client.host).is_loopback
    except ValueError:
        local = False
    if not local:
        return JSONResponse(status_code=403, content={"detail": "La API solo admite conexiones desde este equipo."})
    origin = request.headers.get("origin")
    if origin is not None and origin not in FRONTEND_ORIGINS:
        return JSONResponse(status_code=403, content={"detail": "Origen del navegador no permitido."})
    if request.method not in {"GET", "HEAD", "OPTIONS"} and request.headers.get("x-cyber-client") != "dashboard":
        return JSONResponse(status_code=403, content={"detail": "Falta la cabecera X-Cyber-Client: dashboard."})
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


class ScanRequest(BaseModel):
    """Valida tamaño del destino y perfil; el scanner aplica además la política de redes."""

    target: str = Field(min_length=1, max_length=64)
    speed: Literal["fast", "intense"] = "fast"


class SnifferRequest(BaseModel):
    """Acepta una interfaz opcional y un filtro BPF limitado en longitud."""

    interface: str | None = Field(default=None, max_length=256)
    filter_bpf: str = Field(default="ip or ip6", min_length=1, max_length=256)


@app.get("/", include_in_schema=False)
def dashboard():
    """Sirve únicamente index.html desde la carpeta del proyecto.

    Permite abrir http://127.0.0.1:8000 sin depender de Apache. No monta una carpeta
    estática completa, por lo que no expone archivos Python ni la base de datos.
    """
    return FileResponse(BASE_DIR / "index.html")


@app.get("/status", tags=["Estado"])
def get_status(request: Request):
    """Devuelve el estado real del sniffer y la salud de la escritura de alertas.

    Las métricas de cola son del proceso actual. Se incluyen las redes autorizadas
    y el límite de direcciones para que el panel pueda explicar la configuración.
    """
    return {"status": "online", "sniffer": request.app.state.sniffer.status(),
            "database": request.app.state.writer.status(),
            "allowed_networks": [str(value) for value in request.app.state.scanner.allowed_networks],
            "max_addresses": 256}


@app.get("/alerts", tags=["Alertas"])
def get_alerts(limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0)):
    """Devuelve una página de alertas y contadores de todo el historial.

    - limit: cantidad de filas, entre 1 y 200.
    - offset: posición de la primera fila; el orden es fecha e identificador.
    La sesión se cierra incluso ante errores. Las fechas históricas se interpretan
    como UTC porque la versión anterior ya persistía datetime.utcnow().
    """
    with SessionLocal() as db:
        totals = dict(db.query(AlertaModel.severidad, func.count(AlertaModel.id)).group_by(AlertaModel.severidad).all())
        records = db.query(AlertaModel).order_by(AlertaModel.timestamp.desc(), AlertaModel.id.desc()).offset(offset).limit(limit).all()
        alerts = [{"id": row.id, "id_tipo": row.id_tipo,
                   "timestamp": row.timestamp.replace(tzinfo=timezone.utc).isoformat() if row.timestamp else None,
                   "severidad": row.severidad, "origen": row.origen, "destino": row.destino,
                   "detalles": row.detalles} for row in records]
        return {"total_alertas": sum(totals.values()), "conteos": totals,
                "limit": limit, "offset": offset, "alertas": alerts}


@app.post("/scan/run", status_code=202, tags=["Escáner activo"])
def run_active_scan(body: ScanRequest, request: Request):
    """Acepta un trabajo y devuelve HTTP 202 con su identificador.

    Un destino inválido responde 422 y la cola llena responde 429. El 202 solo
    confirma que se aceptó el trabajo; /scan/{job_id} informa su resultado real.
    """
    try:
        return request.app.state.scanner.scan(body.target, body.speed, request.app.state.engine.analyze_scan_results)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc


@app.get("/scans", tags=["Escáner activo"])
def list_scans(request: Request):
    """Lista resúmenes de los últimos 100 trabajos del proceso actual.

    Permite recuperar el seguimiento al recargar el panel. Los resultados de los
    escaneos viven en memoria; las alertas generadas se conservan en SQLite.
    """
    return {"scans": request.app.state.scanner.list_jobs()}


@app.get("/scan/{job_id}", tags=["Escáner activo"])
def get_scan(job_id: str, request: Request):
    """Recupera estado, error y hosts/puertos de un trabajo concreto.

    Responde 404 si el identificador no existe, fue expulsado del historial o el
    servicio se reinició. Un resultado vacío no equivale a una red libre de riesgos.
    """
    job = request.app.state.scanner.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="El escaneo no existe en el historial de este proceso.")
    return job


@app.post("/sniffer/start", tags=["Monitoreo pasivo"])
def start_passive_sniffer(body: SnifferRequest, request: Request):
    """Inicia la captura y devuelve running solo después de confirmarlo.

    Los fallos de permisos, interfaz, Npcap o filtro generan una respuesta 409 con
    explicación; el panel no debe interpretar esa respuesta como captura iniciada.
    """
    try:
        return request.app.state.sniffer.start(body.interface or None, body.filter_bpf)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/sniffer/packets", tags=["Monitoreo pasivo"])
def get_sniffer_packets(request: Request):
    """Entrega metadatos de captura aunque ningún paquete haya generado alertas.

    Incluye los últimos 500 registros, total de paquetes y bytes desde el inicio.
    La información permanece al detener; se reinicia al iniciar otra captura o
    reiniciar el servidor. No devuelve payloads ni escribe paquetes en SQLite.
    """
    return request.app.state.sniffer.packets()


@app.post("/sniffer/stop", tags=["Monitoreo pasivo"])
def stop_passive_sniffer(request: Request):
    """Solicita detener la captura y devuelve stopped, stopping o failed.

    Es idempotente: si ya terminó, devuelve su estado. El panel continúa consultando
    /status cuando la interfaz necesita más tiempo para finalizar.
    """
    return request.app.state.sniffer.stop()


def run_server():
    """Arranca un único servidor local en el puerto 8000.

    CAMBIO: no escucha en 0.0.0.0, no usa múltiples workers ni reload y desactiva
    cabeceras de proxy, para preservar los controles por IP y una sola captura.
    Detener con Ctrl+C activa el cierre ordenado definido en lifespan.
    """
    uvicorn.run(app, host="127.0.0.1", port=8000, proxy_headers=False)


if __name__ == "__main__":
    run_server()

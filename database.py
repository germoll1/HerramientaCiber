"""Persistencia SQLite compatible con el historial existente y escritura en segundo plano."""

import logging
import os
import queue
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import Column, DateTime, Integer, String, create_engine, delete, event
from sqlalchemy.orm import declarative_base, sessionmaker

# CAMBIO: la ruta no depende del directorio desde donde se ejecute Python.
# Se conserva la base original; CYBER_DB_PATH permite usar una base aislada en pruebas.
DB_PATH = Path(os.getenv("CYBER_DB_PATH", str(Path(__file__).resolve().with_name("cybersecurity.db")))).resolve()
DATABASE_URL = "sqlite:///" + DB_PATH.as_posix()
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False, "timeout": 10})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


@event.listens_for(engine, "connect")
def configure_sqlite(connection, _record):
    """Configura cada conexión SQLite para tolerar lectura y escritura concurrentes.

    WAL reduce bloqueos entre el panel y el escritor. busy_timeout espera hasta
    diez segundos ante contención. No elimina ni modifica alertas existentes.
    """
    cursor = connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=10000")
    finally:
        cursor.close()


def utc_now():
    """Devuelve UTC sin tzinfo para conservar el formato DateTime de SQLite.

    La API agrega explícitamente +00:00 al serializar; así el navegador puede
    mostrar la hora local sin interpretar erróneamente la fecha como hora local.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AlertaModel(Base):
    """Mantiene las columnas originales para abrir cybersecurity.db sin migración destructiva."""

    __tablename__ = "alertas"
    id = Column(Integer, primary_key=True, index=True)
    id_tipo = Column(String, index=True)
    timestamp = Column(DateTime, default=utc_now)
    severidad = Column(String)
    origen = Column(String)
    destino = Column(String)
    detalles = Column(String)


def init_db():
    """Crea tablas faltantes e índices de consulta, conservando los registros.

    CAMBIO: la retención solo se aplica si CYBER_RETENTION_DAYS es mayor que cero.
    Por defecto vale cero y no borra historial. La depuración configurada ocurre
    en cada arranque; un valor inválido impide iniciar con una política ambigua.
    """
    days = int(os.getenv("CYBER_RETENTION_DAYS", "0"))
    if days < 0:
        raise ValueError("CYBER_RETENTION_DAYS debe ser cero o un número positivo.")
    Base.metadata.create_all(bind=engine)
    with engine.begin() as connection:
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_alertas_timestamp ON alertas(timestamp)")
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_alertas_severidad ON alertas(severidad)")
    if days:
        with SessionLocal.begin() as db:
            db.execute(delete(AlertaModel).where(AlertaModel.timestamp < utc_now() - timedelta(days=days)))


class AlertWriter:
    def __init__(self, session_factory=SessionLocal, max_queue=2048):
        """Prepara una cola acotada y un único escritor para evitar bloquear la captura.

        - session_factory: fábrica de sesiones, reemplazable para pruebas.
        - max_queue: máximo de alertas pendientes; si se llena se registra el descarte.
        Los contadores y el último error se exponen en /status para evitar pérdidas
        silenciosas. La cola es de memoria y se drena durante un apagado normal.
        """
        self._session_factory = session_factory
        self._queue = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()
        self._accepting = False
        self._saved = self._dropped = self._failed = 0
        self._error = None

    def start(self):
        """Inicia el escritor una sola vez y habilita la recepción de alertas.

        Debe llamarse después de init_db. No abre sesiones en el hilo de captura;
        todas las transacciones se ejecutan dentro de _run.
        """
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._accepting = True
            self._thread = threading.Thread(target=self._run, name="alert-writer", daemon=True)
            self._thread.start()

    def enqueue(self, alert):
        """Encola una copia de la alerta sin esperar a SQLite.

        Devuelve True si fue admitida; False si el escritor está detenido o la
        cola está llena. En ambos casos de rechazo incrementa el contador visible.
        """
        with self._lock:
            try:
                if not self._accepting:
                    raise queue.Full
                self._queue.put_nowait(dict(alert))
                return True
            except queue.Full:
                self._dropped += 1
                self._error = "Se rechazaron alertas: cola llena o escritor detenido."
                return False

    def _run(self):
        """Persiste lotes de hasta 32 alertas y procesa los pendientes al cerrar.

        Cada lote utiliza una transacción propia con rollback automático ante
        error. Un fallo se informa en logs y contadores; no se reporta como guardado.
        Se respeta el timestamp del motor, normalizado a UTC para SQLite.
        """
        while not self._stop.is_set() or not self._queue.empty():
            try:
                batch = [self._queue.get(timeout=0.2)]
            except queue.Empty:
                continue
            while len(batch) < 32:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            try:
                with self._session_factory.begin() as db:
                    for alert in batch:
                        stamp = datetime.fromisoformat(alert["timestamp"])
                        if stamp.tzinfo is not None:
                            stamp = stamp.astimezone(timezone.utc).replace(tzinfo=None)
                        db.add(AlertaModel(timestamp=stamp, **{key: alert[key] for key in
                            ("id_tipo", "severidad", "origen", "destino", "detalles")}))
                with self._lock:
                    self._saved += len(batch)
            except Exception as exc:
                logging.exception("No se pudo guardar un lote de alertas")
                with self._lock:
                    self._failed += len(batch)
                    self._error = str(exc)
            finally:
                for _ in batch:
                    self._queue.task_done()

    def status(self):
        """Devuelve métricas del escritor desde el último arranque del proceso.

        pending es la cola todavía no tomada por el escritor; saved cuenta commits
        exitosos. failed y dropped permiten advertir pérdidas en el panel.
        """
        with self._lock:
            return {"running": self._thread is not None and self._thread.is_alive(),
                    "pending": self._queue.qsize(), "saved": self._saved, "dropped": self._dropped,
                    "failed": self._failed, "error": self._error}

    def stop(self):
        """Deja de recibir alertas y espera que se procesen las ya admitidas.

        Debe ejecutarse después de detener scanner y sniffer, para que sus últimas
        alertas puedan persistirse. La espera no sostiene el bloqueo de métricas.
        """
        with self._lock:
            self._accepting = False
            self._stop.set()
        if self._thread is not None:
            self._thread.join()

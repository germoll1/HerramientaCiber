"""Demostración manual del núcleo; importar este archivo no captura ni escanea."""

import json
import time

from engine import AlertEngine
from scanner import NetworkScanner
from sniffer import NetworkSniffer


def api_recibir_alerta_real(alerta_json):
    """Muestra una alerta en consola, reemplazando la persistencia de la API.

    - alerta_json: diccionario emitido por AlertEngine.
    Se imprime con sangría y caracteres españoles; esta demostración no escribe
    alertas en cybersecurity.db. Para el panel completo, ejecutar main.py.
    """
    print(json.dumps(alerta_json, ensure_ascii=False, indent=4))


def main():
    """Ejecuta una prueba manual contra localhost y captura hasta Ctrl+C.

    Requiere Nmap y un controlador de captura disponible. Espera el resultado real
    del scanner en lugar de asumir que termina en doce segundos. Siempre solicita
    detener el sniffer y espera los trabajos aceptados antes de salir.
    """
    engine = AlertEngine(api_recibir_alerta_real)
    sniffer = NetworkSniffer(engine.analyze_live_packet)
    scanner = NetworkScanner()
    try:
        print(sniffer.start())
        job = scanner.scan("127.0.0.1", callback=engine.analyze_scan_results)
        while scanner.get_job(job["id"])["status"] in {"pending", "running"}:
            time.sleep(0.2)
        print(json.dumps(scanner.get_job(job["id"]), ensure_ascii=False, indent=4))
        print("Captura activa. Presioná Ctrl+C para finalizar.")
        while sniffer.is_running:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Cerrando la demostración...")
    finally:
        print(sniffer.stop())
        scanner.shutdown()


# CAMBIO: el guard impide efectos de red al importar el módulo desde pruebas u otros archivos.
if __name__ == "__main__":
    main()

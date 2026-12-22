"""Punto de entrada principal: ejecutar python main.py para abrir el servicio local."""


def main():
    """Carga y arranca la API local con su panel y cierre ordenado.

    La importación se realiza dentro de la función para que importar main no cree
    componentes ni requiera iniciar el servicio. El panel está en http://127.0.0.1:8000.
    """
    # CAMBIO: el archivo antes vacío ahora es el punto de entrada documentado.
    from api_manager import run_server
    run_server()


if __name__ == "__main__":
    main()

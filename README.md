# HerramientaCiber

Herramienta local con un scanner Nmap, un sniffer Scapy, motor de indicios y panel web.
Se mantienen los módulos y `cybersecurity.db` en la carpeta original. Los comentarios
`CAMBIO` señalan correcciones y cada función incluye una explicación en español.

## Inicio en Windows

1. Tener Python 3.10 o posterior con pip. Instalar las dependencias desde esta carpeta:

   ```powershell
   cd C:\xampp\htdocs\HerramientaCiber
   python -m pip install -r requirements.txt
   python main.py
   ```

2. Abrir **http://127.0.0.1:8000**. El panel funciona sin CDN ni Internet.
3. Para escanear, instalar [Nmap](https://nmap.org/download.html) y verificar que
   `nmap --version` funcione en la consola que inicia Python.
4. Para capturar en Windows, instalar [Npcap](https://npcap.com/#download).
   Si su configuración restringe la captura a administradores, ejecutar Python
   como administrador. No se requieren capturas activas para consultar el historial.
   Durante la verificación de este equipo Scapy mostró una advertencia de
   compatibilidad WinDump/Npcap; revisar esos componentes si persiste al arrancar.
   Las pruebas automatizadas no verifican la captura física de la interfaz.
5. Detener con Ctrl+C. El cierre espera los escaneos aceptados (hasta 120 segundos
   por trabajo) y luego vacía la cola de escritura. No forzar la salida si querés
   conservar las últimas alertas pendientes.

`python api_manager.py` inicia el mismo servicio. `main_core.py` es una demostración
manual: captura y escanea localhost solamente cuando se ejecuta directamente.
Importar cualquiera de los puntos de entrada no inicia tráfico.

## Panel y alcance

### Vista de tráfico del sniffer (actualización)

Debajo de los controles aparece **Paquetes capturados**, independientemente de las
alertas. Muestra hora, IP de origen/destino, protocolo, puertos y tamaño, además del
total de paquetes y bytes. Se actualiza cada dos segundos y permite filtrar por
texto. Conserva los últimos 500 metadatos en memoria, sin payload; los más antiguos
salen de la tabla y se contabilizan como fuera del historial. Eso no mide pérdidas
del controlador de captura. Al detener, los datos permanecen visibles; al iniciar
otra captura o reiniciar Python se reinician. Las alertas de SQLite no se borran.

El estado de inicio/parada se muestra directamente desde la respuesta de la orden.
Un error al consultar alertas o escaneos no impide actualizar el sniffer. Si aparece
un historial vacío mientras captura, comprobar interfaz y filtro BPF; al usar la
interfaz predeterminada puede no verse el tráfico de loopback `127.0.0.1`.
Después de actualizar estos archivos, reiniciar Python y recargar con Ctrl+F5.

`GET /sniffer/packets` expone los metadatos y contadores para el panel.

- Sniffer: interfaz vacía significa **interfaz predeterminada**, no todas. Admite
  IPv4/IPv6; filtro inicial `ip or ip6`. Se puede usar `tcp`, `udp` o un filtro BPF.
  Solo observa el tráfico visible en esa interfaz; no garantiza ver toda la LAN.
- Scanner: máximo 256 direcciones por petición, dos trabajos simultáneos y cuatro
  trabajos activos/pendientes en total. No acepta dominios ni opciones de consola.
- `fast`: los 100 puertos TCP frecuentes de Nmap, sin detección activa de versiones.
- `intense`: detección de servicios TCP en `1-1024,1433,1521,3306,3389,5432,5900,6379,8000,8080,8443,9200,27017`.
  No es un escaneo de todos los puertos ni de UDP. Ambos perfiles usan el
  descubrimiento de hosts normal de Nmap; un host que no responde puede no aparecer.
- Estados de escaneo: pendiente, ejecutando, completado y fallido. Nmap ausente,
  permisos insuficientes y timeout aparecen como errores, no como resultados vacíos.
- Alertas sensibles por puerto se presentan como indicios, no como CVE confirmadas.
  Las repeticiones pasivas por conexión se agrupan por 60 segundos. Se quitó la regla
  de paquetes mayores de 1400 bytes porque su tamaño no demuestra una anomalía.
- Se conservan hasta 100 trabajos en memoria. Al reiniciar se pierde ese historial
  de resultados, pero las alertas persistidas permanecen en SQLite.
- `/alerts?limit=50&offset=0` pagina resultados; los contadores corresponden a todo
  el historial. Las fechas se devuelven en UTC y el panel las muestra en hora local.

## Configuración opcional

Variables de entorno leídas al iniciar:

| Variable | Valor inicial | Uso |
| --- | --- | --- |
| `CYBER_ALLOWED_NETWORKS` | `127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128,fc00::/7` | CIDR permitidos, separados por comas. Para un destino adicional autorizado, agregar su IP con `/32` o `/128`. |
| `CYBER_FRONTEND_ORIGINS` | `http://localhost,http://127.0.0.1,http://localhost:8000,http://127.0.0.1:8000` | Orígenes exactos del panel; agregar el puerto si Apache usa otro. |
| `CYBER_DB_PATH` | `cybersecurity.db` junto a `database.py` | Ruta alternativa; las pruebas usan una base temporal. |
| `CYBER_RETENTION_DAYS` | `0` | Cero conserva todo. Un valor positivo elimina registros más antiguos al arrancar. No activar si necesitás conservar el historial completo. |

La API es para uso local de un solo usuario: escucha en `127.0.0.1`, rechaza clientes
remotos y valida Host/Origin. Los POST requieren `X-Cyber-Client: dashboard`.
Esa cabecera protege frente a órdenes de otros sitios web; **no es autenticación**.
No publicar esta API mediante proxy ni ejecutarla con múltiples workers. Un servicio
multiusuario remoto necesitaría autenticación y una arquitectura de trabajos compartida.

El HTML también puede abrirse desde `http://localhost/HerramientaCiber/` en XAMPP,
con Python ejecutándose en el mismo equipo. No abrirlo con `file://` ni desde otro
equipo: el endpoint local corresponde al equipo del navegador.

## Archivos y protección de la base

La base sigue en su ubicación original y su esquema es compatible. `.htaccess`
permite publicar solo `index.html` por Apache y desactiva el listado de directorios;
requiere `AllowOverride All` y `mod_rewrite` (presentes en la configuración revisada
de XAMPP). La API solo sirve el HTML, no la carpeta completa. No usar otro servidor
estático sobre esta carpeta sin restricciones equivalentes.

SQLite puede crear archivos auxiliares `cybersecurity.db-wal` y
`cybersecurity.db-shm` durante la ejecución; no borrarlos mientras el servicio esté
activo. Para respaldar, detener primero la API o usar la operación backup de SQLite.

La cola de escritura está limitada a 2048 alertas. El panel muestra guardadas,
rechazadas y fallidas, además del último error. Los fallos de escritura se registran
en consola. La cola en memoria no es un almacenamiento durable frente a cortes
de energía o cierre forzado.

## Pruebas

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest test_project.py -q
```

Las pruebas sustituyen la ejecución de Nmap y la apertura de interfaces por dobles
controlados. Usan paquetes sintéticos y SQLite temporal; no capturan tráfico, no
escanean equipos y no cambian `cybersecurity.db`. Verifican concurrencia, cierre,
errores, reglas, paginación y restricciones de acceso.

Referencias de implementación: [AsyncSniffer](https://scapy.readthedocs.io/en/stable/api/scapy.sendrecv.html),
[ciclo de vida FastAPI](https://fastapi.tiangolo.com/advanced/events/),
[rangos Nmap](https://nmap.org/book/man-port-specification.html).

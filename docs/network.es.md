# Lo que sale de su máquina

*← volver al [README](../README.es.md)*

## Por defecto, nada

Un análisis lee archivos y escribe un informe. No abre ninguna conexión mientras
la declaración no nombre hosts que sondear, y el informe que escribe no carga nada
al abrirse. Todo lo demás de esta página ocurre porque un comando o una opción lo
pidió, y cada sección dice cuál, qué se envía, a quién y cuándo.

La lista se hizo leyendo, en `src/` y `bin/sablier`, cada llamada capaz de abrir un
socket, hacer una petición HTTP o arrancar un contenedor, sobre la versión 0.18.1.
El interruptor que lo rechaza todo, y las razones por las que un sitio cerrado
quiere uno, están en [airgap.md](airgap.md) (en inglés).

| comando u opción | va a | qué se envía |
|---|---|---|
| `probe`, hosts `probe` declarados | los hosts que usted nombró | aperturas de protocolo y negociaciones TLS o SSH |
| destinos `mx://` | su resolvedor DNS, el servidor web `mta-sts` del dominio | preguntas DNS sobre el dominio, una petición HTTPS |
| `--timestamp=<url>` | la autoridad que usted nombró | un resumen SHA-256 y un nonce |
| `--anchor`, `anchor <archivo>` | los calendarios OpenTimestamps | un hash del resumen y un nonce aleatorio |
| `verify`, `anchor` sobre una prueba | calendarios, exploradores de bloques o su propio nodo | un compromiso, una altura de bloque |
| `advisories` | Docker Hub, los registros de la base de Trivy, Maven Central | una imagen, descargas de la base, las llamadas propias de Trivy |
| `check-declaration <host>` | el host que usted nombró, su resolvedor DNS | dos peticiones HTTPS para su declaración, una pregunta TXT |
| `serve` | nadie | escucha; no llama |

Sablier en sí no tiene telemetría, ni comprobación de actualizaciones, ni envío de
errores, y no descarga ninguna dependencia: su `composer.json` pide PHP y tres de
sus extensiones, nada más. La única herramienta que toma prestada, Trivy en
`advisories`, es otra cosa, dicha en su sección más abajo.

## Comando por comando

### `probe`, y los hosts que nombra una declaración

`sablier probe <destino>` se conecta a ese destino. `sablier scan` hace lo mismo
con cada entrada de la lista `probe` de la declaración, salvo con `--no-probe` o
`--airgap`.

Para cada host, tras la resolución DNS habitual de su nombre:

- **una negociación TLS**, con el nombre del host como SNI, para leer el
  protocolo, el cifrado, el certificado y su cadena. El certificado se lee, no se
  cree: no se verifica nada ni se autentica nada;
- **una negociación más por versión de TLS**, de 1.0 a 1.3, para ver cuáles
  acepta todavía el servidor;
- **una negociación hecha por el binario `openssl`** (`s_client`), si está
  instalado, porque PHP no da el grupo de intercambio de claves negociado.

Para un servicio que pasa a TLS tras abrir en claro, la apertura del protocolo va
primero: `EHLO sablier.local` y luego `STARTTLS` para SMTP, `STARTTLS` para IMAP,
`STLS` para POP3, la petición SSL de PostgreSQL y la de MySQL, la petición
extendida StartTLS de LDAP. Ni credenciales, ni consultas, ni mensajes: la sesión
termina en cuanto la negociación ha dicho lo que tenía que decir. La negociación de
`openssl` saluda a un servidor SMTP con el nombre por defecto de OpenSSL.

Un host `ssh://`, o cualquier destino en el puerto 22, recibe una conexión TCP, la
línea `SSH-2.0-Sablier`, y se abandona en cuanto ha enviado su banner y su lista de
algoritmos. No se ofrece ninguna clave ni se intenta iniciar sesión, pero el nombre
aparecerá en los registros del servidor.

### Los destinos `mx://`

`mx://example.org` designa todos los servidores que reciben el correo del dominio,
así que empieza preguntando por el dominio antes de cualquier conexión. A través
del resolvedor de la máquina:

- los registros **MX** del dominio, y después cada servidor de correo se sondea en
  el puerto 25 como arriba;
- el registro **TXT** `_dmarc.<dominio>`, y para cada dirección de informes DMARC
  de otra organización, `<dominio>._report._dmarc.<ese dominio>`, para saber si
  acepta esos informes;
- los registros **TXT** `_mta-sts.<dominio>` y `_smtp._tls.<dominio>` (TLS-RPT);
- el registro **TLSA** `_25._tcp.<servidor de correo>` para cada servidor. PHP no
  sabe pedir este tipo, así que la pregunta se escribe a mano y se envía por UDP al
  puerto 53, o por TCP si la respuesta llega truncada, al primer `nameserver` de
  `/etc/resolv.conf`, preguntándole si validó DNSSEC.

Cuando `_mta-sts` anuncia una política, sigue una petición HTTPS:
`https://mta-sts.<dominio>/.well-known/mta-sts.txt`, con el certificado
comprobado, sin seguir redirecciones y leyendo 64 KiB como mucho, como la RFC 8461
exige a cualquier remitente.

Todo son datos públicos sobre el dominio. Lo que el resolvedor y los servidores
DNS del dominio averiguan es que alguien, desde su dirección, fue a mirar.

### `--timestamp=<url>`

En `scan`, `judge` y `seal`. **No hay autoridad por defecto**: la opción no hace
nada sin una URL, porque quién da fe de sus fechas lo decide usted, en una
jurisdicción que usted elige.

Cada autoridad nombrada recibe un POST HTTP, `application/timestamp-query`: una
petición RFC 3161 construida por `openssl ts -query`, que contiene **el resumen
SHA-256 de los hallazgos**, un nonce aleatorio y la petición de que la autoridad
incluya su certificado. Nunca el informe, un nombre de archivo, ni nada que
permita remontarse desde el resumen. A una autoridad que ya dio un sello para este
mismo resumen no se le vuelve a pedir: la fecha más antigua es la que merece
conservarse.

### `--anchor`, y `anchor <archivo>`

En `scan`, `judge` y `seal`, `--anchor=opentimestamps` designa los cuatro
calendarios públicos que usa el cliente oficial:

- `https://a.pool.opentimestamps.org`
- `https://b.pool.opentimestamps.org`
- `https://a.pool.eternitywall.com`
- `https://ots.btc.catallaxy.com`

o las URL de calendarios que usted indique en su lugar. `sablier anchor <archivo>`
usa esos cuatro cuando no se nombra ninguno, y ancla el resumen SHA-256 de ese
archivo.

Cada calendario recibe un POST HTTP a `/digest` de **32 bytes: el SHA-256 del
resumen seguido de 16 bytes aleatorios**. El resumen en sí se imprime en un informe
que puede ser público; enviado tal cual, permitiría a los registros de un
calendario vincular ese informe con la dirección que lo envió. La petición lleva
`User-Agent: sablier/<versión>`.

Cuando ya hay junto al informe una prueba del mismo resumen, no se envía nada
nuevo: la prueba se completa, como en la sección siguiente.

### `verify` y `anchor`, sobre una prueba

Una prueba aún pendiente nombra los calendarios que la guardan. `verify` (cuando
hay un `.ots` junto a la firma), `anchor <prueba.ots>`, y una nueva pasada de
`--anchor` sobre una prueba existente les piden el resto: un GET HTTP de
`/timestamp/<compromiso>`, donde el compromiso es el valor entregado a ese
calendario al enviarla, con más hashes encima. No le cuenta al calendario nada que
no tuviera ya.

La dirección sale de un archivo que puede venir de cualquier parte, así que solo se
sigue por https, hacia un host bajo `calendar.opentimestamps.org`,
`calendar.eternitywall.com` o `calendar.catallaxy.com`, o hacia un calendario
nombrado en la línea de comandos (`--calendar-url=` para `verify` y `anchor`).
Cualquier otra dirección se señala y no se contacta.

Una prueba que llegó a un bloque se comprueba contra la cabecera de ese bloque. La
cabecera se obtiene, **para cada altura de bloque de la prueba**, de dos
exploradores gestionados por empresas distintas:

- `https://blockstream.info/api`: `/block-height/<altura>`, y luego
  `/block/<hash>/header`;
- `https://mempool.space/api`: las mismas dos peticiones;
- y, solo cuando los dos discrepan, `/blocks/tip/height` al primero, para
  distinguir un bloque reciente de una contradicción.

Las peticiones llevan `User-Agent: sablier`. Lo que revelan es una altura de
bloque, que es pública; lo único que se averigua es que alguien tiene una prueba
anclada ahí. Una cabecera dada a mano con `--block-header=` se compara igualmente
con los exploradores cuando la red está permitida.

Con `SABLIER_BITCOIN_RPC` apuntando a un nodo propio
(`http://usuario:contraseña@host:8332`), no se pregunta a los exploradores: el nodo
recibe `getblockhash` y `getblockheader`, con las credenciales en una cabecera
`Authorization`. Con `--airgap` no se pregunta a ninguno, y solo se usan las
cabeceras dadas a mano.

### `advisories`

`sablier advisories <ruta>` es el único comando que arranca un contenedor, y el
único que envía algo sobre las dependencias de su proyecto. Ejecuta, con `docker`:

```
aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
```

o la imagen que nombre `SABLIER_TRIVY_IMAGE`, con su proyecto montado en solo
lectura y `~/.cache/trivy` como caché. Después:

- **la imagen se descarga** de Docker Hub, solo la primera vez;
- **Trivy descarga su base de vulnerabilidades** de
  `mirror.gcr.io/aquasec/trivy-db`, o de `ghcr.io/aquasecurity/trivy-db` si el
  primero no responde, y de nuevo cuando la copia en caché está caducada; un
  proyecto que contiene archivos `.jar` recibe además la base de Java, de
  `mirror.gcr.io/aquasec/trivy-java-db` o `ghcr.io/aquasecurity/trivy-java-db`;
- **para un proyecto Maven**, Trivy busca los `pom.xml` de las dependencias y de
  los padres en Maven Central (`repo.maven.apache.org`) para resolver el árbol, lo
  que envía sus coordenadas. Los demás ecosistemas se cotejan con la base
  descargada, dentro del contenedor;
- **nada a `check.trivy.dev`**: por sí solo, Trivy le pide sus avisos de versión y
  Aqua recoge por esa vía datos de uso anónimos (un identificador, el sistema
  operativo, la arquitectura, el comando y sus opciones). Sablier lo lanza con
  `--skip-version-check` y `--disable-telemetry`: no ocurre ninguna de las dos
  cosas.

Sablier no pasa `--offline-scan`: detendría las peticiones a Maven, a costa de no
resolver el árbol de un proyecto Maven. Un sitio que no quiera ninguna petición
puede apuntar `SABLIER_TRIVY_IMAGE` a un
espejo propio, o recoger el archivo en una máquina que tenga salida y traerlo:
`scan --advisories=<archivo>` lo lee y no envía nada.

### `serve`

El servidor de la entrevista escucha en `127.0.0.1:8765` por defecto y no llama a
nadie. Pide al escritorio que abra la dirección local en su navegador, y las
páginas que sirve no cargan nada de fuera. `--host`, `--expose` y `--public`
amplían quién puede alcanzarlo, con un token en la dirección; cada nuevo análisis
que lanza se hace con `--no-probe`.

## Cortarlo todo

- `--airgap`, o `SABLIER_AIRGAP=1` para todo un sitio, rechaza `probe`,
  `advisories`, `--timestamp`, `--anchor` y `anchor <archivo>`; omite los hosts
  declarados de un análisis y lo dice en los puntos ciegos; y deja que `verify` y
  `anchor` comprueben una prueba solo con los archivos. [airgap.md](airgap.md)
  tiene los mensajes y los comandos para comprobarlo.
- `--no-probe` omite los hosts declarados durante un análisis.
- `SABLIER_BITCOIN_RPC` sustituye los exploradores por su nodo, y
  `--block-header=` por una cabecera que usted mismo copió.

Los informes llevan enlaces a las referencias que citan y al gestor de incidencias.
Un navegador no los sigue para mostrar la página; un lector que pulsa uno sale.

## Comprobar esta página

La batería de pruebas falla el día en que un archivo fuera de la sonda abre un
socket:

```sh
grep -rlE "stream_socket_client|fsockopen|socket_create|curl_init" src/ bin/sablier
```

Ese grep no ve una petición HTTP cuya URL es una variable, así que los dos sitios
que las hacen se nombran aquí: `src/Timestamp.php` y `src/Ots/Http.php`, ambos
detrás de las opciones de arriba. El único contenedor se arranca en `bin/sablier`,
desde `advisories`, a través de `src/Docker.php`. Donde el núcleo lo permite, la
batería ejecuta además un análisis completo con la pila de red retirada
(`unshare -rn`) y compara el informe.

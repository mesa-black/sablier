# Firmar un informe, y fecharlo

*← volver al [README](../README.es.md)*

## Firmar un informe, con la firma que le decimos que adopte

```bash
sablier keygen                                   # dos claves, Ed25519 y ML-DSA-65
sablier scan /ruta --sign=sablier.key --out=informe.html
sablier verify informe.html.sig --declare=sablier.json
```

Durante tres versiones esta herramienta dijo a la gente que migrara sus firmas antes de
2030 y firmó sus propios informes solo con Ed25519 — y lo decía, en sus propios
hallazgos. La razón no era pereza: **PHP no sabe hacerlo.** libsodium no expone ninguna
firma post-cuántica, y ext-openssl lee una clave ML-DSA pero se niega a firmar con ella,
porque su interfaz toma un resumen y ML-DSA es un esquema puro, sin nada que pre-hashear.
`openssl_sign` responde `invalid digest`.

El **binario** openssl sí puede, desde la 3.5, y es el que la sonda ya toma prestado.
Así que un informe lleva ahora dos firmas: Ed25519, verificable en cualquier sitio donde
corra PHP, y ML-DSA-65 además. Tres reglas lo mantienen honesto:

- **además, nunca en lugar de** — sustituir una por otra haría los informes
  inverificables para quien tenga la biblioteca más antigua, que es casi todo el mundo.
  Es también lo que pide la ANSSI y lo que esta herramienta cita: la hibridación;
- **prestado, nunca implementado** — una firma basada en retículos escrita a mano, en
  una herramienta cuyo crédito entero descansa en no inventar criptografía, sería lo
  peor que podría entregar;
- **dicho en voz alta cuando falta** — en un OpenSSL más antiguo el informe indica que
  lleva una sola firma y por qué, y `verify` distingue *no coincide* de *no se ha podido
  comprobar aquí*. Confundir ambas convertiría una biblioteca ausente en una acusación
  de falsificación.

### Una clave que firma una vez

```bash
sablier scan /ruta --sign=ephemeral --out=informe.html
#   Clave creada para este informe, usada una vez, destruida. Huella de ambas claves:
#       7D52 D126 6B6B EA5D 58D4 1FE8 48D4 AFD9
sablier verify informe.html.sig --fingerprint="7D52 D126 …"
```

`--sign=ephemeral` fabrica el par para este informe, firma y destruye las mitades
privadas antes de que el comando devuelva el control. Nada que guardar, nada que robar,
nada que rotar — y una clave que nunca podrá firmar un segundo documento, propiedad que
una clave de larga duración no tiene.

Lo que ata entonces el informe a una persona es la **huella**, no un archivo: una línea,
llevada por un canal que ya prueba quién habla. Una clave pública ML-DSA ocupa 2,7 kB y
nadie pega eso en un mensaje; dieciséis bytes de SHA-256 sobre ambas claves caben en una
frase, y el destinatario coteja el archivo con ellos. Las claves de host SSH se
autentican así desde hace treinta años.

**El informe y la huella no deben viajar por la misma vía.** Quien pueda alterar uno en
tránsito puede alterar la otra, y toda la garantía se derrumba. El informe por correo,
la huella por Threema o de viva voz — no ambos por correo.

El informe de auditoría imprime la huella en su sección de integridad, para que un
lector que tenga el documento meses después siga teniendo con qué comparar.

Para una clave de larga duración, ambas mitades están reconocidas por la declaración
versionada, `signing_public_key` y `signing_public_key_pq`. Una clave post-cuántica
afirmada solo por el archivo que firma no valdría nada para el único lector para el que
esta firma existe: el que ya sabe falsificar la otra mitad.

### Qué se firma realmente

**Una huella de los hallazgos, no el archivo.** Dos ejecuciones del mismo inventario
difieren byte a byte —una fecha de renderizado, una duración— mientras dicen exactamente
lo mismo; dos renderizados en dos idiomas dan la misma huella.

**Y la página, al lado.** Esa huella no puede cubrir la página que la muestra —un
archivo que imprime su propia firma tendría que contenerla antes de calcularla—, así que
hasta la 0.13.1 un informe publicado y editado a mano seguía verificándose. Ahora cada
página se firma además tal como es, una vez escrita: `report.html.page.sig` junto a
`report.html`, y lo mismo para el documento de auditoría, el documento post-brecha y los
PDF cuando se piden. Lo que se firma es el SHA-256 del archivo exacto —una huella que
cambia por completo en cuanto cambia un solo carácter—, con la misma clave y los mismos
dos esquemas, y la firma nombra la huella de los hallazgos que la página muestra. Al ser
un archivo aparte, no tiene por qué estar dentro de la página, y el problema de la
autorreferencia desaparece.

```bash
sablier verify report.html.sig --declare=sablier.json    # los hallazgos, luego la página
sablier verify audit.html.page.sig --declare=sablier.json # una página sola
```

`verify` sobre el `.sig` de un informe comprueba el `.page.sig` que tiene al lado cuando
existe, con las mismas claves, y da el tamaño de la página en bytes. Una página que ya
no corresponde falla, con la palabra *modificada* y el tamaño firmado frente al actual
(desde la 0.13.2 el tamaño va en lo firmado, `sablier-page/2`; los archivos de la
0.13.1, `sablier-page/1`, se siguen verificando); una firma de página hecha por otra clave, sobre otros hallazgos, o sin la
mitad post-cuántica que lleva la firma de los hallazgos, también falla. Un informe
anterior a la 0.13.1 no la tiene, y se le dice —una nota, no un fallo—. Lo que ninguna
firma impide: quien tiene la clave puede firmar otra página; para eso están la clave
declarada y las fechas atestiguadas más abajo. A diferencia de la firma de los
hallazgos, una firma de página no se conserva de una ejecución a otra: una página lleva
la fecha de su renderizado, así que una página nueva recibe una firma nueva (solo se
conserva si el archivo es idéntico).

**Cada informe nombra al anterior.** Una segunda ejecución sobre la misma ruta de salida
lee la firma que va a reemplazar y registra esa huella dentro de lo que firma, sin
bandera que recordar — de modo que una carpeta de informes es un rastro de auditoría y
no un montón de archivos, y `sablier verify nuevo.sig --previous=antiguo.sig` dice si el
eslabón aguanta. Un informe que reclama un predecesor lo dice aunque el archivo anterior
no esté a mano: quien tiene un documento se entera de que existe otro.

Con una clave efímera cada eslabón está firmado por un par distinto, así que la cadena
es una sucesión de declaraciones autenticadas por separado que se citan entre sí, y no
una clave que responde por todas. El destinatario necesita cada huella, y el informe de
auditoría imprime la suya.

Aquí no hay blockchain y no la habrá. Una cadena propia es un nodo, es decir una
persona: no más digna de confianza que la firma que sustituiría. Una cadena pública
significa que la huella sale de la máquina, lo que rompe la promesa del pie de página
del propio informe. Cuando una fecha debe ser oponible a alguien que no confía en usted,
una autoridad de sellado de tiempo lo resuelve en una petición — que es la sección
siguiente.

### Una fecha atestiguada por otro

Todas las firmas anteriores prueban dos cosas y no una tercera: **qué clave firmó y qué
hallazgos firmó.** El campo `signed_at` está cubierto por la firma, así que no se puede
editar después — y se lee del reloj de la máquina que firmó, la suya. Antedatar un
informe no cuesta nada, y el encadenamiento no ayuda: una sola clave sostiene todos los
eslabones, así que la cadena entera puede reconstruirse en orden y se comprobará
perfectamente. Estos sellos responden a *quién* y a *qué*. Nada en ellos responde a
*cuándo*.

```bash
sablier scan . --sign=sablier.key --timestamp=https://tsa.ejemplo.org/tsr
```

Una autoridad de sellado de tiempo recibe la huella, nunca el documento, y devuelve un
token firmado que dice que esa huella le fue presentada en ese instante. No tiene
ningún interés en sus conclusiones, y ahí está todo el interés.

**Lo que se atestigua es la huella** — no la firma, no el archivo. Está impresa en el
informe, así que la atestiguación se comprueba sin referencia alguna a esta herramienta:

```bash
openssl ts -verify -digest <la huella impresa en el informe> \
  -in report.html.tsr -CAfile <la raíz de la autoridad>
```

Por eso también el token es un archivo aparte, en DER puro junto al `.sig`: es
exactamente lo que lee el comando `openssl ts` de serie. Y sobrevive a una clave
efímera — la clave se destruye, la fecha atestiguada no.

**No hay autoridad por omisión.** Quién atestigua sus fechas es una decisión, como el
régimen y las duraciones, y un valor por omisión la tomaría por usted en una
jurisdicción que no eligió. La opción toma una URL o no hace nada.

`sablier verify` recoge el token por su cuenta cuando está depositado junto a la firma,
e informa de cuatro estados en lugar de dos, porque confundirlos sería mentir:

| | sentido |
|---|---|
| fecha atestiguada, comprobada | la firma de la autoridad aguanta, hasta una raíz de confianza de esta máquina |
| fecha atestiguada, cadena no comprobada | la huella corresponde a este informe; no se pudo construir ninguna cadena hasta una raíz de confianza — autoridad autofirmada o intermedio ausente, no una falsificación. Pase `--timestamp-ca=<archivo>` |
| inválido | el token atestigua otra huella, o fue manipulado. Esto hace fallar el comando |
| no comprobable aquí | sin openssl, o sin almacén de certificados contra el que comprobar |

La huella se compara **antes** de cualquier cuestión de confianza, y ese orden es el
punto: `openssl ts -verify` se detiene ante una cadena que no sabe construir, así que
sin esa comparación «no logro establecer la cadena» y «este token habla de otro
documento» volvían como la misma respuesta.

**El límite, impreso en el informe en vez de dejarse para descubrir.** Una autoridad de
sellado de tiempo firma con RSA o ECDSA, que el propio catálogo de esta herramienta
clasifica como vulnerables al cuántico. Un token es prueba para un litigio en los
próximos años, no para 2040; conservar una fecha más allá significa volver a
atestiguarla mientras el esquema aguante. Una herramienta que dedica cuarenta páginas a
decir que las firmas caducan no se concede una excepción para aquella de la que depende.

### Una fecha que no hace falta creer a nadie

Un token responde a *cuándo* con la palabra de alguien, firmada con un esquema que
caduca. Una prueba OpenTimestamps responde con aritmética:

```bash
sablier scan . --sign=sablier.key --anchor=opentimestamps
```

La huella que los tokens atestiguan se ancla en la cadena Bitcoin, y
`report.html.ots` se escribe junto a la firma: una serie de operaciones SHA-256 que
lleva de la huella a la raíz de Merkle de un bloque. Verificarla es recalcular esos
hashes y comparar el resultado con treinta y dos bytes de una cabecera de bloque que
miles de máquinas independientes conservan. Ni firma, ni certificado, ni autoridad —
y el cliente oficial lee el archivo:

```bash
pip install opentimestamps-client
ots verify -d <la huella impresa en el informe> report.html.ots
```

**Aquí hay un valor por defecto**, cuando `--timestamp` no lo tiene, y la diferencia
es la razón. Una autoridad RFC 3161 *es* la prueba: elegirla es elegir a quién creer.
Un calendario OpenTimestamps no lo es: agrega huellas y paga una transacción
Bitcoin, y la prueba que devuelve se verifica sin él, contra la cadena. Un calendario
no puede falsear una fecha — un camino que no lleva a un bloque real no se verifica —
y en el peor caso no consigue anclar. `opentimestamps` designa pues los calendarios
que usa el cliente oficial (mantenidos por tres operadores distintos), y también
valen URL explícitas, repetibles o separadas por comas:

```bash
sablier scan . --sign=sablier.key --anchor=opentimestamps,https://calendar.example.org
```

Lo que recibe un calendario no es la huella sino el hash de la huella seguida de
dieciséis bytes aleatorios, como hace el cliente oficial: la huella está impresa en un
informe que puede ser público, y enviada tal cual permitiría a los registros de un
calendario relacionar ese informe con la dirección que lo envió. El valor aleatorio
está en la prueba.

**No es inmediato.** Un calendario mete sus huellas en una transacción cada pocas
horas; mientras esa transacción no esté en un bloque, la prueba está *pendiente* y
solo dice qué calendarios consultar. `sablier verify` los consulta, y cuando el
bloque existe completa la prueba y reescribe el `.ots` — la única escritura que hace
ese comando, y solo cuando el archivo ganó una atestación Bitcoin. Una prueba sola,
sin la firma, se completa y se verifica igual:

```bash
sablier anchor report.html.ots
```

Las reglas son las de los tokens: rechazado con `--airgap`, ruidoso en stderr y no
fatal cuando ningún calendario responde (no se escribe ningún `.ots`, así que el
informe no afirma nada), y **se conserva el anclaje más antiguo**: una prueba que ya
cubre esta huella se completa en su sitio, nunca se sustituye por una más reciente.

**De dónde sale la cabecera de bloque, y por qué no se cree.** Verificar una
atestación Bitcoin requiere la cabecera del bloque que nombra. Por orden de
preferencia: un nodo Bitcoin Core propio, cuando `SABLIER_BITCOIN_RPC` nombra uno
(`http://user:password@host:8332`); si no, dos exploradores mantenidos por empresas
distintas, blockstream.info y mempool.space, que deben devolver los mismos 80 bytes
— un desacuerdo hace fallar la verificación ruidosamente; en un sitio cerrado, la
cabecera copiada a mano, `--block-header=<160 caracteres hexadecimales>`.

Ninguno se cree. No creemos al explorador, comprobamos lo que da:

- la raíz de Merkle de la cabecera debe ser el compromiso que calcula la prueba;
- el doble SHA-256 de la cabecera debe ser menor o igual que el objetivo que declara
  su propio campo `nBits` — cualquiera puede escribir una cabecera, solo la minería
  produce una cuyo hash sea tan pequeño;
- y ese objetivo debe ser menor o igual que un umbral tomado de bloques reales de la
  cadena principal, uno por año desde 2015, el último del 14/11/2026 — una cabecera
  puede declarar un objetivo trivial y alcanzarlo en un segundo, y esto es lo que la
  rechaza. El umbral es el más estricto entre la época de la altura y la época de la
  hora que lleva la cabecera, y una hora que su altura no permite se rechaza de
  entrada: ambas las escribe el falsificador, ninguna elige sola la dificultad.

Una fuente que mintiera tendría pues que minar un bloque con una dificultad cercana a
la de su época; para toda prueba que hace esta herramienta, la de noviembre de 2026.
Lo que la comprobación del trabajo no establece es que el bloque esté en la cadena que
todo el mundo sigue: el acuerdo de dos exploradores, o su propio nodo, cubre esa
mitad. Y el umbral es la dificultad de una época: una prueba que reivindica una altura
muy antigua solo cuesta de falsificar lo que costaba minar un bloque ese año.

**Los límites.** Prueba *cuándo* — a más tardar ese bloque — y nada sobre *quién*:
eso es tarea de la firma. Frente a un ordenador cuántico, la prueba misma solo
contiene hashes (SHA-256, a veces RIPEMD-160): el algoritmo de Grover reduce su margen
a la mitad sin romperlos, de modo que, a diferencia de los tokens, no caduca con RSA.
Que la cadena Bitcoin conserve su consenso durante esa transición — su minería, sus
firmas — queda fuera de lo que la prueba puede decir.

### Firmar la entrada, no solo la salida

Un informe se firma, se verifica, se encadena — y las duraciones sobre las que se
apoya cada uno de sus veredictos eran una cadena de texto que cualquiera podía
escribir en `declared_by`. El único artefacto aquí que compromete a personas era
el único que nadie firmaba.

```bash
sablier endorse sablier.json         # clave efímera, destruida antes de volver
sablier verify sablier.json.sig --declare=sablier.json
```

Lo que se firma son las **decisiones y no los bytes**: el régimen, las duraciones,
las rutas, los trust anchors, las notas y los autores, con dominios y rutas
ordenados. Reformatear el archivo, reordenar sus claves, recomponer una nota — el
respaldo se mantiene. Corregir una duración, añadir una ruta, cambiar de régimen —
se rompe, que es lo que espera quien respaldó ese archivo.

El informe de auditoría imprime entonces una de tres cosas, en la misma sección
que reproduce las duraciones: respaldada en tal fecha, con la huella de las
claves; **sin firmar**, con el comando que lo arregla; o — el caso interesante —
una firma que ya no concuerda, es decir que el archivo sobre el que se apoya este
informe no es el que alguien refrendó.

La clave es efímera por omisión, como la de los informes. Una declaración
respaldada al final de una entrevista, ante la persona que la declaró, es
exactamente el caso para el que se inventó esa clave: nada que almacenar, nada que
rotar, y la huella viaja por el canal que ya prueba quién es.

Una declaración que nombra sus claves (`signing_public_key`, y
`signing_public_key_pq` para la mitad post-cuántica) queda sujeta a ellas desde
la 0.20: `endorse` rechaza cualquier otra clave, y `verify` comprueba el respaldo
con esas claves en lugar de con la escrita en el `.sig`. Antes, cualquiera podía
cambiar una decisión, firmar el archivo con su propia clave y leer «válida».
Donde se nombra una clave post-cuántica, la mitad ML-DSA ya no puede retirarse.
Y como quien puede cambiar la declaración puede cambiar también las claves que
contiene, la comprobación que resiste a eso es la huella, transmitida por otro
canal:

```bash
sablier verify sablier.json.sig --declare=sablier.json --fingerprint="7D52 D126 …"
```

### Publicar la declaración de un sitio

`sablier.json` es lo que guarda un repositorio. Lo que un sitio publica sobre sí
mismo sigue el formato del Internet-Draft
[draft-nadaud-crypto-declaration](https://datatracker.ietf.org/doc/draft-nadaud-crypto-declaration/):
las mismas decisiones para un host, en `/.well-known/crypto-declaration.json`,
firmadas por completo en forma canónica JCS (RFC 8785) por las dos mitades de
las claves declaradas, ambas exigidas, y vinculadas al dominio por un registro TXT.

```bash
sablier publish-declaration sablier.json --host=example.com --sign=sablier.key --out=public/.well-known
sablier check-declaration example.com
```

`publish-declaration` muestra el registro TXT que hay que añadir en
`_crypto-declaration.example.com`. `check-declaration` descarga los dos
archivos, comprueba las dos firmas y lee ese registro: **válida** cuando un
resolutor que valida DNSSEC lo respalda (con `dig`, que informa del indicador
AD), **válida, no vinculada** cuando nada validado vincula las claves al
dominio, **no verificada** cuando esta máquina no sabe comprobar ML-DSA-65
—nunca se declara válida— e **inválida** en otro caso.

### Sellar datos, no solo un informe

Un informe habla de un proyecto. Lo que un proyecto *publica* — un mes de
mediciones, una carpeta de pruebas, los archivos detrás de un gráfico — es aquello
cuya fecha pregunta un lector, y ninguna de las firmas anteriores lo cubría.

```bash
sablier seal releves/4 --sign=sablier.key \
  --timestamp=http://timestamp.digicert.com --anchor=opentimestamps
sablier verify releves/4/seal.sig --declare=sablier.json --json=resultado.json
```

`seal.sig` lista cada archivo del directorio, recursivamente, con su tamaño y su
SHA-256, y firma una huella de esa lista con la misma clave y los mismos dos
esquemas que un informe. Los tokens y la prueba van al lado, con los nombres de
los de un informe: `seal.tsr`, `seal.2.tsr`, `seal.ots`.

- **La lista es para el lector, no una fuente de confianza.** Se recalcula en la
  huella que cubre la firma: una lista retocada a mano falla como tal, antes de
  comparar ningún archivo. La huella empieza por su propia etiqueta,
  `sablier-files/1`, así que un sello no puede hacerse pasar por una firma de
  hallazgos.
- **Cada diferencia se nombra según su tipo**: un archivo modificado (con el
  tamaño sellado y el actual), un archivo desaparecido, un archivo añadido. La
  firma se juzga aparte, así que «el sello es auténtico y un archivo cambió
  desde entonces» es una frase que `verify` sabe decir.
- **La primera fecha se queda.** Volver a sellar un directorio sin cambios con la
  misma clave conserva el sello, sus tokens y su prueba. Un directorio modificado
  se sella de nuevo; el nuevo sello nombra la huella del anterior, y los tokens y
  la prueba de los archivos antiguos se eliminan, porque junto al nuevo sello se
  leerían como una falsificación. El historial de lo que versiona el directorio
  los conserva.
- **Un enlace simbólico se rechaza**: aquello a lo que apunta no está en el
  directorio, y puede cambiar sin que cambie un byte del directorio.

`--json=ARCHIVO` escribe lo que necesita un programa, sea cual sea el resultado:
cuándo se verificó, la firma y sus dos mitades, la fecha y la autoridad de cada
token, cada bloque, y los archivos que difieren. Es lo que permite a un panel
mostrar *sellado el* y *verificado el* sin analizar frases que cambian con el
idioma — y vale también para una firma de hallazgos.

Verificar solo requiere las claves públicas. La máquina que sella guarda las
privadas; la que muestra el resultado nunca las necesita.

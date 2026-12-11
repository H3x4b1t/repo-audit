# repo-audit

Skill para Claude que audita un repositorio (skill, plugin, servidor MCP...) **antes de instalarlo**:
lo descarga en modo solo lectura, lo analiza de forma estática y entrega un informe con veredicto.

> **¿Has analizado esta skill con ella misma y te ha salido "ALTO RIESGO"?** Es normal y está explicado,
> hallazgo a hallazgo, en la sección [Si la analizas con ella misma](#si-la-analizas-con-ella-misma-por-qué-sale-alto-riesgo-y-por-qué-es-normal).
> No hace falta saber programar para entenderla ni para comprobarla.

## Qué contiene

- `SKILL.md`: el flujo que sigue Claude (elegir nivel, clonar, ejecutar el script, revisar los hallazgos,
  entregar el informe y resolver las dudas de la persona sobre él).
- `references/explicaciones.md`: guía para explicar cada hallazgo en lenguaje llano (qué es, riesgo real,
  falso positivo típico, qué comprobar). Claude la lee solo cuando hay preguntas sobre el informe.
- `scripts/audit_repo.py`: el analizador. Un solo fichero, solo librería estándar de Python, sin dependencias.
- `SHA256SUMS`: la "huella" de cada fichero, para comprobar que no los ha modificado nadie (ver más abajo).

## Qué hace y qué no hace el script

- Solo **lee** ficheros del repo. No ejecuta, importa ni instala nada de él (el código Python se analiza como
  texto con `ast.parse`).
- No hace conexiones de red ni importa ningún módulo de red. Descargar el repo (`git clone`) es un paso aparte
  que hace Claude.
- Solo escribe los ficheros que le indiques con `--out` y `--json`.
- Llama a `git` únicamente en modo lectura: `rev-parse HEAD` para anotar el commit en todos los niveles, y en el
  nivel `amplio` también `log` y `remote get-url` para el historial. Lo hace con opciones que ignoran la
  configuración del repo analizado (sin `fsmonitor`, sin hooks, sin pager). Es el único uso de `subprocess`.
- **Protege el informe.** Lo que cita del repo analizado no es de fiar: puede traer claves reales, saltos de línea
  que imiten un encabezado, caracteres de control o de escritura invertida, HTML o enlaces. Antes de escribirlo,
  el script oculta los valores que parecen claves o contraseñas (`[REDACTADO]`: tokens de GitHub, AWS, Slack,
  Stripe, claves privadas, contraseñas dentro de URLs, `password="..."`, etc.) y neutraliza el resto del texto.
  **Límite:** la ocultación es por patrones; un secreto con un formato raro puede no reconocerse. No pegues un
  informe en un sitio público sin leerlo antes.
- **Firma el informe con su versión.** La cabecera indica la versión del script y su huella sha256, para saber con
  qué herramienta se hizo. Un script manipulado podría mostrar una huella falsa: si importa, calcula tú la huella
  del fichero con `sha256sum`.
- **Lee las URL como un navegador.** En `https://github.com@evil.example/` el servidor real es `evil.example`;
  lo de antes de la arroba es usuario y contraseña. Así se listan los hosts, y se avisa de URLs engañosas, de
  contraseñas escritas dentro de una URL, de direcciones de metadatos de nube (`169.254.169.254`, de donde se
  sacan las credenciales de una máquina en la nube), de IPs disfrazadas (`2130706433`, `0x7f000001`) y de dominios
  con caracteres no ASCII que imitan a otro.
- No sigue enlaces simbólicos, no abre ficheros que no sean normales (FIFOs, dispositivos) y se salta
  ficheros de más de 2 MB y carpetas `node_modules`/`.venv` (los marca como "no analizado").

Se puede comprobar leyéndolo (~1400 líneas) o, más rápido, mirando qué importa:

```bash
grep -nE "^\s*(import|from)\s" scripts/audit_repo.py     # qué librerías usa
grep -n "subprocess\." scripts/audit_repo.py             # los usos reales son solo las dos llamadas a git
```

Ojo: buscar palabras como `urllib` o `socket` con grep SÍ devuelve coincidencias, pero son las listas de lo que el
script detecta en otros repos (datos), no llamadas. Lo que cuenta son los `import`.

## Si la analizas con ella misma: por qué sale "ALTO RIESGO" y por qué es normal

**En una frase:** el detector encuentra, dentro de su propio código, los textos de lo que busca, y salta. Tener
un texto escrito no es hacer lo que dice.

### Qué verás

Un veredicto **ALTO RIESGO** con unos diez hallazgos "altos", casi todos en `scripts/audit_repo.py`, y un par en
este README y en `SKILL.md`.

(También verás unos pocos "medios" en la documentación: el ejemplo `https://github.com@evil.example/` que explica
la regla de URL engañosa es, para el detector, una URL engañosa. Es un ejemplo escrito, no una conexión.)

### Por qué pasa (una analogía)

Imagina que en un colegio hay una lista de palabras prohibidas y un vigilante que avisa cuando alguien las dice.
Si el vigilante lee en voz alta su propia lista, la lista entera suena a "palabras prohibidas". Pero la lista no
insulta a nadie: está ahí para reconocer insultos.

Con `audit_repo.py` ocurre igual. Para reconocer cosas peligrosas en otros repos, tiene que llevar escritos
ejemplos de ellas: direcciones de webs que usa el malware para recibir datos robados, el truco de descargar y
ejecutar un programa de golpe, nombres de ficheros donde se guardan claves... Al analizarse a sí mismo, los
encuentra y avisa. Es como un antivirus que escanea su propia base de firmas de virus: está llena de firmas de
virus y no por eso es un virus.

### Qué es cada hallazgo, en lenguaje llano

| Lo que dice el informe | Qué significa de verdad | ¿Lo hace el script? |
|---|---|---|
| Servicio típico de exfiltración (`exfil_host`, 3 veces) | Una lista de webs (por ejemplo `webhook.site` o `pastebin.com`) que se usan para recibir datos robados. La lista está para vigilar esas direcciones en otros repos | **No.** No se conecta a ninguna |
| Descarga un script remoto y lo ejecuta (`pipe_to_shell`) | El ejemplo del truco "descargar y ejecutar de golpe" (`curl ... \| sh`), escrito dentro de la descripción de una regla | **No.** No descarga ni ejecuta nada |
| Patrón de PowerShell (`ps_download_exec`, 2 veces) | Ejemplos de órdenes de Windows que se usan para bajar y lanzar programas escondidos | **No** |
| Patrón de shell inversa (`reverse_shell`) | Ejemplos de la técnica con la que un atacante toma el control remoto de un equipo | **No** |
| Credenciales y red (`cred_net`) | El script contiene nombres de ficheros de claves (en su lista) y direcciones de ejemplo, y además lanza `git` con una orden construida con variables, y el detector no puede saber qué programa es. Es el único de los altos que no es solo "texto de una lista" | **No manda datos a ningún sitio.** Lo que lanza es `git`, solo para leer el commit |
| `bypassPermissions` en el README y `SKILL.md` | Estos documentos citan ese ajuste como ejemplo de lo que la skill detecta | **No** es una instrucción, es una cita |

Si analizas la skill con una versión anterior, puede salir además un hallazgo de "accede a la red y ejecuta código"
(`net_exec`). Era un falso positivo del mismo tipo y ya no sale: ahora exige una llamada real, no solo un texto.

### Cómo comprobarlo tú, sin saber programar

1. **Pregúntaselo a Claude.** Con la skill instalada, escribe: *"explícame los hallazgos altos de repo-audit en
   su propio informe"*. Tiene una guía para contártelo y puede enseñarte en el código cada línea concreta.
2. **Mira qué librerías usa.** Ejecuta el primer comando de la sección anterior. Verás una lista corta de
   `import`: `argparse`, `ast`, `bisect`, `datetime`, `hashlib`, `json`, `os`, `re`, `shutil`, `stat`, `subprocess`, `sys` y
   `collections`. Son herramientas para leer ficheros, trabajar con texto y fechas, calcular la huella de sí misma (`hashlib`) y lanzar `git`. **Ninguna
   sirve para conectarse a internet** (las de red se llaman cosas como `requests`, `urllib` o `socket`, y no
   están). Si alguien modificara la skill para que enviara datos, tendría que importar algo así y aparecería ahí.
3. **Comprueba que nadie ha tocado los ficheros** con la huella de cada uno (siguiente sección).

### Por qué no se excluye a sí misma

Sería fácil hacer que la herramienta dijera "a mí no me analices". No se hace a propósito: un atajo así es justo
el que usaría un atacante para esconder algo en una "herramienta de seguridad". Es preferible un aviso claro
que una excepción, y por eso este apartado existe.

### Lo que no debes concluir

Que un "ALTO RIESGO" en **otros** repos sea ruido. Aquí está explicado uno por uno porque se ha mirado uno por
uno. En otro repo hay que mirar cada hallazgo; para eso está el informe, y puedes pedir a Claude que te lo explique.

## Comprobar que los ficheros de la skill no han sido modificados

`SHA256SUMS` contiene la "huella" (hash SHA-256) de cada fichero: una cadena de letras y números que cambia por
completo si se altera una sola coma del fichero. Para comprobarla, desde la carpeta de la skill:

```bash
sha256sum -c SHA256SUMS            # Linux
shasum -a 256 -c SHA256SUMS        # macOS
```

Debe decir `OK` en cada línea. En Windows (PowerShell), para un fichero concreto:
`Get-FileHash scripts\audit_repo.py -Algorithm SHA256` y compara el resultado con el de `SHA256SUMS`.

**Un límite importante:** el fichero `SHA256SUMS` viaja dentro del mismo repo. Si alguien tuviera acceso para
cambiar los ficheros, podría cambiar también las huellas, y entonces la comprobación no detectaría nada. La
protección real consiste en comparar con una huella publicada **en otro sitio**: las notas de cada versión
(release) en la página del repositorio, o un mensaje del autor. Si la huella de las notas coincide con la de tus
ficheros, tienes lo mismo que revisó el autor. Fíjate también en que descargues siempre una versión concreta y
no "lo último" de la rama principal.

## Uso manual

```bash
git clone --depth 1 https://github.com/<dueño>/<repo> /ruta/nueva/repo
python3 -I scripts/audit_repo.py /ruta/nueva/repo --level estandar --out informe.md
```

Niveles: `basico`, `estandar` (por defecto), `amplio`. Códigos de salida: 0 sin hallazgos preocupantes,
1 revisar, 2 alto riesgo, 3 error. Ejecútalo desde fuera del repo analizado y con `-I`.

## Instalación

- **Claude Code:** copia la carpeta `repo-audit` a `~/.claude/skills/` (global) o a `.claude/skills/` de un proyecto.
- **Claude.ai / app de escritorio:** si la *release* incluye un fichero `.skill`, impórtalo desde los ajustes de skills
  (si tu plan lo permite). Quien use Claude Code puede instalarla como plugin (ver el README de la raíz del repositorio).

La skill necesita un entorno con shell, `python3` y `git`. Sin ellos, Claude no puede ejecutar el script.

## Avisos importantes

- **Si analizas esta skill con ella misma, saldrá "ALTO RIESGO".** Es esperable y no es un fallo: lo explica
  la sección [Si la analizas con ella misma](#si-la-analizas-con-ella-misma-por-qué-sale-alto-riesgo-y-por-qué-es-normal).
- **Un veredicto limpio no significa "seguro".** Es análisis estático por patrones: no cubre el comportamiento
  en ejecución, el código de paquetes externos que el repo descargue al usarse (npx, uvx, pip), commits
  posteriores al analizado ni código bien ofuscado. Por eso la skill pide a Claude revisar a mano los hallazgos
  y los ficheros clave.
- **Los falsos positivos existen.** Por ejemplo, un test que borra una carpeta temporal. Las advertencias en
  negativo ("nunca uses Always allow") se rebajan a severidad baja, pero se listan.

## Qué se ha probado

- Contra un repo real (`Jakeschincariol/day-trader-skill`, commit `3d0f4ef`): 0 hallazgos altos y un único
  punto a revisar, el servidor MCP externo `uvx alpaca-mcp-server` sin versión fijada.
- Contra un repo de pruebas inerte con patrones de ataque (hook que descarga y ejecuta, ajuste que desactiva los
  permisos, `eval` de base64, webhook, prompt injection, caracteres invisibles, binario ELF): "ALTO RIESGO" en
  los tres niveles.
- Casos límite: un "canario" que crearía un fichero si algo se ejecutara o importara (incluido un `json.py`
  plantado y un `setup.py`): no se creó. Enlace simbólico hacia fuera, FIFO, Python con sintaxis rota,
  fichero de 3 MB y `node_modules`: gestionados sin colgarse.
- Comparación antes/después de la última mejora (que `net_exec` exija una llamada real en Python) sobre el repo
  real, el repo de pruebas y los casos límite, en los tres niveles: mismos hallazgos y mismo veredicto. Además
  trece ficheros de prueba (eval + red, compile + red, claves + `requests`, claves + `curl` lanzado con
  `subprocess`, orden construida con variables, entorno completo, importación dinámica, sintaxis rota, ataque
  repartido en dos ficheros, solo texto...): todos los patrones reales siguen saltando; el único hallazgo que
  desaparece es `net_exec` en un fichero donde "ejecuta" era solo un texto, y ese texto sigue apuntándose por
  separado como hallazgo alto.
- Comparación antes/después de la v3 (informe protegido y lectura de URL) contra la v2: sobre el repo real, el repo
  de pruebas y los casos límite, mismos hallazgos y veredicto. Con un repo de pruebas de URLs y otro con claves
  falsas: ninguna clave aparece en el informe ni en el JSON (tampoco una enterrada más allá de los 160 caracteres
  que se citan), ningún texto del repo crea encabezados, escapes de terminal ni caracteres de escritura invertida,
  y las URL engañosas, de metadatos de nube, disfrazadas y con dominio no ASCII se detectan. En el repo de NVIDIA
  (`SkillEvaluator`) los hallazgos altos suben de 160 a 164: son cuatro ejemplos de URL engañosa que sus propios
  tests y documentación usan para probar justo esa detección. El "canario" no se creó.
- No se han hecho pruebas formales con muchos repos distintos. Si tiene falsos positivos o se le escapa
  algo, ajusta las reglas en la tabla `RULES` del script.

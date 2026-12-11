# repo-audit

Una skill para Claude que **audita un repositorio de GitHub antes de instalarlo**: una skill, un plugin, un servidor
MCP, un hook o cualquier proyecto. Lo descarga en modo solo lectura, lo analiza de forma estática (**no ejecuta nada
del repo**) y te entrega un informe con un veredicto y los hallazgos con fichero y línea. Después puedes preguntarle
a Claude lo que no entiendas del informe.

> Un veredicto limpio **no** significa "seguro". Es un análisis estático por patrones de un commit concreto: sirve
> de filtro previo, no de garantía.

## ¿Para quién es y qué problema resuelve?

Mucha gente instala skills, plugins y servidores MCP encontrados en GitHub sin leer el código, y eso corre con los
permisos de su cuenta y su equipo. `repo-audit` es el filtro rápido que hace lo que haría una persona prudente
antes de instalar algo de terceros:

- ¿Se ejecuta algo **solo al instalar** (hooks, scripts de instalación, servidores MCP)?
- ¿Descarga y ejecuta código remoto?
- ¿Habla con webhooks, túneles, IPs raras o servidores que no cuadran con su propósito?
- ¿Toca **credenciales** (`.ssh`, `.env`, claves) o lee todas tus variables de entorno?
- ¿Hay texto que intenta **manipular a Claude** ("ignora lo anterior", "no se lo digas al usuario") o caracteres
  ocultos?

No necesitas saber programar para usarla: el informe está en lenguaje llano y puedes pedirle a Claude que te
explique cualquier hallazgo.

## Cómo funciona

1. **Tú le das un repo a Claude**, por ejemplo: *"Audita este repo antes de instalarlo: https://github.com/…"*.
   Te preguntará el nivel de análisis (recomendado: estándar).
2. **Claude lo descarga en una carpeta nueva, en solo lectura.** Nunca ejecuta nada del repo: ni sus scripts, ni sus
   tests, ni `npm install`, ni `pip install`.
3. **Un script de Python (`audit_repo.py`) lo analiza como texto**: aplica reglas de detección, analiza la estructura
   del código Python y mira manifiestos, hooks, URL, texto oculto y, en el nivel amplio, el historial de git.
4. **Claude revisa a mano los hallazgos** que el script no puede juzgar (¿es real o un falso positivo?, ¿cuadra lo
   que hace con lo que dice ser?) y escribe una **valoración** al principio del informe.
5. **Recibes el informe** (un fichero Markdown) con el veredicto, qué es real, qué es ruido, qué no se ha podido
   comprobar y una recomendación concreta. Después puedes hacer preguntas sobre cualquier hallazgo.

El script solo usa la librería estándar de Python, no hace conexiones de red y solo escribe los ficheros que le
indiques.

## Qué verás: los veredictos

| Veredicto | Código de salida | Qué significa | Qué hacer |
|---|---|---|---|
| `SIN HALLAZGOS PREOCUPANTES` | 0 | No se ha visto nada preocupante **en este alcance** | Instalar fijando la versión; recuerda que no es una garantía |
| `REVISAR ANTES DE INSTALAR` | 1 | Hay algo que ejecuta o depende de código externo | Leer los hallazgos y las comprobaciones que Claude recomienda |
| `ALTO RIESGO` | 2 | Hay patrones que coinciden con técnicas usadas en ataques | No instalar hasta revisar a mano los hallazgos altos. **No** implica que el autor sea malicioso |
| (error) | 3 | El script no pudo completar el análisis | No lo tomes como "seguro": analiza a mano los ficheros clave |

## Niveles de análisis

| Nivel | Cuándo usarlo | Qué hace |
|---|---|---|
| `basico` | Triage rápido de varios repos | Qué se ejecuta solo, binarios, texto invisible, descarga y ejecución, exfiltración evidente |
| `estandar` (por defecto) | Lo normal antes de instalar | Lo anterior + red, URL, credenciales, entorno, persistencia, dependencias, prompt injection |
| `amplio` | Dinero real, claves o cuentas de por medio, o repo muy nuevo | Lo anterior + todos los ficheros de texto, historial git (edad, autores) y ranking de ficheros a leer primero |

## Instalación

**Requisitos:** `python3` y `git` en tu equipo.

**Opción A, como plugin de Claude Code** (desde este repositorio):

```
/plugin marketplace add H3x4b1t/repo-audit
/plugin install repo-audit@h3x4b1t-tools
```

**Opción B, copiando la skill a mano:** copia la carpeta `plugins/repo-audit/skills/repo-audit` a `~/.claude/skills/`
(para todos tus proyectos) o a `.claude/skills/` (solo un proyecto).

Recomendación: instala una **versión concreta** (una *release*), no "lo último" de la rama principal, y comprueba la
huella del script (ver [Seguridad de la propia herramienta](#seguridad-de-la-propia-herramienta)).

## Uso

- **Con Claude (lo normal):** pega la URL de GitHub y pregunta si es seguro, si puedes instalarlo, o pide
  "audita este repo / skill / MCP / plugin". Claude hace todo el flujo de arriba.
- **A mano**, sin Claude (genera solo el informe del script, sin la valoración):

```bash
git clone --depth 1 https://github.com/<dueño>/<repo> /ruta/nueva/repo
python3 -I plugins/repo-audit/skills/repo-audit/scripts/audit_repo.py /ruta/nueva/repo --level estandar --out informe.md
```

Ejecútalo siempre desde **fuera** del repo analizado y con `-I` (modo aislado de Python). Opciones: `--level
basico|estandar|amplio`, `--out informe.md`, `--json datos.json`, `--repo-url URL`.

## Mapa del repositorio: para qué es cada cosa

```
repo-audit/
├── README.md                      Esta página: qué es y cómo se usa
├── LICENSE                        Licencia MIT
├── CHANGELOG.md                   Qué cambia en cada versión
├── SECURITY.md                    Cómo reportar un fallo de seguridad de la herramienta
├── .claude-plugin/
│   └── marketplace.json           Convierte este repo en un "marketplace" de Claude Code
├── plugins/repo-audit/
│   ├── .claude-plugin/plugin.json Ficha del plugin (nombre, versión, licencia)
│   └── skills/repo-audit/         LA SKILL (esto es lo que se instala)
│       ├── SKILL.md               Instrucciones que sigue Claude: el flujo y las reglas
│       ├── README.md              Guía para personas: qué hace el script, por qué sale "ALTO RIESGO"
│       │                          al analizarse a sí misma y cómo comprobarlo sin saber programar
│       ├── references/
│       │   └── explicaciones.md   Guía que Claude usa para explicar cada hallazgo en lenguaje llano
│       ├── scripts/
│       │   └── audit_repo.py      El analizador (un solo fichero, ~1.400 líneas, sin dependencias)
│       └── SHA256SUMS             Huellas de los ficheros de la skill, para detectar modificaciones
└── tests/
    └── test_repo_audit.py         Tests automáticos (generan sus repos de prueba inertes al ejecutarse)
```

Qué parte es para quién:

- **Quien solo quiere usarla:** solo necesita la carpeta `plugins/repo-audit/skills/repo-audit/` (o el plugin).
- **Quien quiere revisarla:** `scripts/audit_repo.py` (el código) y el `README.md` de la skill (qué hace y qué no).
- **Quien quiere modificarla o mejorarla:** `scripts/audit_repo.py`, que lleva la tabla de reglas `RULES`, y
  `tests/`.

## Qué detecta

Por categoría (el informe indica la regla de cada hallazgo):

- **Se ejecuta solo:** hooks, servidores MCP, scripts de instalación, ajustes que desactivan los permisos de
  Claude Code, variables que redirigen el tráfico, plugins que instalan de otra fuente.
- **Ejecución de código:** `eval`/`exec`/`os.system`/`shell=True`, descargar y ejecutar, PowerShell codificado, shells
  inversas, bloques base64 largos, binarios.
- **Red y credenciales:** hosts a los que habla el código, webhooks/túneles/pastebins, URL engañosas
  (`https://github.com@otro-sitio/`), contraseñas dentro de URL, direcciones de metadatos de nube, IP disfrazadas,
  dominios con caracteres no ASCII, rutas de credenciales y combinaciones "credenciales + red".
- **Texto oculto y prompt injection:** caracteres invisibles o de escritura invertida, comentarios HTML largos,
  frases que anulan instrucciones o piden ocultar acciones al usuario.
- **Cadena de suministro:** dependencias remotas o sin fijar, `node_modules` incluido, enlaces simbólicos hacia fuera.

## Seguridad de la propia herramienta

Es una herramienta de seguridad que tú ejecutas, así que conviene que puedas comprobarla:

- **No ejecuta, importa ni instala nada del repo analizado**; no hace conexiones de red; solo escribe lo que le
  indiques con `--out` y `--json`. El único uso de `subprocess` son llamadas de solo lectura a `git`.
- **El informe oculta secretos y neutraliza el texto del repo.** Las claves o contraseñas que parecen reales salen
  como `[REDACTADO]`, y el texto citado no puede falsificar la estructura del informe. La ocultación es **por
  patrones**: no la des por completa y lee el informe antes de compartirlo.
- **Comprueba la huella del script.** El informe lleva en su cabecera la versión y el sha256 del script que lo
  generó. Para comprobar tu copia, calcula la huella y compárala con la de las notas de la *release* que hayas
  instalado:

  ```bash
  sha256sum ~/.claude/skills/repo-audit/scripts/audit_repo.py     # Linux (ajusta la ruta a donde lo hayas instalado)
  shasum -a 256 ~/.claude/skills/repo-audit/scripts/audit_repo.py # macOS
  ```

  El fichero `SHA256SUMS` de la skill viaja dentro del mismo repo: sirve para detectar cambios accidentales, pero no
  protege si alguien cambia a la vez los ficheros y las huellas. La referencia fiable es la huella publicada en otro
  sitio (las notas de la release).

### Si la analizas con ella misma sale "ALTO RIESGO"

Es esperable y no es un fallo: el detector lleva escritos ejemplos de lo que busca (webhooks, descargar y ejecutar...)
y se encuentra a sí mismo. Tener un texto escrito no es hacer lo que dice. Lo mismo pasa con `tests/test_repo_audit.py`,
que contiene a propósito texto de ataque inerte para comprobar que se detecta. La
[guía de la skill](plugins/repo-audit/skills/repo-audit/README.md) lo explica hallazgo a hallazgo y cómo comprobarlo
sin saber programar.

## Limitaciones conocidas

- Es **heurístico**: da falsos positivos (en repos que son ellos mismos detectores de seguridad, como el de NVIDIA,
  el ruido es grande) y falsos negativos (código bien ofuscado, comportamiento en ejecución, paquetes que el repo
  descarga al usarse con `npx`, `uvx` o `pip`).
- Analiza **un commit concreto**: si el repo cambia después, hay que repetir el análisis.
- **No inspecciona dentro de ficheros `.zip`** ni otros comprimidos.
- Los hallazgos de nivel alto **no se rebajan en ficheros de test** (es deliberado), así que en repos con muchos tests
  el veredicto sale inflado.
- No se ha medido sistemáticamente con muchos repos distintos.

## Relación con otras herramientas

No es un sustituto de herramientas más completas. Por ejemplo,
[NVIDIA/SkillEvaluator](https://github.com/NVIDIA/SkillEvaluator) evalúa skills en varios niveles, incluida una
evaluación en vivo con agentes que mide cómo afectan al comportamiento. `repo-audit` no hace nada de eso: es más
pequeña (un único script sin dependencias) y solo responde a "¿me fío lo suficiente como para instalarlo?". Se
pueden usar juntas.

## Tests

```bash
python3 -I -m unittest discover -s tests -v
```

Los tests generan sus repos de prueba inertes en una carpeta temporal y comprueban, entre otras cosas, que **nunca se
ejecuta nada** del repo analizado (un "canario" que crearía un fichero si algo corriera), que los secretos no
aparecen en el informe y que las reglas de URL saltan.

## Contribuir y reportar problemas

Issues y pull requests son bienvenidos. Para fallos de seguridad de la propia herramienta, ver
[SECURITY.md](SECURITY.md). Los cambios de cada versión están en [CHANGELOG.md](CHANGELOG.md).

## Licencia

MIT. Ver [LICENSE](LICENSE).

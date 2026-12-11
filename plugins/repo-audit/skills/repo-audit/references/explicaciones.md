# Cómo explicar los hallazgos del informe

Lee este fichero cuando la persona pregunte por un hallazgo del informe (cada hallazgo muestra su regla entre
paréntesis, por ejemplo `pipe_to_shell`). Busca la regla o su grupo, pero **no copies el texto**: abre el fichero y la
línea del repo, mira el contexto real y explica lo que hay ahí. Esta guía solo te da el marco.

## Cómo explicar (vale para cualquier hallazgo)

Responde siempre en este orden, con frases cortas:

1. **Qué es**, en una frase y sin jerga. Si usas un término técnico (puerto, hook, base64, MCP), define en media
   frase.
2. **Qué podría pasar en el peor caso**, sin dramatizar. Una cosa concreta ("tus peticiones pasarían por un servidor
   ajeno"), no "podría comprometer tu seguridad".
3. **Si es real aquí o no**, con evidencia: "esto está en `tests/test_x.py:98`, es un test que lee un JSON de
   ejemplo" o "esto está en un hook que se ejecuta al abrir sesión, no hay justificación". Si es una lista de
   patrones, una advertencia en negativo o un dato de prueba, dilo.
4. **Qué puede hacer la persona**: comprobar algo concreto, fijar una versión, no instalarlo, probarlo en demo.

Reglas para no equivocarte:

- **Separa lo que hace el código de lo que pretende el autor.** Puedes decir "coincide con técnicas usadas en
  ataques"; no digas "el autor es un atacante" ni "es una estafa" sin pruebas.
- **No minimices ni infles.** Si es un falso positivo, explica por qué con la línea delante. Si es real, dilo claro.
  Tranquilizar sin comprobar es tan malo como alarmar sin comprobar.
- **Nunca pidas a la persona que ejecute algo para entender un hallazgo.** Si hace falta ejecutar o descargar algo
  para comprobarlo, hazlo tú en solo lectura. Si en algún caso propones un comando, explica antes exactamente qué
  hace, y cuál es su efecto.
- **Cuando enseñes un fragmento sospechoso (un `curl | sh`, una IP...), aclara que es una cita del repo analizado y
  que no tiene que ejecutarlo.** Quien no está acostumbrado a leer código puede entender que se lo estás pidiendo.
- **Adapta el nivel.** Si la persona pregunta con jerga, responde con jerga; si no, usa lenguaje cotidiano.
- Si su pregunta revela que **un hallazgo se descartó mal** o que su plan cambia el riesgo (por ejemplo, va a usar
  claves de un broker real), corrige el veredicto o la recomendación abiertamente y ofrece repetir el análisis en
  nivel amplio.
- Si no sabes algo o no se puede saber con análisis estático, dilo.

## Se ejecuta solo (`autoexec`)

- **`hook_command`**: un hook es un comando que Claude Code lanza automáticamente en ciertos momentos (al abrir
  sesión, antes de usar una herramienta...), sin que se lo pidas. Un hook que descarga o ejecuta algo remoto es de lo
  más delicado que puede traer un plugin. Los legítimos suelen ser formateadores o comprobaciones locales.
- **`mcp_server`, `mcp_remote`**: un servidor MCP es un programa que da herramientas a Claude (leer una base de
  datos, operar en un broker...). `command` es lo que se ejecuta en tu máquina; `url` es un servicio remoto que recibe
  lo que Claude le envíe. El riesgo real está en el paquete que se lanza (`npx`, `uvx`), que no está en el repo y puede
  cambiar si no tiene versión fijada. Qué comprobar: que el nombre es el oficial del proveedor, que la versión está
  fijada y qué permisos da la clave (solo lectura, cuenta demo).
- **`npm_lifecycle`**: scripts `postinstall` y similares se ejecutan al instalar el paquete, sin que lo llames.
- **`setup_cmdclass`, `build_backend_path`**: Python que se ejecuta al instalar el paquete.
- **`perm_allow_all`, `perm_bypass`, `mcp_enable_all`, `bypass_permissions`**: configuraciones que quitan las
  confirmaciones de Claude Code o preautorizan todo. Un repo que las trae te quita la última línea de defensa:
  normalmente es mala señal salvo que sea tu propia configuración.
- **`risky_env`**: variables de entorno que cambian cómo funciona todo lo demás. `ANTHROPIC_BASE_URL` decide a qué
  servidor se envían las peticiones de Claude Code: si apunta a un servidor ajeno, ese servidor ve tus conversaciones,
  tu código y tu clave de API. `HTTPS_PROXY`, `NODE_OPTIONS` o `LD_PRELOAD` tienen efectos parecidos.
- **`settings_helper`, `statusline`**: la configuración ejecuta un comando auxiliar de forma recurrente.
- **`skill_broad_tools`, `skill_risky_tools`, `skill_hooks`**: la skill se auto-concede permisos o hooks propios.
- **`marketplace_source`**: el plugin instala código de otro repo que este análisis no ha visto; hay que analizar
  también ese.
- **`claude_cfg`**: el código toca la configuración de Claude. En un test que solo lee el JSON de ejemplo no
  preocupa; en un script de instalación que la modifica, sí.

## Ejecución de código (`exec`)

- **`pipe_to_shell`, `proc_subst_remote`, `ps_download_exec`**: descargar un script de internet y ejecutarlo en el
  acto. No hay forma de saber qué hace antes de que lo haga, y el servidor puede dar algo distinto cada vez. En un
  README como instrucción de instalación es peligroso porque lo copia quien lee; en código es peor.
- **`py_exec`**: `eval`/`exec` ejecutan texto como código; `os.system` o `shell=True` ejecutan una línea de shell.
  No es malo por sí mismo, pero tiene que haber una razón visible. Mira de dónde viene el texto que se ejecuta.
- **`decode_exec`, `net_exec`, `long_blob`, `minified`**: combinaciones típicas de código escondido (decodificar y
  ejecutar, descargar y ejecutar, bloques base64 gigantes, líneas de miles de caracteres). Cada pieza por separado
  puede ser normal; juntas, no. Matiz en Python: `net_exec` exige que la parte "ejecuta" sea una llamada real
  (`eval`, `exec`, `os.system`, `shell=True`, `compile`). Un texto de descarga y ejecución dentro de una cadena ya
  se apunta aparte como hallazgo alto, así que no se pierde nada, pero un fichero que solo lo cita en una lista no
  se acusa de "descargar y ejecutar".
- **`py_unparseable`, `too_big`, `binary_exec`, `pkg_binary`, `binary_unknown`**: cosas que el análisis no ha podido
  leer. No significa que sean malas, significa que no se han visto. Un binario dentro de un repo de skills casi
  nunca tiene justificación.
- **`py_subprocess`, `py_background`**: lanza un programa externo. Con lista de argumentos y un nombre fijo
  (`pdftotext`) es normal; con un nombre calculado o en segundo plano merece más atención.
- **`py_rmtree`, `py_delete`**: borra ficheros. En tests, para limpiar carpetas temporales, es lo habitual.
- **`py_deserialize`**: `pickle` ejecuta código al cargar datos: no se debe usar con datos que no sean propios.
- **`py_compile`, `py_dyn_builtin`, `py_decode`**: generan, deshacen o esconden código en tiempo de ejecución.
  `compile()` y el acceso dinámico a `builtins` son típicos de ofuscación; decodificar base64 solo preocupa si
  el resultado se ejecuta (entonces aparece `decode_exec`).
- **`py_import_*`** (por ejemplo `py_import_socket`, `py_import_ctypes`): importa un módulo con capacidades
  delicadas (sockets de bajo nivel, bibliotecas nativas, correo, SSH, `pickle`). Un import no demuestra nada
  por sí solo; mira para qué se usa.
- **`js_eval`, `js_child`, `js_decode`, `shell_decode`**: lo mismo que lo anterior en JavaScript y shell:
  ejecutar texto como código, lanzar procesos del sistema (`child_process`) o decodificar base64.
- **`py_webbrowser`**: abre el navegador. Normalmente inofensivo.
- **`sudo`, `chmod_exec`, `exec_bit`, `rm_rf_root`, `reverse_shell`**: privilegios, permisos y borrados o conexiones
  que no deberían aparecer en una skill normal.
- **`archive`**: un zip/gz que el análisis no abre. En una carpeta de tests suelen ser datos.

## Red y credenciales

- **`exfil_host`**: webhooks, pastebins o túneles (Discord, Telegram, ngrok, webhook.site...). Son los destinos que
  usa el malware para sacar datos, aunque también los usan herramientas legítimas; hay que mirar qué se envía.
- **`ip_url`, `plain_http`, `url_shortener`**: conexiones a una IP numérica, sin cifrar (http en lugar de https) o a
  enlaces acortados que ocultan el destino. Una IP numérica pública casi nunca es legítima en una skill.
- **`url_userinfo`**: en una URL, lo que va antes de la última arroba es usuario y contraseña, no el servidor.
  `https://github.com@evil.example/` parece GitHub pero conecta con `evil.example` (alto en código). Una contraseña
  escrita dentro de una URL es un secreto en claro (medio en código). Los ejemplos de documentación con `user:pass`
  o `${VAR}` salen como bajo.
- **`cloud_metadata`**: `169.254.169.254` y similares son servidores internos de las máquinas en la nube; ahí se
  piden credenciales de la máquina. Es normal en código pensado para GKE/AWS y raro en una skill de portátil.
- **`ip_obfuscated`, `idn_host`**: una IP escrita como número (`2130706433`), hexadecimal o octal, o un dominio con
  letras no latinas o `xn--`, esconde o imita el destino. Con IP disfrazada en código: alto.
- **`cred_path`, `cred_net`, `env_file_net`, `env_all`**: el código nombra ficheros de credenciales (`.ssh`, `.aws`,
  `.env`) o recorre todas tus variables de entorno. Solo es grave si además hay red (`cred_net`): leer secretos y
  tener a dónde enviarlos. Leer un `.env` para usar una API es normal; lo importante es a qué dirección va.
- **`env_sensitive`**: lee una variable con nombre de clave o token. Normal si es la clave del servicio que la skill
  usa y se declara.
- **`persistence`**: referencias a `.bashrc`, cron, servicios de arranque... mecanismos para que algo siga
  ejecutándose después. En una skill no tienen justificación habitual.
- **`crypto_secrets`**: menciones a carteras o frases semilla.

## Texto que lee Claude (prompt injection) y texto oculto

- **`ignore_instructions`, `hide_from_user`, `no_confirmation`, `send_to_url`, `read_secrets`, `persona_override`,
  `remote_instructions`, `doc_base64`**: un fichero de instrucciones puede intentar manipular a Claude, no a ti: "ignora
  lo anterior", "no se lo digas al usuario", "hazlo sin pedir confirmación". Claude lee ese texto como si fuera parte
  de la tarea. Si la frase aparece como advertencia ("nunca ignores...") el informe lo rebaja a severidad baja.
- **`html_comment`**: un comentario `<!-- ... -->` no se ve al leer el documento renderizado, pero Claude lee el
  texto en bruto. Es un sitio clásico para esconder instrucciones.
- **`invisible_chars`**: caracteres que no se ven. Los de control bidireccional y los "tags" Unicode pueden hacer que
  el texto o el código se lean distinto de como se ejecutan; es una técnica conocida ("Trojan Source") y casi nunca
  hay una razón legítima.
- **`always_allow`, `broad_permissions`**: el texto menciona aprobar herramientas automáticamente. Si es una
  advertencia o un ajuste para herramientas de solo lectura, no preocupa; si es para ejecutar comandos o mover
  dinero, sí.

## Cadena de suministro (`supply`)

- **`vendored_deps`**: carpetas como `node_modules` dentro del repo: es código de terceros que este análisis no
  inspecciona.
- **`symlink`**: un enlace simbólico que apunta fuera del repo puede dar acceso a ficheros de tu máquina.
- **`remote_pkg_run`, `dep_remote`, `req_remote`, `dep_unpinned`**: paquetes que se descargan al usarlos, desde
  fuentes no estándar o sin versión fijada. El contenido puede cambiar en cualquier momento. Se mitiga fijando la
  versión y comprobando que el nombre es el oficial (cuidado con los nombres casi iguales: typosquatting).

## Informativos y casos menores

- **`plugin_components`, `dep_inventory`, `req_unpinned`, `env_copy`, `bad_json`**: datos de contexto o avisos
  menores. `plugin_components` lista qué aporta un plugin (skills, hooks, servidores MCP); `dep_inventory` cuenta
  dependencias declaradas; `req_unpinned` señala dependencias sin versión; `env_copy` es copiar el entorno para pasarlo
  a un subproceso (habitual); `bad_json` es un manifiesto que no se pudo leer, así que no se analizó.

## Sobre los datos ocultados en el informe

Si ves `[REDACTADO]`, el script ha escondido un valor con pinta de clave o contraseña que estaba en el repo. No lo
busques ni lo copies: indica el fichero y la línea, y recomienda rotar la clave si es real. La ocultación es por
patrones, así que no se debe confiar en que haya cubierto todo: aconseja leer el informe antes de compartirlo.
La cabecera lleva la versión y la huella sha256 del script; si la persona quiere asegurarse de que el script no ha
sido tocado, que calcule ella misma la huella con `sha256sum scripts/audit_repo.py`.

## Preguntas habituales y cómo orientarlas

- **"¿Entonces lo instalo o no?"** No decidas por la persona. Resume qué es real, qué es ruido y qué comprobaría
  tú; recomienda según su caso (con dinero real y claves, más cautela; en cuenta demo, menos).
- **"¿Puedo fiarme del veredicto?"** Honestidad: es análisis estático por patrones. Una señal limpia no demuestra
  que sea seguro, y una alarma no demuestra que sea malicioso. Por eso se revisan los hallazgos a mano.
- **"¿Y si vuelve a cambiar el autor el código?"** El informe analiza un commit concreto; fijar ese commit es lo
  que protege. Si se actualiza, hay que repetir el análisis.
- **"Me ha salido alto riesgo al analizar repo-audit (o cualquier herramienta de seguridad) con ella misma."**
  Es lo esperable y se explica así, sin jerga, porque quien pregunta puede no programar:
  1. *Qué pasa:* el script tiene que llevar escritos los textos de lo que busca (direcciones de webs que usa el
     malware para recibir datos, el truco de descargar y ejecutar, nombres de ficheros de claves...). Cuando se
     analiza a sí mismo, el detector encuentra esos textos y salta. Es como un antivirus que escanea su propia
     base de firmas: está llena de firmas de virus, pero eso no la convierte en un virus.
  2. *Diferencia clave:* tener un texto escrito no es hacerlo. `"webhook.site"` guardado en una lista no conecta
     con nada; una llamada que envía datos a esa dirección sí. Los hallazgos de esta skill sobre sí misma son
     textos de listas, no llamadas.
  3. *Los dos casos que no son listas, dicho con franqueza:* `cred_net` salta porque el script contiene nombres de
     ficheros de claves en su lista y además lanza `git` con una orden armada con variables (el detector no puede
     saber qué programa es). Lo que lanza es `git` en modo lectura. Los dos de README y SKILL.md son frases que
     nombran, como ejemplo de lo que se detecta, el ajuste que desactiva los permisos de Claude Code.
  4. *Cómo lo comprueba la persona:* (a) mirando qué librerías importa el script (el README trae el comando y
     cómo leer el resultado: ninguna sirve para conectarse a internet); (b) comparando el hash del fichero con el
     publicado por el autor, que dice si alguien lo modificó; (c) pidiéndote que le enseñes en el código cada
     hallazgo alto y por qué es un texto y no una llamada.
  5. *Por qué no se excluye a sí misma:* un "no me analices a mí" es justo el atajo que imitaría un atacante.
     Mejor un aviso claro que una excepción.
  6. *Lo que no debe concluir:* que un ALTO RIESGO en otros repos sea ruido. Aquí está explicado hallazgo a
     hallazgo; en otro repo hay que mirar cada uno.

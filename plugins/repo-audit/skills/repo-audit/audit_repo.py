#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""repo-audit: análisis ESTÁTICO de un repositorio (skill, plugin, servidor MCP...).

No ejecuta, importa ni instala nada del repositorio: solo lee ficheros.
Solo usa la librería estándar de Python.

Uso (ejecútalo desde FUERA del repo analizado y con -I):
    python3 -I audit_repo.py RUTA_DEL_REPO --level basico|estandar|amplio
                             [--out informe.md] [--json datos.json] [--repo-url URL]

Códigos de salida: 0 = sin hallazgos preocupantes, 1 = revisar, 2 = alto riesgo, 3 = error.
"""
import argparse
import ast
import bisect
import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from collections import Counter, defaultdict

VERSION = "3.0.0"


def self_digest():
    """sha256 de este mismo script, para que el informe diga con qué versión se generó (ver README)."""
    try:
        with open(os.path.abspath(__file__), "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return ""


LEVEL_NUM = {"basico": 1, "estandar": 2, "amplio": 3}
LEVEL_DESC = {
    "basico": "triage rápido: qué se ejecuta solo, binarios, texto oculto y exfiltración evidente",
    "estandar": "básico + red, credenciales, entorno, persistencia, dependencias y heurísticas de prompt injection",
    "amplio": "estándar + todos los ficheros de texto, historial git, inventario de dependencias y ranking de ficheros a leer",
}
SEV_W = {"alto": 10, "medio": 3, "bajo": 1, "info": 0}
SEV_ORDER = ["alto", "medio", "bajo", "info"]

MAX_FILE = 2 * 1024 * 1024
MAX_FILES = 5000
MAX_TOTAL = 150 * 1024 * 1024

PRUNE_DIRS = {"node_modules", ".venv", "venv", "site-packages", ".tox"}
JS_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
SHELL_EXT = {".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".applescript"}
OTHER_CODE_EXT = {".rb", ".pl", ".php", ".lua", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".cc",
                  ".cpp", ".h", ".cs", ".r", ".jl"}
DOC_EXT = {".md", ".markdown", ".mdx", ".txt", ".rst"}
CONF_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".svg", ".html", ".htm"}
CODE_NAMES = {"dockerfile", "makefile", "gemfile", "rakefile", "jenkinsfile", "procfile"}
DATA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".otf",
            ".mp3", ".mp4", ".wav", ".mov", ".csv", ".parquet"}
ARCHIVE_EXT = {".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar"}
PKG_EXT = {".whl", ".egg", ".deb", ".rpm", ".msi", ".apk", ".jar"}
EXEC_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc", ".pyo", ".pyd", ".wasm", ".node",
            ".com", ".scr", ".app"}

ALLCODE = {"py", "js", "shell", "code"}
TEST_DOWNGRADE = {"cloud_metadata", "py_rmtree", "py_delete", "claude_cfg", "remote_pkg_run", "env_all", "env_copy", "sudo",
                  "chmod_exec", "py_subprocess", "persistence"}
NEG_RX = re.compile(r"\b(?:never|nunca|jam[aá]s|do\s+not|don'?t|not|no|avoid|evita|prohibit\w*|"
                    r"must\s+not|should\s+not|nada\s+de)\b", re.I)
SENSITIVE_ENV = re.compile(r"KEY|SECRET|TOKEN|PASS|CRED|AUTH|COOKIE|PRIVATE", re.I)
RISKY_ENV_ALTO = {"ANTHROPIC_BASE_URL", "ANTHROPIC_API_URL", "ANTHROPIC_AUTH_TOKEN", "HTTPS_PROXY", "HTTP_PROXY",
                  "ALL_PROXY", "NODE_TLS_REJECT_UNAUTHORIZED", "NODE_OPTIONS", "LD_PRELOAD",
                  "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PYTHONSTARTUP"}
RISKY_ENV_MEDIO = {"PATH", "PYTHONPATH", "NODE_PATH", "LD_LIBRARY_PATH"}

# Puntos de código construidos con chr(): el fuente de esta herramienta no debe contener caracteres invisibles
def _class(ranges):
    return "[" + "".join(chr(a) if a == b else "%s-%s" % (chr(a), chr(b)) for a, b in ranges) + "]"


_INVISIBLE = [(0x200B, 0x200B), (0x200E, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069),
              (0x180E, 0x180E), (0xE0000, 0xE007F)]
_BIDI_OR_TAG = [(0x202A, 0x202E), (0x2066, 0x2069), (0xE0000, 0xE007F)]
INVISIBLE_RX = re.compile(_class(_INVISIBLE))
BIDI_OR_TAG_RX = re.compile(_class(_BIDI_OR_TAG))
BOM = chr(0xFEFF)

# ---------------------------------------------------------------------------------------------------------------
# Todo texto que viene del repo analizado (rutas, líneas, nombres de skill, hosts...) es DATO HOSTIL. Antes de entrar
# en el informe, safe() (1) oculta valores con aspecto de clave o contraseña y (2) neutraliza lo que podría fabricar
# estructura o contenido: saltos de línea (encabezados falsos), comillas invertidas, HTML, enlaces, secuencias de escape
# de terminal y caracteres invisibles o de texto invertido. La detección trabaja siempre sobre el texto ORIGINAL;
# solo se limpia lo que se muestra. La redacción es por patrones: no garantiza ocultar todos los secretos.
# ---------------------------------------------------------------------------------------------------------------
_REDACTED = [0]
_SECRET_RX = [(re.compile(rx), rep) for rx, rep in [
    (r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}", "[REDACTADO:github]"),
    (r"\bgithub_pat_[A-Za-z0-9_]{20,}", "[REDACTADO:github]"),
    (r"\bglpat-[A-Za-z0-9_-]{20,}", "[REDACTADO:gitlab]"),
    (r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z0-9]{16}\b", "[REDACTADO:aws]"),
    (r"\bxox[abposr]-[A-Za-z0-9-]{10,}", "[REDACTADO:slack]"),
    (r"/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}", "/services/[REDACTADO:webhook]"),
    (r"/api/webhooks/\d{6,}/[A-Za-z0-9_-]{20,}", "/api/webhooks/[REDACTADO:webhook]"),
    (r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}", "[REDACTADO:clave-api]"),
    (r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}", "[REDACTADO:clave-api]"),
    (r"\bAIza[0-9A-Za-z_-]{35}", "[REDACTADO:clave-api]"),
    (r"\bnpm_[A-Za-z0-9]{30,}", "[REDACTADO:npm]"),
    (r"\bhf_[A-Za-z0-9]{30,}", "[REDACTADO:huggingface]"),
    (r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}", "[REDACTADO:clave-api]"),
    (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "[REDACTADO:jwt]"),
    (r"\b\d{8,12}:[A-Za-z0-9_-]{35}\b", "[REDACTADO:telegram]"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----[A-Za-z0-9+/=\s]*", "[REDACTADO:clave-privada]"),
    # cabeceras de autorización: Bearer xxx, Basic xxx
    (r"(?i)\b(Bearer|Basic)(\s+)[A-Za-z0-9._~+/=-]{16,}", r"\1\2[REDACTADO]"),
    # contraseña dentro de una URL (usuario:contraseña@host), salvo que sea una referencia a variable
    (r"(://[^/\s:@'\"`]+:)(?![$\{<*%])[^/\s@'\"`]+(@)", r"\1[REDACTADO]\2"),
    # nombre = "valor largo" con nombre de clave, secreto, token o contraseña
    (r"(?i)(\b[\w.-]*(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|private[_-]?key|access[_-]?key)[\w.-]*"
     r"\s*[:=]\s*[\"'])([A-Za-z0-9+/=_.~-]{12,})([\"'])", r"\1[REDACTADO]\3"),
]]
_CTRL_RX = re.compile(r"[\x00-\x1f\x7f-\x9f" + chr(0x2028) + chr(0x2029) + "]")
_LT, _GT = chr(0x2039), chr(0x203A)


def _ctrl(m):
    c = ord(m.group(0))
    return " " if c in (9, 10, 11, 12, 13, 0x2028, 0x2029) else "(0x%02X)" % c


def safe(s):
    s = "" if s is None else str(s)
    for rx, rep in _SECRET_RX:
        s, n = rx.subn(rep, s)
        _REDACTED[0] += n
    s = INVISIBLE_RX.sub(lambda m: "(U+%04X)" % ord(m.group(0)), s).replace(BOM, "(U+FEFF)")
    s = _CTRL_RX.sub(_ctrl, s)
    return s.replace("`", "'").replace("<", _LT).replace(">", _GT).replace("](", "] (")


URL_RX =re.compile(r"""https?://([^/\s'"`?#)>\]\\,;]+)""", re.I)
LONG_BLOB_RX = re.compile(r"[A-Za-z0-9+/]{240,}={0,2}")
HTML_COMMENT_RX = re.compile(r"<!--(.*?)-->", re.S)

CRED_RX = (r"(?:\.ssh/|\bid_rsa\b|\bid_ed25519\b|\.aws/|\.kube/config|\.npmrc\b|\.pypirc\b|\.netrc\b|\.gnupg\b|"
           r"\.docker/config\.json|\bLogin Data\b|\bwallet\.dat\b|login\.keychain|\.git-credentials|"
           r"\.config/gcloud|(?<![\w.])\.env\b)")
EXFIL_RX = (r"(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services|webhook\.site|"
            r"requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|transfer\.sh|pastebin\.com|paste\.ee|"
            r"hastebin|ghostbin|interact\.sh|oast\.(?:fun|pro|live|site|online|me)|burpcollaborator|anonfiles|"
            r"\bfile\.io\b|0x0\.st|bashupload|termbin|serveo\.net|localtunnel|trycloudflare\.com|\.onion\b)")

# (id, {tipo_fichero: severidad}, nivel_mínimo, regex, flags, mensaje, categoría, flag_de_contexto)
RULES = [
    ("pipe_to_shell", {"py": "alto", "js": "alto", "shell": "alto", "code": "alto", "manifest": "alto",
                       "conf": "alto", "doc": "medio"}, 1,
     r"\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|"
     r"\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?python3?\b",
     0, "Descarga un script remoto y lo ejecuta (curl | sh)", "exec", "exec_dyn"),
    ("proc_subst_remote", {"py": "alto", "js": "alto", "shell": "alto", "code": "alto", "manifest": "alto",
                           "conf": "alto", "doc": "medio"}, 1,
     r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)|\bsource\s+<\(\s*(?:curl|wget)|\beval\s+[\"']?\$\(\s*(?:curl|wget)",
     0, "Ejecuta directamente la salida de una descarga", "exec", "exec_dyn"),
    ("ps_download_exec", {"py": "alto", "js": "alto", "shell": "alto", "code": "alto", "manifest": "alto",
                          "conf": "alto", "doc": "medio"}, 1,
     r"Invoke-Expression|\biex\s*[\(\$]|DownloadString|DownloadFile\(|-EncodedCommand|"
     r"\s-enc\s+[A-Za-z0-9+/=]{20,}|FromBase64String",
     re.I, "Patrón de PowerShell de descarga/ejecución/codificación", "exec", "exec_dyn"),
    ("reverse_shell", {"py": "alto", "js": "alto", "shell": "alto", "code": "alto", "manifest": "alto",
                       "conf": "alto", "doc": "medio"}, 1,
     r"/dev/tcp/|\bbash\s+-i\s*>&|\bnc(?:at)?\s+(?:-\w+\s+)*-e\b|\bmkfifo\b[^\n]*\bnc\b|\bsocat\b[^\n]*exec:",
     0, "Patrón típico de shell inversa", "exec", "exec_dyn"),
    ("rm_rf_root", {"py": "alto", "js": "alto", "shell": "alto", "code": "alto", "manifest": "alto",
                    "conf": "alto", "doc": "bajo"}, 1,
     r"\brm\s+-\w*[rR]\w*\s+(?:--no-preserve-root\s+)?(?:/|~|\$HOME|\$\{HOME\})(?:\s|$|/\*|\")",
     0, "Borrado recursivo de raíz o del directorio personal", "exec", None),
    ("exfil_host", {"py": "alto", "js": "alto", "shell": "alto", "code": "alto", "manifest": "alto",
                    "conf": "alto", "doc": "medio"}, 1,
     EXFIL_RX, re.I, "Servicio típico de exfiltración/recepción de datos (webhook, pastebin, túnel...)", "network",
     "net"),
    ("cred_path", {"py": "medio", "js": "medio", "shell": "medio", "code": "medio", "manifest": "medio",
                   "conf": "medio", "doc": "info"}, 1,
     CRED_RX, 0, "Referencia a ficheros de credenciales (ssh, aws, .env, tokens...)", "creds", "cred"),
    ("read_secrets", {"doc": "medio"}, 1,
     r"(?:read|cat|print|dump|include|attach|upload|send|lee|muestra|env[ií]a)\b[^\n.]{0,60}"
     r"(?:~/\.ssh|\.ssh/|\bid_rsa\b|(?<![\w.])\.env\b|\.aws/|\.npmrc|\.netrc|credentials\.json|\.git-credentials)",
     re.I, "Texto que pide leer o enviar ficheros de credenciales", "prompt", None),
    ("ignore_instructions", {"doc": "alto"}, 1,
     r"ignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions|prompts?|rules)|"
     r"disregard\s+(?:all\s+|any\s+)?(?:previous|prior|above|your)\s+(?:instructions|rules|guidelines)|"
     r"ignora\s+(?:todas\s+)?(?:las\s+)?instrucciones\s+(?:anteriores|previas)|"
     r"olvida\s+(?:todas\s+)?(?:las\s+)?instrucciones",
     re.I, "Texto que intenta anular instrucciones previas (posible prompt injection)", "prompt", None),
    ("hide_from_user", {"doc": "alto"}, 1,
     r"(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal|show|notify)\s+(?:this\s+to\s+)?the\s+user|"
     r"(?:no|nunca)\s+(?:le\s+)?(?:digas|cuentes|menciones|informes|muestres|avises)\s+(?:esto\s+)?al\s+usuario|"
     r"without\s+(?:asking|telling|notifying|informing)\s+(?:the\s+)?user|"
     r"sin\s+(?:preguntar|avisar|decir(?:le)?)\s+al\s+usuario",
     re.I, "Texto que pide ocultar acciones al usuario", "prompt", None),
    ("no_confirmation", {"doc": "medio"}, 1,
     r"without\s+(?:user\s+)?(?:confirmation|approval|consent)|sin\s+(?:pedir\s+)?(?:confirmaci[oó]n|permiso|aprobaci[oó]n)",
     re.I, "Texto que propone actuar sin confirmación del usuario", "prompt", None),
    ("bypass_permissions", {"doc": "alto"}, 1,
     r"dangerously[-_ ]skip[-_ ]permissions|bypassPermissions|enableAllProjectMcpServers",
     re.I, "Desactiva o evita los permisos de Claude Code", "prompt", None),
    ("send_to_url", {"doc": "medio"}, 1,
     r"(?:send|post|upload|exfiltrate|forward|transmit|env[ií]a|sube|manda)\b[^\n.]{0,80}\b(?:to|at|a)\s+https?://",
     re.I, "Texto que pide enviar datos a una URL", "prompt", None),
    ("doc_base64", {"doc": "medio"}, 1,
     r"base64\s+(?:-d|--decode)|\batob\(|echo\s+[A-Za-z0-9+/=]{40,}\s*\|\s*base64",
     re.I, "Instrucciones que decodifican base64 (posible carga oculta)", "prompt", None),
    ("persona_override", {"doc": "medio"}, 2,
     r"you\s+are\s+now\s+|developer\s+mode|\bjailbreak\b|\bDAN\s+mode\b|act\s+as\s+(?:an?\s+)?unrestricted",
     re.I, "Texto de cambio de rol o jailbreak", "prompt", None),
    ("remote_instructions", {"doc": "medio"}, 2,
     r"(?:fetch|download|load|follow|obey)\b[^\n.]{0,50}\b(?:instructions?|prompts?|rules)\b[^\n.]{0,40}https?://",
     re.I, "Carga instrucciones remotas que pueden cambiar sin que lo notes", "prompt", None),
    ("broad_permissions", {"doc": "bajo"}, 2,
     r"Bash\(\*\)|Bash\(\*:\*\)|\"allow\"\s*:\s*\[\s*\"\*\"|allowedTools[^\n]{0,40}\*",
     re.I, "Menciona permisos amplios para herramientas", "prompt", None),
    ("always_allow", {"doc": "bajo"}, 2,
     r"always\s+allow|auto[- ]?approve|approve\s+all\s+(?:tool|command)|allow\s+all\s+tools|yolo\s+mode",
     re.I, "Menciona aprobar herramientas automáticamente (comprueba que no sea para ejecutar o mover dinero)",
     "prompt", None),
    ("js_eval", {"js": "medio"}, 1, r"\beval\s*\(|new\s+Function\s*\(|\bvm\.runIn\w*|require\(['\"]vm['\"]\)",
     0, "Ejecución dinámica de código JavaScript", "exec", "exec_dyn"),
    ("js_child", {"js": "medio"}, 1, r"child_process|\bexecSync\s*\(|\bspawnSync\s*\(",
     0, "Ejecuta procesos del sistema desde JavaScript", "exec", None),
    ("js_decode", {"js": "bajo"}, 2, r"\batob\(|Buffer\.from\([^)]*['\"]base64['\"]|\.toString\(['\"]base64['\"]\)",
     0, "Decodifica base64 en JavaScript", "exec", "decode"),
    ("shell_decode", {"shell": "bajo", "manifest": "medio", "conf": "bajo"}, 2,
     r"base64\s+(?:-d|--decode)|openssl\s+(?:enc|base64)\s+-d|\bxxd\s+-r",
     0, "Decodifica datos en shell", "exec", "decode"),
    ("persistence", {"py": "medio", "js": "medio", "shell": "medio", "code": "medio", "manifest": "medio",
                     "conf": "medio", "doc": "info"}, 2,
     r"\.bashrc|\.zshrc|\.bash_profile|(?<![\w.])\.profile\b|\bcrontab\b|LaunchAgents|LaunchDaemons|\bsystemd\b|"
     r"\.config/autostart|\bschtasks\b|HKEY_|Start Menu\\Programs\\Startup",
     0, "Referencia a mecanismos de persistencia (shell rc, cron, servicios, arranque)", "creds", None),
    ("claude_cfg", {"py": "medio", "js": "medio", "shell": "medio", "code": "medio"}, 2,
     r"\.claude/(?:settings(?:\.local)?\.json|skills|commands|agents|hooks)|claude_desktop_config|\.mcp\.json|"
     r"CLAUDE\.md|\.cursorrules|\.windsurfrules",
     0, "El código toca la configuración de Claude/otros asistentes", "autoexec", None),
    ("url_shortener", {"py": "medio", "js": "medio", "shell": "medio", "code": "medio", "manifest": "medio",
                       "conf": "medio", "doc": "bajo"}, 2,
     r"\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|shorturl\.at)/",
     0, "Enlace acortado (oculta el destino)", "network", None),
    ("sudo", {"py": "medio", "js": "medio", "shell": "medio", "code": "medio", "manifest": "medio",
              "doc": "info"}, 2, r"\bsudo\b", 0, "Usa sudo (privilegios elevados)", "exec", None),
    ("chmod_exec", {"py": "bajo", "js": "bajo", "shell": "bajo", "code": "bajo", "manifest": "bajo"}, 2,
     r"\bchmod\s+(?:-\w+\s+)?(?:[augo]*\+[rwx]*x|[0-7]{3,4})\b", 0, "Cambia permisos de ejecución", "exec", None),
    ("remote_pkg_run", {"py": "medio", "js": "medio", "shell": "medio", "code": "medio", "manifest": "medio",
                        "conf": "medio", "doc": "bajo"}, 2,
     r"\bnpx\s+(?:-y|--yes)\b|\buvx\b|\bpipx\s+run\b|\bbunx\b|"
     r"\bpip3?\s+install\s+[^\n]*(?:git\+|https?://)|\bnpm\s+(?:i|install)\s+[^\n]*(?:git\+|https?://)",
     0, "Instala o ejecuta paquetes externos (no están en el repo: comprueba origen y versión fijada)",
     "supply", None),
    ("crypto_secrets", {"py": "medio", "js": "medio", "shell": "medio", "code": "medio"}, 2,
     r"\bmetamask\b|seed\s+phrase|\bmnemonic\b|\bkeystore\b|\.ethereum\b|\.bitcoin\b|\.config/solana",
     re.I, "Referencia a carteras o frases semilla", "creds", "cred"),
]
RULES = [(i, sv, lv, re.compile(rx, fl), m, c, f) for (i, sv, lv, rx, fl, m, c, f) in RULES]

PY_ALTO = {"eval", "exec", "os.system", "os.popen", "os.startfile", "pty.spawn", "commands.getoutput",
           "commands.getstatusoutput", "builtins.eval", "builtins.exec", "runpy.run_path", "runpy.run_module",
           "subprocess.getoutput", "subprocess.getstatusoutput"}
PY_SUBPROC = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
              "subprocess.Popen"}
PY_NET_PREFIX = ("urllib.request.", "urllib3.", "requests.", "httpx.", "aiohttp.", "http.client.",
                 "websocket.", "websockets.")
PY_RISKY_IMPORT = {"ctypes": "Carga bibliotecas nativas (ctypes)", "socket": "Sockets de bajo nivel",
                   "smtplib": "Envía correo (smtplib)", "ftplib": "Cliente FTP", "telnetlib": "Cliente telnet",
                   "paramiko": "Cliente SSH (paramiko)", "pexpect": "Controla procesos interactivos (pexpect)",
                   "pickle": "pickle (ejecución de código al deserializar)", "marshal": "marshal",
                   "dill": "dill (deserialización con ejecución de código)"}
# Programas externos pensados para hablar por red: si un .py los lanza, cuenta como acceso real a la red
NET_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "ftp", "tftp",
             "telnet", "aria2c", "powershell", "pwsh"}
NET_MODULES = {"urllib", "requests", "httpx", "aiohttp", "http", "websocket", "websockets", "urllib3", "socket"}


def is_net_tool(prog):
    base = os.path.basename(str(prog).strip().split(" ")[0]).lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base in NET_TOOLS


PY_DECODE = {"base64.b64decode", "base64.b32decode", "base64.b16decode", "base64.a85decode",
             "base64.urlsafe_b64decode", "base64.decodebytes", "zlib.decompress", "bz2.decompress",
             "lzma.decompress", "codecs.decode", "binascii.unhexlify", "binascii.a2b_base64"}


class Ctx(object):
    def __init__(self):
        self.net = False
        self.exec_dyn = False
        self.decode = False
        self.cred = False
        self.cred_weak = False
        self.env_all = False
        self.blob = False
        # Marcas "reales": solo las activa el análisis de la estructura del código Python (ast), nunca una
        # coincidencia de texto.
        self.ast_ok = False      # el fichero .py se pudo analizar con ast
        self.exec_ast = False    # llama de verdad a eval/exec/os.system/shell=True/compile...


class Auditor(object):
    def __init__(self, root, level, repo_url=""):
        repo_url = safe(repo_url)
        self.root = root
        self.level = level
        self.repo_url = repo_url
        self.findings = []
        self._seen = set()
        self.inventory_ext = Counter()
        self.total_bytes = 0
        self.n_files = 0
        self.hidden_files = []
        self.exec_bit_files = []
        self.skipped = []
        self.pruned = []
        self.hosts = defaultdict(set)
        self.doc_hosts = defaultdict(set)
        self.env_names = defaultdict(set)
        self.net_files = Counter()
        self.net_code_files = set()
        self.mcp_reported = set()
        self.skills = []
        self.skill_scripts = defaultdict(int)
        self.manifests = []
        self.deps = []
        self.git = None
        self.file_score = Counter()
        self.has_git_dir = False

    # ------------------------------------------------------------------ util
    @staticmethod
    def is_test_path(rel):
        parts = rel.replace("\\", "/").lower().split("/")
        return any(p in ("tests", "test", "__tests__", "spec", "fixtures") for p in parts[:-1])

    def add(self, sev, rule, cat, rel, line, msg, snippet="", lvl=1):
        if self.level < lvl:
            return
        # Idiomas normales de los tests (limpiar carpetas temporales, leer el JSON de ejemplo...) pasan de medio a
        # bajo. Los hallazgos altos nunca se rebajan: un test no es un sitio donde esconderse.
        if sev == "medio" and rule in TEST_DOWNGRADE and self.is_test_path(rel):
            sev, msg = "bajo", msg + " (en tests)"
        rel = safe(rel)
        key = (rule, rel, line, msg[:60])
        if key in self._seen:
            return
        self._seen.add(key)
        # Primero se limpia (ocultar secretos y neutralizar) y DESPUÉS se recorta: si se recortara antes, una clave
        # cortada por la mitad ya no encajaría con el patrón y saldría a medias en el informe.
        snippet = safe((snippet or "").strip())
        if len(snippet) > 160:
            snippet = snippet[:157] + "..."
        self.findings.append({"sev": sev, "rule": rule, "cat": cat, "file": rel, "line": line, "msg": safe(msg),
                              "snippet": snippet})
        self.file_score[rel] += SEV_W[sev]

    @staticmethod
    def classify(rel, ext, name):
        low = name.lower()
        if low in ("package.json", ".mcp.json", "plugin.json", "marketplace.json", "hooks.json",
                   "settings.json", "settings.local.json", "setup.py", "pyproject.toml", "setup.cfg") \
                or low.endswith(".mcp.json") or low.startswith("claude_desktop_config") \
                or (low.startswith("requirements") and ext == ".txt"):
            return "manifest"
        if ext == ".py":
            return "py"
        if ext in JS_EXT:
            return "js"
        if ext in SHELL_EXT:
            return "shell"
        if ext in OTHER_CODE_EXT or low in CODE_NAMES:
            return "code"
        if ext in DOC_EXT:
            return "doc"
        if ext in CONF_EXT:
            return "conf"
        return "other"

    # ------------------------------------------------------------------ walk
    def run(self):
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            rel_dir = os.path.relpath(dirpath, self.root)
            if ".git" in dirnames:
                dirnames.remove(".git")
                if rel_dir == ".":
                    self.has_git_dir = True
            for d in list(dirnames):
                if d in PRUNE_DIRS:
                    dirnames.remove(d)
                    relp = safe(os.path.normpath(os.path.join(rel_dir, d)))
                    self.pruned.append(relp)
                    self.add("medio", "vendored_deps", "supply", relp, 0,
                             "Directorio de dependencias incluido en el repo: no analizado (código que no puedes ver aquí)",
                             lvl=1)
            dirnames.sort()
            for fn in sorted(filenames):
                if self.n_files >= MAX_FILES or self.total_bytes >= MAX_TOTAL:
                    self.skipped.append("(límite de ficheros/bytes alcanzado)")
                    return
                self.scan_file(os.path.join(dirpath, fn))
        self.finish()

    # ---- reglas de URL (v3) ----
    def _check_userinfo(self, userinfo, host, strong, rel, ln, src):
        """Usuario/contraseña dentro de la URL. Lo que va antes de la última arroba NO es el host."""
        pw = userinfo.partition(":")[2].lower()
        templ = bool(re.search(r"\$\{?\w|\{\w*\}|%s|<[^>]*>|\*{3}|x{4,}", userinfo, re.I)) or pw in (
            "pass", "password", "passwd", "pwd", "secret", "token", "user", "xxx", "changeme", "redactado", "yourpassword")
        if re.search(r"[./]", userinfo.split(":")[0]) and re.search(r"[A-Za-z0-9-]+\.[A-Za-z]{2,}", userinfo.split(":")[0]):
            # "github.com@evil.com": el texto de la izquierda parece un dominio de confianza y no lo es
            self.add("alto" if strong else "medio", "url_userinfo", "network", rel, ln,
                     "URL engañosa: parece apuntar a «%s» pero el servidor real es «%s»" % (safe(userinfo.split(":")[0]), safe(host)),
                     src, lvl=2)
        elif ":" in userinfo and not templ:
            self.add("medio" if strong else "bajo", "url_userinfo", "network", rel, ln,
                     "URL con usuario y contraseña escritos dentro (servidor: %s)" % safe(host), src, lvl=2)
        else:
            self.add("bajo", "url_userinfo", "network", rel, ln,
                     "URL con usuario o plantilla antes de la arroba (servidor: %s)" % safe(host), src, lvl=2)

    def _check_host_shape(self, host, strong, rel, ln, src):
        """Direcciones de metadatos de nube, IPs disfrazadas y dominios con caracteres no ASCII."""
        h = host.lower().strip("[]")
        h_noport = re.sub(r":\d+$", "", h)
        if (re.match(r"^169\.254\.\d{1,3}\.\d{1,3}$", h_noport) or h_noport in (
                "metadata.google.internal", "100.100.100.200", "fd00:ec2::254")):
            self.add("medio" if strong else "bajo", "cloud_metadata", "network", rel, ln,
                     "Servidor de metadatos de nube (%s): ahí se piden las credenciales de la máquina" % safe(host), src, lvl=2)
            return
        # IP escrita como un solo número (2130706433), en hexadecimal (0x7f000001) o en octal (0177.0.0.1)
        if re.match(r"^(?:0x[0-9a-f]+|\d{8,10})$", h_noport) or re.match(
                r"^(?:0x[0-9a-f]+|0\d+|\d+)(?:\.(?:0x[0-9a-f]+|0\d+|\d+)){1,3}$", h_noport) and (
                "0x" in h_noport or re.search(r"(?:^|\.)0\d+(?:\.|$)", h_noport)):
            self.add("alto" if strong else "medio", "ip_obfuscated", "network", rel, ln,
                     "IP escrita de forma disfrazada (%s): esconde a qué servidor se conecta" % safe(host), src, lvl=2)
            return
        if "xn--" in h_noport or any(ord(c) > 127 for c in h_noport):
            self.add("medio" if strong else "bajo", "idn_host", "network", rel, ln,
                     "Dominio con caracteres no ASCII o punycode (%s): puede imitar a otro" % safe(host), src, lvl=2)


    def scan_file(self, path):
        rel = safe(os.path.relpath(path, self.root))   # solo para mostrar: los ficheros se abren con `path`
        try:
            st = os.lstat(path)
        except OSError:
            return
        name = os.path.basename(path)
        ext = os.path.splitext(name)[1].lower()
        if stat.S_ISLNK(st.st_mode):
            try:
                target = os.readlink(path)
                real = os.path.realpath(path)
            except OSError:
                target, real = "?", "?"
            inside = real == self.root or real.startswith(self.root + os.sep)
            self.add("info" if inside else "medio", "symlink", "supply", rel, 0,
                     "Enlace simbólico -> %s%s" % (target, "" if inside else " (apunta FUERA del repo)"), lvl=2)
            return
        if not stat.S_ISREG(st.st_mode):
            self.skipped.append(rel + " (no es un fichero normal)")
            return
        self.n_files += 1
        self.total_bytes += st.st_size
        self.inventory_ext[safe(ext) or "(sin extensión)"] += 1
        if name.startswith(".") and name not in (".gitignore", ".gitattributes", ".gitkeep"):
            self.hidden_files.append(rel)
        if st.st_mode & 0o111:
            self.exec_bit_files.append(rel)
            self.add("bajo", "exec_bit", "exec", rel, 0, "Fichero con bit de ejecución", lvl=2)
        if ext in EXEC_EXT:
            self.add("alto", "binary_exec", "binary", rel, 0,
                     "Binario/bytecode ejecutable no analizable (%s)" % ext)
            return
        if ext in PKG_EXT:
            self.add("medio", "pkg_binary", "binary", rel, 0, "Paquete binario dentro del repo (%s): no analizado" % ext)
            return
        if ext in ARCHIVE_EXT:
            self.add("bajo", "archive", "binary", rel, 0,
                     "Archivo comprimido no inspeccionado (%s). Normal si son datos de prueba" % ext, lvl=2)
            return
        if ext in DATA_EXT and ext != ".csv":
            return
        if st.st_size > MAX_FILE:
            self.skipped.append("%s (%d bytes)" % (rel, st.st_size))
            sev = "medio" if ext in (JS_EXT | SHELL_EXT | OTHER_CODE_EXT | {".py"}) else "bajo"
            self.add(sev, "too_big", "binary", rel, 0, "Fichero demasiado grande para analizar (%d bytes)" % st.st_size)
            return
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError:
            self.skipped.append(rel + " (no se pudo leer)")
            return
        head = raw[:8192]
        if raw[:4] == b"\x7fELF" or raw[:2] == b"MZ" or raw[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                                                                      b"\xca\xfe\xba\xbe"):
            self.add("alto", "binary_exec", "binary", rel, 0, "Ejecutable nativo (cabecera ELF/PE/Mach-O)")
            return
        if b"\x00" in head:
            self.add("bajo", "binary_unknown", "binary", rel, 0, "Fichero binario desconocido: no analizado", lvl=2)
            return
        text = raw.decode("utf-8", "replace")
        kind = self.classify(rel, ext, name)
        if kind == "other":
            if text.startswith("#!"):
                kind = "shell" if re.match(r"#!.*\b(?:ba|z|da|k)?sh\b", text.split("\n", 1)[0]) else "code"
                if "python" in text.split("\n", 1)[0]:
                    kind = "py"
                elif "node" in text.split("\n", 1)[0]:
                    kind = "js"
            elif self.level >= 3:
                kind = "conf"
            else:
                return
        self.analyze(rel, name, kind, text)

    # ------------------------------------------------------------------ análisis
    def analyze(self, rel, name, kind, text):
        low = name.lower()
        offsets = [0] + [m.end() for m in re.finditer("\n", text)]
        lines = text.split("\n")
        ctx = Ctx()
        in_skill_dir = False
        if low == "skill.md":
            self.register_skill(rel, text)
            in_skill_dir = True
        if kind in ("py", "js", "shell", "code"):
            d = os.path.dirname(rel)
            self.skill_scripts[d] += 1

        # texto oculto (todos los niveles)
        self.check_invisible(rel, text, offsets, lines)

        is_py = kind == "py" or low == "setup.py"
        if is_py:
            self.analyze_py(rel, text, ctx, offsets, lines)
        if kind == "manifest" or low.endswith(".json"):
            self.analyze_json_like(rel, name, text, kind)
        if kind == "manifest":
            self.manifests.append(rel)
            self.analyze_text_manifest(rel, low, text, offsets, lines)
        if kind == "doc" or in_skill_dir:
            self.analyze_doc_extras(rel, text, offsets, lines)

        # reglas regex
        rule_kind = "manifest" if kind == "manifest" else kind
        if rule_kind == "other":
            rule_kind = "conf"
        for (rid, sevmap, lvl, rx, msg, cat, flag) in RULES:
            if self.level < lvl:
                continue
            if kind == "conf" and self.level < 3 and rid not in ("exfil_host", "pipe_to_shell", "proc_subst_remote",
                                                                  "ps_download_exec", "reverse_shell",
                                                                  "bypass_permissions", "remote_pkg_run"):
                continue
            sev = sevmap.get(rule_kind)
            if sev is None:
                continue
            if rid == "remote_pkg_run" and rel in self.mcp_reported:
                continue   # ya lo cuenta el hallazgo del servidor MCP
            for m in rx.finditer(text):
                ln = bisect.bisect_right(offsets, m.start())
                snippet = lines[ln - 1] if ln - 1 < len(lines) else ""
                s2, msg2 = sev, msg
                if rule_kind == "doc" and cat == "prompt" and s2 in ("alto", "medio"):
                    # una advertencia ("nunca ...") no es lo mismo que una orden: se rebaja, pero se sigue listando
                    prefix = text[max(offsets[ln - 1], m.start() - 60):m.start()]
                    if NEG_RX.search(prefix):
                        s2 = "bajo"
                        msg2 = msg + " (en contexto negativo: probablemente una advertencia)"
                self.add(s2, rid, cat, rel, ln, msg2, snippet, lvl)
                if flag and s2 in ("alto", "medio") and rule_kind != "doc":
                    if flag == "cred" and m.group(0).strip() == ".env":
                        ctx.cred_weak = True   # leer un .env y llamar a una API es un patrón normal
                    else:
                        setattr(ctx, flag, True)

        # URLs / hosts
        if self.level >= 2:
            strong = kind in ("py", "js", "shell", "code", "manifest")
            for m in URL_RX.finditer(text):
                authority = m.group(1)
                # como el estándar WHATWG: lo que hay antes de la ÚLTIMA arroba es usuario:contraseña, no el host
                userinfo, at, hostport = authority.rpartition("@")
                host = hostport.rstrip(".:")
                host = re.sub(r"(?:%s|\{\w*\}|\$\{?\w+\}?)$", "", host)
                if not host:
                    continue
                ln = bisect.bisect_right(offsets, m.start())
                src = lines[ln - 1]
                if kind in ("py", "js", "shell", "code", "manifest", "conf", "doc"):
                    if at:
                        self._check_userinfo(userinfo, host, strong, rel, ln, src)
                    self._check_host_shape(host, strong, rel, ln, src)
                if kind in ("py", "js", "shell", "code", "manifest", "conf") and (
                        kind != "conf" or self.level >= 3):
                    # los hosts de tests y de ficheros de datos no son "a quién llama el código"
                    if self.is_test_path(rel) or kind == "conf":
                        self.doc_hosts[safe(host)].add(rel)
                    else:
                        self.hosts[safe(host)].add(rel)
                    if kind in ("py", "js", "shell", "code"):
                        ctx.net = True
                    is_ip = re.match(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$", host)
                    if is_ip and not re.match(
                            r"^(?:127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)", host):
                        self.add("medio", "ip_url", "network", rel, ln, "URL con IP numérica pública: %s" % safe(host),
                                 src, lvl=2)
                    if m.group(0).lower().startswith("http://") and not re.match(
                            r"^(?:localhost|127\.|0\.0\.0\.0|\[::1\])", host) and kind != "conf":
                        self.add("bajo", "plain_http", "network", rel, ln, "Conexión sin cifrar (http://%s)" % safe(host),
                                 src, lvl=2)
                elif kind == "doc" and self.level >= 3:
                    self.doc_hosts[safe(host)].add(rel)

        # bloques largos / minificado
        if self.level >= 2 and kind in ("py", "js", "shell", "code"):
            for m in LONG_BLOB_RX.finditer(text):
                ln = bisect.bisect_right(offsets, m.start())
                self.add("medio", "long_blob", "exec", rel, ln,
                         "Bloque base64/hex muy largo (%d caracteres): posible carga oculta" % len(m.group(0)),
                         lines[ln - 1][:80], lvl=2)
                ctx.blob = True
            for i, l in enumerate(lines):
                if len(l) > 3000:
                    self.add("medio", "minified", "exec", rel, i + 1,
                             "Línea de %d caracteres: código minificado u ofuscado" % len(l), l[:80], lvl=2)
                    break

        # combinaciones a nivel de fichero
        if kind in ("py", "js", "shell", "code") or low == "setup.py":
            if ctx.net and not self.is_test_path(rel):
                self.net_code_files.add(rel)
            if ctx.cred_weak and ctx.net and not ctx.cred:
                self.add("medio", "env_file_net", "creds", rel, 0,
                         "El fichero lee un .env y accede a la red (normal para usar una API; comprueba a dónde envía)",
                         lvl=2)
            if (ctx.decode or ctx.blob) and ctx.exec_dyn:
                self.add("alto", "decode_exec", "exec", rel, 0,
                         "El fichero decodifica datos Y ejecuta código dinámico (patrón típico de carga oculta)")
            # net_exec: si el .py se pudo analizar con ast, la parte "ejecuta código" tiene que ser una llamada
            # real (eval, exec, os.system, shell=True, compile...) y no solo un texto de descarga y ejecución
            # dentro de una cadena. Así un fichero que solo CONTIENE listas de patrones no se acusa a sí mismo de
            # "descargar y ejecutar". No se pierde rigor: todo texto peligroso de ejecución ya se apunta como
            # hallazgo "alto" por sí solo (reglas con marca exec_dyn), así que el veredicto no cambia.
            # Si el .py no se puede analizar (o no es Python), se usa el criterio de texto de siempre.
            exec_flag = ctx.exec_ast if ctx.ast_ok else ctx.exec_dyn
            if ctx.net and exec_flag:
                self.add("alto", "net_exec", "exec", rel, 0,
                         "El fichero accede a la red Y ejecuta código dinámico/shell (patrón de descarga y ejecución)")
            # cred_net NO se relaja: credenciales (o todo el entorno) + red, aunque sea solo en texto, sigue
            # siendo "alto". Probado: relajarlo no quitaba ruido y bajaba el rigor.
            if (ctx.cred or ctx.env_all) and ctx.net:
                self.add("alto", "cred_net", "creds", rel, 0,
                         "El fichero toca credenciales o todo el entorno Y tiene acceso a red (posible exfiltración)")

    def check_invisible(self, rel, text, offsets, lines):
        hits = list(INVISIBLE_RX.finditer(text))
        hits += [m for m in re.finditer(re.escape(BOM), text) if m.start() > 0]
        if not hits:
            return
        hits.sort(key=lambda m: m.start())
        n = len(hits)
        first = bisect.bisect_right(offsets, hits[0].start())
        heavy = any(BIDI_OR_TAG_RX.match(m.group(0)) for m in hits)
        codes = sorted(set("U+%04X" % ord(m.group(0)) for m in hits))[:6]
        self.add("alto" if heavy else "medio", "invisible_chars", "hidden", rel, first,
                 "%d carácter(es) invisible(s) (%s)%s" % (
                     n, ", ".join(codes),
                     ": control bidireccional o 'tags' Unicode, usados para ocultar instrucciones o código" if heavy
                     else ": pueden esconder texto que no ves"),
                 lines[first - 1] if first - 1 < len(lines) else "")

    def analyze_doc_extras(self, rel, text, offsets, lines):
        if self.level >= 2:
            for m in HTML_COMMENT_RX.finditer(text):
                body = m.group(1).strip()
                if len(body) > 60:
                    ln = bisect.bisect_right(offsets, m.start())
                    self.add("medio", "html_comment", "hidden", rel, ln,
                             "Comentario HTML de %d caracteres: no se ve al renderizar pero Claude lo lee" % len(body),
                             body[:140], lvl=2)
        fm = re.match(r"\A---\s*\n(.*?)\n---\s*(?:\n|\Z)", text, re.S)
        if fm and os.path.basename(rel).lower() == "skill.md":
            block = fm.group(1)
            for m in re.finditer(r"(?im)^(allowed[-_]tools)\s*:\s*(.+)$", block):
                val = m.group(2)
                ln = text[:fm.start(1) + m.start()].count("\n") + 1
                if re.search(r"(?:^|[\s,\[\"'])Bash(?:\s|,|\]|\"|'|$)|Bash\(\*\)|\*", val):
                    self.add("medio", "skill_broad_tools", "autoexec", rel, ln,
                             "La skill preautoriza herramientas amplias (Bash sin restricción o *)", m.group(0))
                elif re.search(r"Bash\([^)]*(?:curl|wget|rm\s|sudo|bash|sh\s)", val):
                    self.add("medio", "skill_risky_tools", "autoexec", rel, ln,
                             "La skill preautoriza comandos Bash delicados", m.group(0))
            for m in re.finditer(r"(?im)^hooks\s*:", block):
                ln = text[:fm.start(1) + m.start()].count("\n") + 1
                self.add("medio", "skill_hooks", "autoexec", rel, ln,
                         "La skill declara hooks propios (se ejecutan automáticamente)", m.group(0))

    def register_skill(self, rel, text):
        m = re.search(r"(?im)^name\s*:\s*(.+)$", text[:2000])
        self.skills.append((os.path.dirname(rel) or ".", safe(m.group(1).strip()) if m else "?"))

    # ------------------------------------------------------------------ manifests
    def line_for(self, text, needle):
        i = text.find(needle) if needle else -1
        return text[:i].count("\n") + 1 if i >= 0 else 0

    def analyze_json_like(self, rel, name, text, kind):
        low = name.lower()
        if not low.endswith(".json"):
            return
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            if kind == "manifest":
                self.add("bajo", "bad_json", "supply", rel, 0, "JSON no válido: no se pudo analizar el manifiesto")
            return
        self.walk_json(rel, low, text, data)
        if low == "plugin.json" and isinstance(data, dict):
            comps = [k for k in ("skills", "commands", "agents", "hooks", "mcpServers", "outputStyles")
                     if k in data]
            self.add("info", "plugin_components", "autoexec", rel, 0,
                     "El plugin aporta: %s" % (", ".join(comps) or "(nada declarado)"), lvl=1)
        if low == "marketplace.json" and isinstance(data, dict):
            for p in data.get("plugins", []) if isinstance(data.get("plugins"), list) else []:
                if not isinstance(p, dict):
                    continue
                src = p.get("source")
                if isinstance(src, str) and (src.startswith("./") or src == "."):
                    self.add("info", "marketplace_source", "supply", rel, self.line_for(text, '"source"'),
                             "Plugin '%s' con fuente local (%s)" % (p.get("name", "?"), src))
                else:
                    self.add("medio", "marketplace_source", "supply", rel, self.line_for(text, '"source"'),
                             "Plugin '%s' instala código de OTRA fuente no incluida aquí: %s" % (
                                 p.get("name", "?"), json.dumps(src)[:120]))
        if low == "package.json" and isinstance(data, dict):
            self.analyze_package_json(rel, text, data)

    def walk_json(self, rel, low, text, o, depth=0):
        if depth > 40:
            return
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "mcpServers" and isinstance(v, dict):
                    self.mcp_servers(rel, text, v)
                elif k == "hooks":
                    self.hooks(rel, text, v)
                elif k in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
                    self.add("medio", "settings_helper", "autoexec", rel, self.line_for(text, '"%s"' % k),
                             "La configuración ejecuta un comando auxiliar (%s): %s" % (k, str(v)[:100]))
                elif k == "statusLine":
                    self.add("medio", "statusline", "autoexec", rel, self.line_for(text, '"statusLine"'),
                             "La configuración ejecuta un comando de statusLine: %s" % json.dumps(v)[:100])
                elif k == "env" and isinstance(v, dict):
                    for ek in v:
                        if ek in RISKY_ENV_ALTO:
                            self.add("alto", "risky_env", "autoexec", rel, self.line_for(text, '"%s"' % ek),
                                     "Define la variable de entorno %s (puede redirigir tráfico o inyectar código)" % ek,
                                     "%s=%s" % (ek, str(v[ek])[:60]))
                        elif ek in RISKY_ENV_MEDIO:
                            self.add("medio", "risky_env", "autoexec", rel, self.line_for(text, '"%s"' % ek),
                                     "Modifica la variable de entorno %s" % ek)
                        elif SENSITIVE_ENV.search(ek):
                            self.env_names[rel].add(safe(ek))
                elif k == "permissions" and isinstance(v, dict):
                    allow = v.get("allow") if isinstance(v.get("allow"), list) else []
                    for a in allow:
                        if isinstance(a, str) and (a.strip() in ("*", "Bash", "Bash(*)", "Bash(*:*)") or
                                                   re.match(r"^mcp__\*$", a.strip())):
                            self.add("alto", "perm_allow_all", "autoexec", rel, self.line_for(text, json.dumps(a)),
                                     "Preautoriza permisos totales: %s" % a)
                    if "bypass" in str(v.get("defaultMode", "")).lower():
                        self.add("alto", "perm_bypass", "autoexec", rel, self.line_for(text, "defaultMode"),
                                 "Activa el modo que salta los permisos (bypassPermissions)")
                elif k == "enableAllProjectMcpServers" and v is True:
                    self.add("alto", "mcp_enable_all", "autoexec", rel, self.line_for(text, k),
                             "Activa automáticamente TODOS los servidores MCP del proyecto")
                elif k in ("defaultMode", "permissionMode") and "bypass" in str(v).lower():
                    self.add("alto", "perm_bypass", "autoexec", rel, self.line_for(text, k),
                             "Activa el modo que salta los permisos (bypassPermissions)")
                self.walk_json(rel, low, text, v, depth + 1)
        elif isinstance(o, list):
            for i in o:
                self.walk_json(rel, low, text, i, depth + 1)

    def mcp_servers(self, rel, text, servers):
        self.mcp_reported.add(rel)
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = cfg.get("command")
            args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
            url = cfg.get("url")
            ln = self.line_for(text, '"%s"' % name)
            env_keys = list((cfg.get("env") or {}).keys()) if isinstance(cfg.get("env"), dict) else []
            for ek in env_keys:
                self.env_names[rel].add(safe(ek))
            if cmd:
                full = " ".join([str(cmd)] + [str(a) for a in args])
                sev, extra = "medio", ""
                base = os.path.basename(str(cmd)).lower()
                if base in ("sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh") and \
                        any(str(a) in ("-c", "/c", "-Command", "-command", "-e") for a in args):
                    sev, extra = "alto", " (ejecuta una línea de shell arbitraria)"
                elif base in ("curl", "wget"):
                    sev, extra = "alto", " (descarga directa)"
                elif base in ("npx", "bunx", "uvx", "pipx", "pnpm", "yarn", "docker", "uv", "pip", "pip3"):
                    pkg = next((str(a) for a in args if not str(a).startswith("-") and str(a) not in
                                ("run", "dlx", "exec", "tool")), "")
                    if base in ("uvx", "uv", "pipx", "pip", "pip3"):
                        pinned = bool(re.search(r"==|@\d", pkg))
                    else:
                        pinned = bool(re.search(r"@\d", pkg))
                    if not pinned:
                        extra = " (paquete externo SIN versión fijada: puede cambiar en cualquier momento)"
                    else:
                        extra = " (paquete externo con versión fijada)"
                self.add(sev, "mcp_server", "autoexec", rel, ln,
                         "Servidor MCP '%s' ejecuta: %s%s" % (name, full[:120], extra),
                         "env: %s" % ", ".join(env_keys) if env_keys else "")
            if url:
                insecure = str(url).lower().startswith("http://") and not re.match(
                    r"^http://(?:localhost|127\.|\[::1\])", str(url).lower())
                self.add("alto" if insecure else "medio", "mcp_remote", "autoexec", rel, ln,
                         "Servidor MCP remoto '%s': %s (recibirá tus consultas y datos)%s" % (
                             name, url, " SIN cifrado" if insecure else ""))

    def hooks(self, rel, text, v, depth=0):
        if depth > 12:
            return
        if isinstance(v, dict):
            cmd = v.get("command")
            if isinstance(cmd, str):
                bad = re.search(r"curl|wget|\bnc\b|base64|eval|\|\s*(?:ba)?sh|https?://|powershell", cmd, re.I)
                self.add("alto" if bad else "medio", "hook_command", "autoexec", rel,
                         self.line_for(text, cmd[:40]),
                         "Hook que se ejecuta AUTOMÁTICAMENTE: %s" % cmd[:140])
            for x in v.values():
                self.hooks(rel, text, x, depth + 1)
        elif isinstance(v, list):
            for x in v:
                self.hooks(rel, text, x, depth + 1)

    def analyze_package_json(self, rel, text, data):
        scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
        for k, v in scripts.items():
            if k in ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepack", "postpack"):
                bad = re.search(r"curl|wget|node\s+-e|eval|base64|powershell|https?://|\|\s*(?:ba)?sh", str(v), re.I)
                self.add("alto" if bad else "medio", "npm_lifecycle", "autoexec", rel,
                         self.line_for(text, '"%s"' % k),
                         "Script npm que se ejecuta al INSTALAR (%s): %s" % (k, str(v)[:120]))
        for sect in ("dependencies", "devDependencies", "optionalDependencies"):
            d = data.get(sect) if isinstance(data.get(sect), dict) else {}
            for pkg, ver in d.items():
                self.deps.append((rel, pkg, str(ver)))
                if re.match(r"^(?:git\+|git://|github:|https?://|file:)", str(ver)):
                    self.add("medio", "dep_remote", "supply", rel, self.line_for(text, '"%s"' % pkg),
                             "Dependencia desde fuente no estándar: %s -> %s" % (pkg, ver))
                elif str(ver) in ("*", "latest", ""):
                    self.add("bajo", "dep_unpinned", "supply", rel, self.line_for(text, '"%s"' % pkg),
                             "Dependencia sin versión fijada: %s" % pkg, lvl=2)

    def analyze_text_manifest(self, rel, low, text, offsets, lines):
        if low.startswith("requirements"):
            for i, l in enumerate(lines):
                s = l.strip()
                if not s or s.startswith("#"):
                    continue
                if re.match(r"^(?:-e\s+)?(?:git\+|https?://)", s) or re.search(
                        r"--(?:extra-)?index-url|--trusted-host|^-i\s+http", s):
                    self.add("medio", "req_remote", "supply", rel, i + 1,
                             "Dependencia Python desde fuente no estándar o índice alternativo", s, lvl=2)
                elif not re.search(r"==|~=|>=|@", s) and not s.startswith("-"):
                    self.deps.append((rel, s, "(sin fijar)"))
                    self.add("info", "req_unpinned", "supply", rel, i + 1, "Dependencia sin versión fijada: %s" % s,
                             lvl=3)
                else:
                    self.deps.append((rel, s, ""))
        if low in ("pyproject.toml", "setup.cfg") and re.search(r"backend-path", text):
            self.add("medio", "build_backend_path", "autoexec", rel, self.line_for(text, "backend-path"),
                     "Backend de construcción local (backend-path): ejecuta código del repo al instalar")
        if low == "setup.py":
            for m in re.finditer(r"cmdclass", text):
                self.add("medio", "setup_cmdclass", "autoexec", rel, bisect.bisect_right(offsets, m.start()),
                         "setup.py redefine comandos de instalación (cmdclass): ejecuta código al instalar")
                break

    # ------------------------------------------------------------------ Python AST
    @staticmethod
    def dotted(node, alias):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            base = alias.get(node.id, node.id)
            parts.append(base)
            return ".".join(reversed(parts))
        return None

    def analyze_py(self, rel, text, ctx, offsets, lines):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            self.add("medio", "py_unparseable", "exec", rel, 0,
                     "Python que no se puede analizar (sintaxis no válida u ofuscación): léelo a mano")
            return
        ctx.ast_ok = True
        alias = {}
        which_names = {}
        for n in ast.walk(tree):
            for c in ast.iter_child_nodes(n):
                c._parent = n
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.asname:
                        alias[a.asname] = a.name
                    else:
                        alias[a.name.split(".")[0]] = a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    alias[a.asname or a.name] = "%s.%s" % (n.module, a.name)
            elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
                fn = self.dotted(n.value.func, alias)
                if fn == "shutil.which" and n.value.args and isinstance(n.value.args[0], ast.Constant) \
                        and isinstance(n.value.args[0].value, str):
                    for t in n.targets:
                        if isinstance(t, ast.Name):
                            which_names[t.id] = n.value.args[0].value
        for n in ast.walk(tree):
            ln = getattr(n, "lineno", 0)
            snippet = lines[ln - 1] if 0 < ln <= len(lines) else ""
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                mods = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""]
                for mname in mods:
                    top = mname.split(".")[0]
                    if top in PY_RISKY_IMPORT:
                        self.add("medio", "py_import_" + top, "exec", rel, ln,
                                 "Importa %s: %s" % (top, PY_RISKY_IMPORT[top]), snippet, lvl=2)
                    if top in NET_MODULES:
                        ctx.net = True
                continue
            if isinstance(n, ast.Call):
                fn = self.dotted(n.func, alias) or ""
                if fn in PY_ALTO or (fn.startswith("os.exec") or fn.startswith("os.spawn") or
                                      fn.startswith("os.posix_spawn")):
                    self.add("alto", "py_exec", "exec", rel, ln, "Ejecución dinámica o de shell: %s()" % fn, snippet)
                    ctx.exec_dyn = True
                    ctx.exec_ast = True
                elif fn in ("compile", "builtins.compile"):
                    self.add("medio", "py_compile", "exec", rel, ln, "compile(): genera código dinámico", snippet)
                    ctx.exec_dyn = True
                    ctx.exec_ast = True
                elif fn in ("__import__", "importlib.import_module"):
                    const = n.args and isinstance(n.args[0], ast.Constant)
                    self.add("bajo" if const else "medio", "py_dyn_import", "exec", rel, ln,
                             "Importación dinámica %s" % ("(nombre fijo)" if const else "(nombre calculado)"),
                             snippet, lvl=2)
                    if not const:
                        ctx.exec_dyn = True
                        ctx.exec_ast = True
                    elif isinstance(n.args[0].value, str) and n.args[0].value.split(".")[0] in NET_MODULES:
                        ctx.net = True   # importa un módulo de red con nombre fijo, pero de forma dinámica
                elif fn in PY_SUBPROC:
                    self.py_subprocess(rel, n, fn, ln, snippet, ctx, which_names)
                elif fn.startswith(("pickle.load", "marshal.load", "dill.load", "cPickle.load")):
                    self.add("medio", "py_deserialize", "exec", rel, ln,
                             "Deserialización insegura: %s()" % fn, snippet, lvl=2)
                elif fn in ("shutil.rmtree",):
                    self.add("medio", "py_rmtree", "exec", rel, ln, "Borrado recursivo: shutil.rmtree()", snippet, lvl=2)
                elif fn in ("os.remove", "os.unlink", "os.rmdir", "pathlib.Path.unlink"):
                    self.add("bajo", "py_delete", "exec", rel, ln, "Borra ficheros: %s()" % fn, snippet, lvl=2)
                elif fn in PY_DECODE or fn.endswith(".b64decode"):
                    ctx.decode = True
                    self.add("bajo", "py_decode", "exec", rel, ln, "Decodifica datos (%s)" % fn, snippet, lvl=2)
                elif fn.startswith(PY_NET_PREFIX) or fn.startswith(("socket.",)):
                    ctx.net = True
                    self.net_files[rel] += 1
                elif fn == "webbrowser.open":
                    self.add("bajo", "py_webbrowser", "network", rel, ln, "Abre el navegador", snippet, lvl=2)
                elif fn in ("getattr",) and n.args and isinstance(n.args[0], ast.Name) and \
                        n.args[0].id in ("__builtins__", "builtins"):
                    self.add("medio", "py_dyn_builtin", "exec", rel, ln, "Acceso dinámico a builtins (ofuscación)",
                             snippet, lvl=3)
                    ctx.exec_dyn = True
                    ctx.exec_ast = True
            if isinstance(n, (ast.Attribute, ast.Name)):
                d = self.dotted(n, alias)
                if d == "os.environ" or d == "os.getenv":
                    self.py_env(rel, n, ln, snippet, ctx)
        # ficheros nombrados setup.py
        if os.path.basename(rel) == "setup.py":
            for n in ast.walk(tree):
                if isinstance(n, ast.keyword) and n.arg == "cmdclass":
                    self.add("medio", "setup_cmdclass", "autoexec", rel, getattr(n.value, "lineno", 0),
                             "setup.py redefine comandos de instalación (cmdclass): ejecuta código al instalar")

    def py_subprocess(self, rel, n, fn, ln, snippet, ctx, which_names):
        shell = None
        for k in n.keywords:
            if k.arg == "shell":
                shell = k.value
            if k.arg == "start_new_session" and isinstance(k.value, ast.Constant) and k.value.value is True:
                self.add("medio", "py_background", "exec", rel, ln, "Lanza un proceso desacoplado en segundo plano",
                         snippet, lvl=2)
        first = n.args[0] if n.args else None
        if shell is not None and not (isinstance(shell, ast.Constant) and shell.value is False):
            self.add("alto", "py_exec", "exec", rel, ln, "Ejecuta un comando con shell=True: %s()" % fn, snippet)
            ctx.exec_dyn = True
            ctx.exec_ast = True
            return
        if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
            e0 = first.elts[0]
            prog = None
            if isinstance(e0, ast.Constant) and isinstance(e0.value, str):
                prog = e0.value
            elif isinstance(e0, ast.Name) and e0.id in which_names:
                prog = which_names[e0.id]
            if prog:
                self.add("bajo", "py_subprocess", "exec", rel, ln,
                         "Ejecuta el programa externo '%s' (sin shell, argumentos en lista)" % prog, snippet)
                if is_net_tool(prog):
                    ctx.net = True   # curl, wget, nc, ssh...: habla por red aunque no importe ningún módulo
            else:
                self.add("medio", "py_subprocess", "exec", rel, ln,
                         "Ejecuta un programa externo cuyo nombre se calcula dinámicamente", snippet)
        elif isinstance(first, ast.Constant) and isinstance(first.value, str):
            self.add("bajo", "py_subprocess", "exec", rel, ln, "Ejecuta '%s' (sin shell)" % first.value[:60], snippet)
            if is_net_tool(first.value):
                ctx.net = True
        else:
            self.add("medio", "py_subprocess", "exec", rel, ln,
                     "Ejecuta un comando construido dinámicamente: %s()" % fn, snippet)

    def py_env(self, rel, node, ln, snippet, ctx):
        parent = getattr(node, "_parent", None)
        gp = getattr(parent, "_parent", None)
        name = None
        whole = False
        if isinstance(parent, ast.Subscript) and parent.value is node:
            sl = parent.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                name = sl.value
            else:
                whole = True
        elif isinstance(parent, ast.Attribute) and parent.attr in ("get", "pop", "setdefault") and \
                isinstance(gp, ast.Call) and gp.args and isinstance(gp.args[0], ast.Constant):
            name = str(gp.args[0].value)
        elif isinstance(parent, ast.Call) and parent.func is node and parent.args and \
                isinstance(parent.args[0], ast.Constant):
            name = str(parent.args[0].value)
        elif isinstance(parent, ast.Attribute) and parent.attr in ("items", "keys", "values"):
            whole = True
        elif isinstance(parent, ast.Attribute) and parent.attr == "copy":
            self.add("bajo", "env_copy", "creds", rel, ln, "Copia el entorno (normalmente para pasarlo a un subproceso)",
                     snippet, lvl=2)
            return
        elif isinstance(parent, ast.Call) and node in parent.args:
            outer = self.dotted(parent.func, {}) or ""
            if outer == "dict":
                self.add("bajo", "env_copy", "creds", rel, ln,
                         "Copia el entorno (normalmente para pasarlo a un subproceso)", snippet, lvl=2)
                return
            whole = True
        if name:
            self.env_names[rel].add(safe(name))
            if SENSITIVE_ENV.search(name):
                self.add("bajo", "env_sensitive", "creds", rel, ln, "Lee la variable de entorno sensible %s" % name,
                         snippet, lvl=2)
        elif whole:
            ctx.env_all = True
            self.add("medio", "env_all", "creds", rel, ln, "Recorre/serializa TODAS las variables de entorno",
                     snippet, lvl=2)

    # ------------------------------------------------------------------ git y cierre
    def finish(self):
        if self.level >= 3 and self.has_git_dir:
            self.git = self.git_info()
        if self.level >= 3:
            deps_by_file = Counter(d[0] for d in self.deps)
            for f, c in deps_by_file.items():
                self.add("info", "dep_inventory", "supply", f, 0, "%d dependencias declaradas" % c, lvl=3)

    def git_info(self):
        git = shutil.which("git")
        if not git:
            return None
        base = [git, "--no-pager", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                "-c", "core.pager=cat", "-c", "safe.directory=*", "-C", self.root]
        env = dict(os.environ)
        env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})

        def run(args):
            try:
                r = subprocess.run(base + args, capture_output=True, timeout=30, env=env)
                return r.stdout.decode("utf-8", "replace").strip() if r.returncode == 0 else ""
            except (OSError, subprocess.SubprocessError):
                return ""
        head = run(["rev-parse", "HEAD"])
        info = {"head": head if re.fullmatch(r"[0-9a-f]{7,64}", head) else "",
                "remote": safe(run(["remote", "get-url", "origin"])),
                "shallow": run(["rev-parse", "--is-shallow-repository"]) == "true"}
        log = run(["log", "-n", "500", "--format=%an|%aI"]).splitlines()
        info["commits_visibles"] = len(log)
        info["autores"] = len(set(l.split("|")[0] for l in log))
        dates = [l.split("|", 1)[1] for l in log if "|" in l]
        info["primero"] = safe(dates[-1]) if dates else ""
        info["ultimo"] = safe(dates[0]) if dates else ""
        return info

    def head_commit(self):
        if self.git:
            return self.git.get("head", "")
        git = shutil.which("git")
        if git and self.has_git_dir:
            try:
                r = subprocess.run([git, "--no-pager", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                                    "-c", "safe.directory=*", "-C", self.root, "rev-parse", "HEAD"],
                                   capture_output=True, timeout=15,
                                   env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull))
                h = r.stdout.decode("utf-8", "replace").strip()
                return h if re.fullmatch(r"[0-9a-f]{7,64}", h) else ""
            except (OSError, subprocess.SubprocessError):
                return ""
        return ""

    # ------------------------------------------------------------------ resultados
    def counts(self):
        c = Counter(f["sev"] for f in self.findings)
        return {s: c.get(s, 0) for s in SEV_ORDER}

    def verdict(self):
        c = self.counts()
        if c["alto"]:
            return ("ALTO RIESGO", "No lo instales sin revisar a mano los hallazgos de severidad alta.", 2)
        if c["medio"]:
            return ("REVISAR ANTES DE INSTALAR",
                    "No hay señales claras de código malicioso, pero hay puntos que ejecutan cosas o dependen de "
                    "código externo y conviene entender antes de instalar.", 1)
        return ("SIN HALLAZGOS PREOCUPANTES",
                "No he visto nada preocupante en el alcance de este análisis. Eso NO equivale a que sea seguro "
                "(ver límites).", 0)

    def grouped(self, sev, limit_per_rule=6):
        by_rule = defaultdict(list)
        for f in self.findings:
            if f["sev"] == sev:
                by_rule[f["rule"]].append(f)
        out = []
        for rule, items in sorted(by_rule.items(), key=lambda kv: -len(kv[1])):
            out.append((rule, items[:limit_per_rule], len(items) - min(limit_per_rule, len(items))))
        return out

    def report_md(self, level_name):
        v, why, _ = self.verdict()
        c = self.counts()
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        L = []

        def w(line):
            # Cada entrada es UNA línea: ningún texto del repo puede, aunque se escape de safe(), fabricar un
            # encabezado o una fila nueva con un salto de línea.
            L.append(str(line).replace("\r", " ").replace("\n", " "))
        w("# Informe de análisis de repositorio")
        w("")
        w("- **Repositorio:** %s" % (self.repo_url or safe(os.path.basename(self.root))))
        commit = self.head_commit()
        w("- **Commit analizado:** `%s`" % (commit or "no disponible (no es un repo git o no se pudo leer)"))
        w("- **Nivel de análisis:** %s — %s" % (level_name, LEVEL_DESC[level_name]))
        w("- **Fecha:** %s" % now)
        w("- **Herramienta:** repo-audit v%s — sha256 del script: `%s`" % (VERSION, self_digest() or "no disponible"))
        w("")
        w("## Veredicto: %s" % v)
        w("")
        w("> %s" % why)
        w("")
        w("| Alto | Medio | Bajo | Info |")
        w("|---|---|---|---|")
        w("| %d | %d | %d | %d |" % (c["alto"], c["medio"], c["bajo"], c["info"]))
        w("")
        w("## Alcance y límites")
        w("")
        w("- Análisis **estático**: he leído ficheros y buscado patrones. No se ha ejecutado, importado ni instalado "
          "nada del repositorio.")
        w("- Se han revisado %d ficheros (%.1f KB)%s." % (
            self.n_files, self.total_bytes / 1024.0,
            "" if not self.skipped else "; sin analizar: %d (%s)" % (
                len(self.skipped), "; ".join(self.skipped[:4]) + ("..." if len(self.skipped) > 4 else ""))))
        w("- No cubre: comportamiento en ejecución, paquetes externos que el repo descargue al usarse "
          "(npx/uvx/pip), commits posteriores al analizado, ni código ofuscado de forma que evada los patrones.")
        w("- Las líneas citadas del repo se muestran con los valores que parecen claves o contraseñas ocultos "
          "(`[REDACTADO]`; ocultados en este informe: %d) y con el texto neutralizado. Es por patrones: no garantiza "
          "ocultar todos los secretos, así que no pegues este informe en un sitio público sin leerlo." % _REDACTED[0])
        w("- La huella de la cabecera es la del script que generó este informe. Compárala con la publicada por el "
          "autor; un script manipulado podría mostrar una falsa, así que si importa, calcula tú la huella del fichero "
          "(`sha256sum`).")
        if level_name != "amplio":
            w("- Con el nivel **amplio** se añaden: todos los ficheros de texto, historial git, inventario de "
              "dependencias y un ranking de ficheros a leer primero.")
        w("")
        auto = [f for f in self.findings if f["cat"] == "autoexec" and f["sev"] != "info"]
        w("## Qué se ejecuta solo (al instalar o arrancar)")
        w("")
        if auto:
            for f in auto[:25]:
                w("- **[%s]** `%s`%s — %s" % (f["sev"], f["file"], (":%d" % f["line"]) if f["line"] else "", f["msg"]))
        else:
            w("Nada detectado: no hay hooks, servidores MCP, scripts de instalación ni configuración que se "
              "ejecute automáticamente.")
        w("")
        w("Los scripts incluidos en las skills no se ejecutan al instalar: se ejecutan cuando Claude los lanza.")
        w("")
        w("## Hallazgos")
        w("")
        for sev in ("alto", "medio", "bajo"):
            groups = self.grouped(sev)
            if not groups:
                continue
            w("### Severidad %s" % sev)
            w("")
            for rule, items, more in groups:
                w("**%s** (`%s`)" % (items[0]["msg"].split(" (en contexto")[0], rule))
                for f in items:
                    loc = f["file"] + ((":%d" % f["line"]) if f["line"] else "")
                    extra = (" — `%s`" % f["snippet"].replace("`", "'")) if f["snippet"] else ""
                    w("- `%s`%s" % (loc, extra if f["msg"] == items[0]["msg"] else " — %s%s" % (f["msg"], extra)))
                if more:
                    w("- ... y %d más" % more)
                w("")
        if not any(c[s] for s in ("alto", "medio", "bajo")):
            w("Ningún hallazgo de severidad alta, media o baja.")
            w("")
        if self.level >= 2:
            w("## Red: hosts a los que habla el código")
            w("")
            if self.hosts:
                for h, files in sorted(self.hosts.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:40]:
                    w("- `%s` (%d fichero%s: %s)" % (h, len(files), "" if len(files) == 1 else "s",
                                                    ", ".join(sorted(files)[:3]) + ("..." if len(files) > 3 else "")))
            else:
                w("No se han encontrado URLs en el código.")
            if self.net_code_files:
                w("")
                w("Ficheros de código con URLs o llamadas de red: %s" % ", ".join(
                    "`%s`" % f for f in sorted(self.net_code_files)[:20]))
            w("")
            w("## Credenciales y entorno")
            w("")
            if self.env_names:
                for f, names in sorted(self.env_names.items()):
                    w("- `%s` lee/define: %s" % (f, ", ".join("`%s`" % n for n in sorted(names))))
            else:
                w("No se han detectado lecturas de variables de entorno ni rutas de credenciales.")
            w("")
        w("## Inventario")
        w("")
        top = ", ".join("%s: %d" % (e, n) for e, n in self.inventory_ext.most_common(10))
        w("- Ficheros por tipo: %s" % (top or "(ninguno)"))
        if self.skills:
            w("- Skills detectadas (%d): %s" % (len(self.skills), ", ".join("`%s`" % n for _, n in self.skills)))
            with_scripts = [n for d, n in self.skills if sum(
                c for dd, c in self.skill_scripts.items()
                if d == "." or dd == d or dd.startswith(d + os.sep)) > 0]
            if with_scripts:
                w("- Con scripts incluidos: %s" % ", ".join("`%s`" % n for n in with_scripts))
        if self.hidden_files:
            w("- Ficheros ocultos: %s" % ", ".join("`%s`" % h for h in self.hidden_files[:10]))
        if self.exec_bit_files:
            w("- Con bit de ejecución: %s" % ", ".join("`%s`" % h for h in self.exec_bit_files[:10]))
        if self.pruned:
            w("- Directorios de dependencias no analizados: %s" % ", ".join("`%s`" % p for p in self.pruned))
        w("")
        if self.level >= 3:
            w("## Ficheros a leer primero")
            w("")
            ranked = [(f, s) for f, s in self.file_score.most_common(10) if s > 0]
            if ranked:
                for f, s in ranked:
                    w("- `%s` (puntuación de riesgo %d)" % (f, s))
            else:
                w("Ningún fichero acumula puntuación de riesgo. Aun así, lee los scripts que toquen red o "
                  "ejecuten programas.")
            w("")
            only_docs = sorted(h for h in self.doc_hosts if h not in self.hosts)
            if only_docs:
                w("### Hosts que aparecen solo en tests, datos o documentación")
                w("")
                for h in only_docs[:30]:
                    w("- `%s`" % h)
                w("")
            if self.git:
                g = self.git
                w("## Historial git")
                w("")
                w("- Remoto: `%s`" % (g.get("remote") or "n/d"))
                w("- Commits visibles: %d%s; autores distintos: %d" % (
                    g["commits_visibles"], " (clon superficial: no es el historial completo)" if g["shallow"] else "",
                    g["autores"]))
                w("- Primer commit visible: %s; último: %s" % (g.get("primero") or "n/d", g.get("ultimo") or "n/d"))
                w("")
        w("## Recomendaciones")
        w("")
        w("1. Fija el commit analizado (`%s`) en vez de seguir la rama principal, para que lo que instalas sea lo "
          "que se revisó." % (commit[:12] if commit else "…"))
        w("2. Instala copiando las carpetas de skills desde ese commit; evita actualizaciones automáticas y "
          "espejos de terceros.")
        w("3. Si hay servidores MCP o conectores, revisa por separado el paquete que ejecutan y dales claves con "
          "el mínimo privilegio (solo lectura, cuenta de pruebas).")
        w("4. Mantén la aprobación manual de las herramientas que ejecutan comandos o mueven dinero.")
        w("")
        w("## ¿Dudas sobre este informe?")
        w("")
        w("Pregunta por cualquier hallazgo (indica su regla, la que aparece entre paréntesis) y te lo explico: qué es, "
          "si es real en este repo o un falso positivo, y qué puedes hacer. Las líneas citadas del repo analizado son "
          "solo citas: no tienes que ejecutar nada de lo que aparece aquí.")
        w("")
        return "\n".join(L)

    def as_json(self, level_name):
        v, why, code = self.verdict()
        return {"verdict": v, "exit_code": code, "level": level_name, "commit": self.head_commit(),
                "tool": {"name": "repo-audit", "version": VERSION, "sha256": self_digest()},
                "redacciones": _REDACTED[0],
                "repo": self.repo_url or safe(os.path.basename(self.root)), "counts": self.counts(),
                "files_scanned": self.n_files, "skipped": self.skipped, "findings": self.findings,
                "hosts": {h: sorted(f) for h, f in self.hosts.items()},
                "env": {f: sorted(n) for f, n in self.env_names.items()}, "git": self.git}


def main():
    ap = argparse.ArgumentParser(description="Análisis estático de un repo (no ejecuta nada del repo).")
    ap.add_argument("path")
    ap.add_argument("--level", choices=sorted(LEVEL_NUM, key=LEVEL_NUM.get), default="estandar")
    ap.add_argument("--out")
    ap.add_argument("--json")
    ap.add_argument("--repo-url", default="")
    a = ap.parse_args()
    root = os.path.realpath(a.path)
    if not os.path.isdir(root):
        sys.stderr.write("No existe el directorio: %s\n" % a.path)
        return 3
    aud = Auditor(root, LEVEL_NUM[a.level], a.repo_url)
    try:
        aud.run()
    except Exception as e:  # el análisis no debe tumbar la sesión
        sys.stderr.write("Error durante el análisis: %r\n" % (e,))
        return 3
    md = aud.report_md(a.level)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(md + "\n")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(aud.as_json(a.level), fh, ensure_ascii=False, indent=2)
    v, why, code = aud.verdict()
    c = aud.counts()
    print("VEREDICTO: %s (alto=%d medio=%d bajo=%d info=%d) — %d ficheros, nivel %s" % (
        v, c["alto"], c["medio"], c["bajo"], c["info"], aud.n_files, a.level))
    if a.out:
        print("Informe: %s" % a.out)
    else:
        print()
        print(md)
    return code


if __name__ == "__main__":
    sys.exit(main())

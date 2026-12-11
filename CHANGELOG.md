# Changelog

## 3.0.0
- El informe ya no copia secretos: los valores que parecen claves o contraseñas salen como `[REDACTADO]`
  (por patrones; no garantiza cubrir todos los formatos).
- El texto citado del repo analizado se neutraliza (saltos de línea, caracteres de control, escritura invertida,
  HTML, enlaces) para que un repo hostil no pueda falsificar el informe.
- Las URL se leen como un navegador (lo anterior a la última arroba es usuario, no servidor). Reglas nuevas:
  `url_userinfo`, `cloud_metadata`, `ip_obfuscated`, `idn_host`.
- La cabecera del informe lleva la versión y el sha256 del script; el JSON añade `tool` y `redacciones`.
- Nueva batería de tests (`tests/`).

## 2.0.0
- `net_exec` exige una llamada real en Python (menos falsos positivos sin bajar el rigor).
- README que explica por qué la skill sale "ALTO RIESGO" al analizarse a sí misma.
- `SHA256SUMS` de los ficheros de la skill.

## 1.0.0
- Primera versión: tres niveles (básico, estándar, amplio), informe con veredicto.

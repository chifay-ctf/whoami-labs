# POLYGLOT — Writeup de auditoría blackbox

**Autor:** chifay  
**Laboratorio:** POLYGLOT · Whoami-Labs  
**Fecha:** 17 de diciembre de 2026

Writeup de una auditoría blackbox sobre el laboratorio **POLYGLOT**: bypass de autenticación mediante SQL Injection y evasión de WAF, carga de un archivo políglota JPEG+PHP, explotación de LFI para obtener RCE y escalada de privilegios mediante un binario SUID.

## Contenido

- [`WRITEUP_POLYGLOT.md`](WRITEUP_POLYGLOT.md) — Writeup completo en Markdown.
- [`WRITEUP_POLYGLOT.html`](WRITEUP_POLYGLOT.html) — Versión HTML autocontenida.
- [`WRITEUP_POLYGLOT.pdf`](WRITEUP_POLYGLOT.pdf) — Informe en PDF.
- `evidence/` — Capturas de terminal Kali utilizadas como evidencia visual.
- `polyglot_shell.jpg` — Archivo políglota JPEG+PHP empleado en la explotación.
- `rce.sh` — Envoltorio de ejecución remota vía LFI.

> Las banderas y credenciales encontradas han sido redactadas en el texto y difuminadas en las capturas para esta publicación.

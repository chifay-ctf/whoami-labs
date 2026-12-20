# BASTION CHAIN — Writeup público (versión sanitizada)

Auditoría de seguridad black-box del laboratorio **BASTION CHAIN** (Whoami-Labs), objetivo inicial `10.10.2.10`, realizada el **20 de diciembre de 2026** por **chifay**.

> Esta es una versión pública sanitizada. Las contraseñas obtenidas y el valor interno de la flag fueron reemplazados por `[REDACTED]` y `PivotLabs{...}` en el texto, y difuminados en las capturas de evidencia. Se excluyeron capturas sin recortar, logs con secretos y scripts con credenciales.

## Resultado

- **Flag:** `PivotLabs{...}` (valor interno redactado)
- **Cadena:** `Kali (10.10.2.1)` → `www (10.10.2.10)` → `bastion (10.10.2.20 / 10.10.3.20)` → `secure (10.10.3.30)`
- **Vulnerabilidades clave:** LFI en `index.php?page=`, clave privada SSH de `webops` legible por `www-data`, credenciales en texto plano en `~/.inventory` y `~/.next`, y `sudo (ALL) NOPASSWD: ALL` para `auditor`.

## Contenido

| Archivo | Descripción |
|---|---|
| `BASTION_CHAIN_Writeup.pdf` | Informe completo en PDF (A4) con evidencias visuales |
| `BASTION_CHAIN_Writeup.md` | Fuente del informe en Markdown (versión pública sanitizada) |
| `BASTION_CHAIN_Writeup.html` | Versión HTML con estilos |
| `evidencias/evidencia_1_recon_lfi.png` | Captura Kali: reconocimiento, LFI y exfiltración de la clave SSH |
| `evidencias/evidencia_2_www_bastion.png` | Captura Kali: acceso a `www`, `.inventory`, túnel y `.next` (credenciales difuminadas) |
| `evidencias/evidencia_3_red_interna_secure.png` | Captura Kali: descubrimiento de `10.10.3.0/24` y acceso a `secure` (contraseñas difuminadas) |
| `evidencias/evidencia_4_privesc_flag.png` | Captura Kali: `sudo -l`, escalada a root y flag (contraseñas y flag difuminadas) |
| `evidencias/validacion_flag.png` | Captura de validación de la flag en la plataforma (valor interno difuminado) |

> Las credenciales y la flag pertenecen al entorno de laboratorio. En un entorno real deben rotarse y tratarse como información sensible.

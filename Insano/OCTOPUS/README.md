# OCTOPUS — Auditoría de seguridad

**Auditor:** chifay  
**Objetivo:** `172.17.0.2` (host `octopus`)  
**Resultado:** Compromiso total del host  
**Flag:** `Octopus{REDACTED}`

## Cadena de explotación

1. **SSTI ERB en FerreMax (puerto 80).** El parámetro oculto `notificacion` de `/search` se evalúa como plantilla ERB y permite ejecutar comandos como `ferremax` (uid 1000).
2. **Escalada local por SUID.** El binario `/usr/local/bin/sysaudit` (modo `4755`, propietario `root`) lee archivos como `root` e interpola la ruta en una orden de shell. La inyección de comandos permitió obtener una shell con euid `0` y leer `/root/flag.txt`.
3. **Hallazgo adicional.** El servicio FTP permite acceso anónimo y expone archivos del proyecto en `/pub`.

## Informe

- [Informe en PDF](informe/informe_octopus.pdf)
- [Informe en Markdown](informe/informe_octopus.md)
- [Capturas de terminal](screenshots/)

## Evidencias destacadas

| Archivo | Contenido |
|---|---|
| `screenshots/01_nmap_full.png` | Escaneo completo de puertos |
| `screenshots/04_ffuf_param.png` | Descubrimiento de `notificacion` |
| `screenshots/05_ssti.png` | Confirmación de SSTI y ejecución de comandos |
| `screenshots/06_revshell.png` | Shell como `ferremax` |
| `screenshots/08_suid_sysaudit.png` | Análisis del binario SUID |
| `screenshots/09_privesc.png` | Escalada a euid `0` |
| `screenshots/10_flag.png` | Shell de root y flag redactada |
| `screenshots/12_ftp_anon.png` | Acceso anónimo al FTP |

> **Publicación sanitizada.** La flag se muestra como `Octopus{REDACTED}` y el hash de la flag fue redactado. En las capturas se recortó el footer de la terminal y se difuminó el contenido sensible de la flag.

Los artefactos temporales creados en el host durante la prueba de concepto (`/tmp/rootbash`, `/tmp/pwned_id.txt` y `/tmp/octopus_flag.txt`) fueron eliminados al finalizar la revisión. El binario SUID `sysaudit` no se modificó.

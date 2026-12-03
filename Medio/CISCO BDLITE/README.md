# CISCO BDLITE — Writeup de auditoría

Auditoría del laboratorio **Whoami-Labs — CISCO BDLITE (SQL Injection)**.

- **Objetivo:** `172.17.0.2`
- **Fecha:** 2026-12-02
- **Autor:** chifay
- **Entorno:** Kali GNU/Linux Rolling 2026.4 + contenedor Docker local
- **Informe completo:** [`INFORME-AUDITORIA.md`](INFORME-AUDITORIA.md)

> **Nota de publicación:** las flags y credenciales obtenidas se han redactado.
> En las capturas se ha difuminado el interior de las flags y las contraseñas.
> Los registros completos se conservan en privado.

## Resumen

La aplicación **BDLITE** expone un portal administrativo por HTTP y un servicio
SSH. El acceso inicial se obtuvo mediante fuerza bruta contra `/login.php` con
un subconjunto de `rockyou.txt`. Una vez autenticado, el buscador de activos
(`/assets.php?search=`) es vulnerable a **SQL Injection** de tipo UNION, lo que
permite leer toda la base de datos SQLite: usuarios, activos y la tabla de
secretos `vault_secrets`.

| Hallazgo | Severidad |
|---|---|
| SQL Injection (UNION) en `assets.php?search=` | **Crítica** |
| Credenciales administrativas débiles | **Crítica** |
| Contraseñas en texto plano en SQLite | Alta |
| Secretos/flags en la BD y en el panel | Alta |
| Sin protección contra fuerza bruta | Alta |
| Login sobre HTTP sin cifrar | Alta |
| Cookie sin `HttpOnly`/`Secure`/`SameSite` | Media |
| Fijación de sesión (sin regeneración de ID) | Media |
| SSH con autenticación por contraseña | Media |
| Errores SQL expuestos | Baja |
| Cabeceras de seguridad ausentes | Baja |

## Cadena de ataque

1. **Reconocimiento:** `nmap` identifica SSH/22 y HTTP/80; `whatweb` y
   `gobuster` revelan `login.php`, `dashboard.php` y `assets.php`.
2. **Acceso inicial:** `hydra` con las primeras 5000 entradas de `rockyou.txt`
   obtiene credenciales válidas de `admin`.
3. **Login:** el portal devuelve una sesión autenticada y muestra una flag.
4. **SQLi:** el parámetro `search` de `assets.php` permite inyectar
   `UNION SELECT` y leer cualquier tabla.
5. **Exfiltración:** se enumeran `sqlite_master`, `assets`, `users` y
   `vault_secrets`; se obtienen las flags y credenciales en texto plano.
6. **Confirmación:** `sqlmap` valida la inyección y vuelca `vault_secrets`.

## Flags

```text
CISCO_BDLITE{REDACTADO}   # dashboard.php
CISCO_BDLITE{REDACTADO}   # assets (FLAG-06)
CISCO_BDLITE{REDACTADO}   # vault_secrets (final)
```

## Capturas

### 01 — Reconocimiento

`nmap`, `whatweb` y `gobuster`.

![Reconocimiento](screenshots/01_recon.png)

### 02 — Acceso inicial

`hydra`, login y flag del panel. La contraseña y el interior de la flag están
difuminados.

![Acceso](screenshots/02_acceso.png)

### 03 — SQL Injection manual

Enumeración de tablas y extracción de flags mediante `UNION SELECT`.

![SQLi manual](screenshots/03_sqli.png)

### 04 — Confirmación con sqlmap

`sqlmap` confirma la inyección y vuelca `vault_secrets`.

![sqlmap](screenshots/04_sqlmap.png)

## Contenido

```text
.
├── INFORME-AUDITORIA.md
├── README.md
├── evidence/
│   ├── nmap_full.txt
│   ├── whatweb.txt
│   ├── gobuster.txt
│   ├── nikto.txt
│   ├── hydra.txt
│   ├── sqli_manual.txt
│   ├── sqli_errors.txt
│   ├── sqlmap_vault.txt
│   ├── sqlmap_users.txt
│   ├── ssh_auth.txt
│   ├── headers_index.txt
│   ├── headers_login.txt
│   ├── session_fixation.txt
│   ├── flags.txt
│   └── source/
└── screenshots/
    ├── 01_recon.png
    ├── 02_acceso.png
    ├── 03_sqli.png
    └── 04_sqlmap.png
```

## Nota

La URL oficial del laboratorio devolvió HTTP 404 durante la auditoría. El
análisis se realizó sobre el despliegue local (`startlab.sh` + imagen Docker).
Todas las pruebas se ejecutaron en un entorno autorizado y con fines
formativos.

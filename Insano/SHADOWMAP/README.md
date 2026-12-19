# Auditoría de Seguridad — SHADOWMAP

**Laboratorio:** Whoami-Labs — SHADOWMAP  
**Dificultad:** Insane  
**Fecha de ejecución:** 19 de diciembre de 2026  
**Autor:** chifay  
**Modalidad:** Blackbox (interacción exclusiva con los servicios expuestos y el entorno atacante provisto)  
**Red del escenario:** `10.30.3.0/24`  
**Dominio objetivo:** `whoami-corp.local`  
**Host web objetivo:** `10.30.3.20` (`www.whoami-corp.local`)  
**Acceso inicial:** SSH `pentester@127.0.0.1 -p 2222`  
**Marcos de referencia:** MITRE ATT&CK T1046 (Network Service Discovery) · NIST NICE PR-VAM-001 (Vulnerability Assessment Analyst)

> **Nota de publicación:** los secretos hallados durante la auditoría (credenciales SSH halladas y valor de la flag final) se muestran redactados en este documento; las capturas de pantalla correspondientes (figuras 11 a 13) tienen esas zonas difuminadas.

---

## Resumen ejecutivo

Se realizó una auditoría de caja negra sobre el laboratorio **SHADOWMAP**, partiendo del contenedor atacante accesible por SSH en `127.0.0.1:2222`. La enumeración abarcó descubrimiento de hosts, transferencia de zona DNS, consultas WHOIS internas, análisis de servicios web y FTP, escaneo completo de puertos TCP, detección de versiones y sistema operativo, y acceso inicial al host web mediante fuerza bruta de credenciales SSH.

La superficie del host web `10.30.3.20` quedó expuesta en tres servicios: **FTP (21)**, **SSH (22)** y **HTTP (80)**. El servidor web es **nginx 1.24.0 (Ubuntu)** y el sistema es **Ubuntu 24.04.4 LTS**. El servidor DNS interno permitió una transferencia de zona completa (`AXFR`), revelando todos los subdominios e IPs internas. El servidor FTP permitió acceso anónimo y la descarga de notas operativas del laboratorio. El servicio SSH del host web aceptó las credenciales `auditor:<REDACTADO>` tras una prueba de fuerza bruta de solo 81 combinaciones, otorgando acceso no privilegiado al objetivo.

La flag final del laboratorio fue construida a partir de los siete segmentos medidos y validada correctamente con el validador local:

```text
SHADOWMAP{REDACTADO}
```

| Segmento | Valor | Evidencia principal |
|---|---|---|
| `subdomains` | `17` | 17 subdominios resolubles de `whoami-corp.local` |
| `iana` | `4242` | `Registrar IANA ID: 4242` en el WHOIS interno |
| `webtech` | `nginx` | Cabecera `Server: nginx/1.24.0 (Ubuntu)` |
| `openports` | `3` | 3 puertos TCP abiertos en `10.30.3.20`: `21, 22, 80` |
| `hosts` | `5` | 5 hosts activos en `10.30.3.0/24` |
| `os` | `linux` | `Service Info: OS: Linux` y detección de SO por Nmap |
| `distro` | `ubuntu` | Banner SSH/HTTP y `/etc/os-release` en el objetivo |

> **Flag final:** `SHADOWMAP{REDACTADO}`

---

## 1. Alcance y metodología

### 1.1 Alcance autorizado

El alcance autorizado corresponde a la red interna del laboratorio `10.30.3.0/24`, excluyendo el gateway `10.30.3.1`, tal como se documenta en la nota interna `scope.txt` obtenida mediante FTP anónimo. El punto de partida es el contenedor atacante (`10.30.3.50`, hostname `attacker`), accesible desde la estación Kali mediante el reenvío SSH publicado en `127.0.0.1:2222`.

### 1.2 Metodología

La auditoría siguió un flujo de reconocimiento y explotación de superficie:

1. Acceso al entorno atacante y lectura del briefing y notas del laboratorio.
2. Enumeración DNS y OSINT del dominio `whoami-corp.local` (fuerza bruta de subdominios, transferencia de zona, WHOIS interno y `security.txt`).
3. Descubrimiento de hosts activos y mapeo de puertos en la red `10.30.3.0/24`.
4. Escaneo completo de puertos TCP, detección de servicios/versiones y huella del sistema operativo.
5. Enumeración web y FTP (cabeceras, `robots.txt`, `sitemap.xml`, acceso anónimo y transferencia en modo activo).
6. Obtención de acceso inicial no privilegiado al host web mediante fuerza bruta SSH con las listas provistas en el entorno atacante.
7. Enumeración post-explotación, verificación de vectores de escalada y construcción/validación de la flag.

Todas las acciones se ejecutaron desde la terminal Kali y el contenedor atacante. Las evidencias visuales corresponden a capturas de pantalla de la terminal durante la ejecución real de los comandos.

---

## 2. Acceso inicial al entorno atacante

La estación Kali se conectó al entorno atacante mediante el puerto SSH publicado en `127.0.0.1:2222` con el usuario `pentester` y la contraseña `osint`.

```bash
sshpass -p osint ssh -p 2222 pentester@127.0.0.1
id; hostname; pwd
```

Resultado relevante:

```text
uid=1001(pentester) gid=1001(pentester) groups=1001(pentester)
attacker
/home/pentester
```

![Acceso inicial por SSH al contenedor atacante](evidencias/01_acceso_inicial_ssh.png)

*Figura 1. Acceso inicial al entorno atacante `pentester@127.0.0.1 -p 2222` y verificación de identidad.*

El entorno atacante es un contenedor Ubuntu 24.04.4 LTS con la dirección `10.30.3.50` y salida hacia la red interna del escenario. El usuario `pentester` dispone de privilegios `sudo` sin contraseña, lo que permite ejecutar herramientas de red como `nmap -O` (requiere privilegios para la detección de sistema operativo).

### 2.1 Briefing y notas del laboratorio

Se revisó el briefing operativo y las notas de apoyo incluidas en el entorno atacante:

```bash
cat ~/BRIEF.txt
ls ~/notes
```

El briefing define el formato exacto de la flag:

```text
SHADOWMAP{subdomains_iana_webtech_openports_hosts_os_distro}
```

Las notas del directorio `~/notes/` detallan qué medir y con qué herramientas en cada caso:

- `01_subdomains.txt` — subdominios resolubles (registros A o CNAME), usando `Domain_OSINT.sh` o `dig` contra el resolver interno `10.30.3.10`.
- `02_iana.txt` — Registrar IANA ID consultado por `whois -h whois.whoami-corp.local whoami-corp.local` y `/.well-known/security.txt`.
- `03_webtech.txt` — tecnología del servidor web mediante `curl -I` y `nmap -sV -p 80`.
- `04_openports.txt` — cantidad de puertos TCP abiertos en `10.30.3.20`, con `nmap -sT`, `dmitry -pb` o revisando `ftp://10.30.3.20/pub/`.
- `05_hosts.txt` — hosts vivos en la red, con `nmap -sn 10.30.3.0/24 --exclude 10.30.3.1`, `Attack_Surface_Mapping.py` y `scope.txt` vía FTP anónimo.
- `06_os.txt` — familia del sistema operativo mediante `sudo nmap -O` y `nmap -sV`.
- `07_distro.txt` — distribución o banner del objetivo mediante banners de SSH/FTP y `nmap -sV`.

![Briefing y notas del laboratorio](evidencias/02_briefing_notas.png)

*Figura 2. Briefing operativo y listado de notas del laboratorio.*

---

## 3. Enumeración DNS y OSINT del dominio

### 3.1 Subdominios resolubles

Se ejecutó el script provisto `Domain_OSINT.sh`, que consulta el resolver configurado en el contenedor (`127.0.0.11`, reenviado al DNS interno `10.30.3.10`), recorre la wordlist `subdomains.txt` y genera el archivo `domain_info_whoami-corp.local.txt`.

```bash
cd ~/Scripts/Module_3
./Domain_OSINT.sh whoami-corp.local > /tmp/dns_osint.log
sed -n '/=== Subdomains ===/,/=== WHOIS Lookup ===/p' domain_info_whoami-corp.local.txt
sed -n '/=== Subdomains ===/,/=== WHOIS Lookup ===/p' domain_info_whoami-corp.local.txt | grep -c 'whoami-corp.local'
```

Resultado del conteo: **17 subdominios resolubles**.

| # | Subdominio | Tipo | Destino |
|---|---|---|---|
| 1 | `www.whoami-corp.local` | A | `10.30.3.20` |
| 2 | `portal.whoami-corp.local` | A | `10.30.3.20` |
| 3 | `demo.whoami-corp.local` | A | `10.30.3.20` |
| 4 | `api.whoami-corp.local` | A | `10.30.3.20` |
| 5 | `dev.whoami-corp.local` | A | `10.30.3.20` |
| 6 | `backup.whoami-corp.local` | A | `10.30.3.20` |
| 7 | `intranet.whoami-corp.local` | A | `10.30.3.20` |
| 8 | `support.whoami-corp.local` | CNAME | `portal.whoami-corp.local` → `10.30.3.20` |
| 9 | `cdn.whoami-corp.local` | CNAME | `www.whoami-corp.local` → `10.30.3.20` |
| 10 | `mail.whoami-corp.local` | A | `10.30.3.25` |
| 11 | `smtp.whoami-corp.local` | A | `10.30.3.25` |
| 12 | `ftp.whoami-corp.local` | A | `10.30.3.20` |
| 13 | `ssh.whoami-corp.local` | A | `10.30.3.20` |
| 14 | `whois.whoami-corp.local` | A | `10.30.3.35` |
| 15 | `vpn.whoami-corp.local` | A | `10.30.3.40` |
| 16 | `old-vpn.whoami-corp.local` | A | `10.30.3.41` |
| 17 | `files.whoami-corp.local` | A | `10.30.3.42` |

Los registros `ns1` y `ns2` (`10.30.3.10`) y el registro `_dmarc` no forman parte de la cuenta de subdominios del script, pero se confirman en la transferencia de zona.

![Subdominios resolubles y conteo](evidencias/03_dns_subdominios.png)

*Figura 3. Salida de `Domain_OSINT.sh`: sección de subdominios y conteo de 17 entradas resolubles.*

### 3.2 Transferencia de zona DNS (AXFR)

El servidor DNS interno `10.30.3.10` permite transferencia de zona completa a cualquier cliente. Se ejecutó:

```bash
dig @10.30.3.10 axfr whoami-corp.local +noall +answer
```

La transferencia devuelve todos los registros de la zona: `SOA`, `A`, `NS`, `MX`, `TXT` (SPF), `_dmarc`, los subdominios y sus direcciones internas, incluyendo `vpn`, `old-vpn` y `files` que apuntan a `10.30.3.40`, `10.30.3.41` y `10.30.3.42`.

![Transferencia de zona DNS](evidencias/04_dns_axfr.png)

*Figura 4. Transferencia de zona completa (`AXFR`) permitida desde el contenedor atacante.*

**Impacto:** la zona DNS revela la totalidad del inventario interno de nombres y direcciones, facilitando el mapeo de activos, la identificación de servicios internos y la planificación de ataques posteriores.

### 3.3 WHOIS interno e `security.txt`

El dominio publica un archivo `/.well-known/security.txt` que indica el servidor WHOIS interno (`whois.whoami-corp.local`, puerto 43) y la consulta recomendada. Se ejecutó:

```bash
whois -h whois.whoami-corp.local whoami-corp.local
curl -s http://www.whoami-corp.local/.well-known/security.txt
```

El registro WHOIS devuelve, entre otros campos:

```text
Domain Name: WHOAMI-CORP.LOCAL
Registry Domain ID: SHADOWMAP-20260704
Registrar: Whoami Labs Training Registrar
Registrar IANA ID: 4242
Registrant Organization: Whoami Corp
Registrant Country: CO
Name Server: NS1.WHOAMI-CORP.LOCAL
Name Server: NS2.WHOAMI-CORP.LOCAL
DNSSEC: unsigned
```

El valor del segmento `iana` es **`4242`**. El archivo `security.txt` también revela el contacto de seguridad, la fecha de expiración y comentarios internos que guían la consulta del IANA ID.

![WHOIS interno y security.txt](evidencias/05_whois_iana_securitytxt.png)

*Figura 5. Consulta WHOIS interna con `Registrar IANA ID: 4242` y contenido de `/.well-known/security.txt`.*

---

## 4. Descubrimiento de hosts y superficie de ataque

### 4.1 Descubrimiento con Nmap

```bash
nmap -sn 10.30.3.0/24 --exclude 10.30.3.1
```

Resultado: **5 hosts activos** en la red (excluyendo el gateway `10.30.3.1`):

| Host | Nombre resuelto | Rol observado |
|---|---|---|
| `10.30.3.10` | `shadowmap-dns.shadowmap_net` | Resolver DNS interno (BIND) |
| `10.30.3.20` | `shadowmap-target.shadowmap_net` | Host web objetivo (`www.whoami-corp.local`) |
| `10.30.3.25` | `shadowmap-mail-storage.shadowmap_net` | Servicios de correo/almacenamiento |
| `10.30.3.35` | `shadowmap-whois.shadowmap_net` | Servicio WHOIS interno |
| `10.30.3.50` | `attacker` | Contenedor atacante |

Los nombres `vpn`, `old-vpn` y `files` existen en DNS (`10.30.3.40`, `10.30.3.41`, `10.30.3.42`), pero esos hosts no responden al descubrimiento ICMP/TCP (puertos filtrados) y no cuentan como hosts activos.

### 4.2 Mapeo de superficie con `Attack_Surface_Mapping.py`

```bash
python3 Attack_Surface_Mapping.py 10.30.3.0/24 --exclude 10.30.3.1 --timeout 0.3
```

Resultado:

```text
10.30.3.10 53
10.30.3.20 21,22,80
10.30.3.25 25
10.30.3.35 43
10.30.3.50 22
Active hosts: 5
```

Ambas herramientas coinciden: **5 hosts activos**. La obtención de `scope.txt` por FTP anónimo (ver sección 6.2) confirma las reglas de conteo: rango `10.30.3.0/24`, excluir únicamente el gateway `10.30.3.1` y contar todos los hosts vivos por descubrimiento ICMP/TCP.

![Hosts activos en la red interna](evidencias/06_hosts_activos.png)

*Figura 6. Descubrimiento de hosts con Nmap y mapeo de puertos con `Attack_Surface_Mapping.py`: 5 hosts activos.*

---

## 5. Escaneo de puertos, servicios y sistema operativo

### 5.1 Escaneo completo de puertos TCP

```bash
nmap -p- -T4 --min-rate 2000 10.30.3.20
```

Se escanearon los 65.535 puertos TCP del host web. El resultado muestra **3 puertos abiertos**:

| Puerto | Estado | Servicio | Versión detectada |
|---|---|---|---|
| `21/tcp` | open | ftp | `vsftpd 2.0.8 or later` (banner `STAT`: `vsFTpd 3.0.5`) |
| `22/tcp` | open | ssh | `OpenSSH 9.6p1 Ubuntu 3ubuntu13.16 (Ubuntu Linux; protocol 2.0)` |
| `80/tcp` | open | http | `nginx 1.24.0 (Ubuntu)` |

El segmento `openports` corresponde a la cantidad de puertos TCP abiertos en el host web: **`3`**.

### 5.2 Detección de versiones y huella del sistema operativo

```bash
nmap -sV -p 21,22,80 10.30.3.20
sudo nmap -O -p 21,22,80 10.30.3.20
```

`nmap -sV` reporta:

```text
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

Los banners de SSH (`OpenSSH ... Ubuntu ...`) y HTTP (`nginx/1.24.0 (Ubuntu)`) identifican la distribución **Ubuntu**. La detección de SO por Nmap (`-O`) es coherente y arroja estimaciones agresivas de Linux (`Linux 5.3 - 5.4 (97%)`, entre otras), aunque advierte que no hay una coincidencia exacta por las condiciones del contenedor.

Con los datos de servicio y la confirmación posterior mediante `/etc/os-release` en el host comprometido (sección 7.2), los segmentos quedan determinados como:

- `os` = **`linux`**
- `distro` = **`ubuntu`**

![Escaneo completo y detección de versiones](evidencias/07_puertos_servicios.png)

*Figura 7. Escaneo completo de puertos TCP (3 abiertos) y detección de versiones de servicio.*

![Detección de sistema operativo con Nmap](evidencias/08_os_detection.png)

*Figura 8. Detección de sistema operativo con `sudo nmap -O`: estimaciones Linux coherentes con los banners Ubuntu.*

---

## 6. Enumeración web y FTP

### 6.1 Servicio web (nginx)

El portal `http://www.whoami-corp.local/` es servido por `nginx/1.24.0 (Ubuntu)`. La cabecera `Server` y la página por defecto confirman la tecnología web. También se enumeraron los archivos de reconocimiento publicados:

```bash
curl -sI http://www.whoami-corp.local/
curl -s http://www.whoami-corp.local/robots.txt
curl -s http://www.whoami-corp.local/sitemap.xml
```

Hallazgos relevantes:

- `Server: nginx/1.24.0 (Ubuntu)` confirma `webtech` = **`nginx`** y la distribución Ubuntu.
- `robots.txt` anuncia `/archive/`, `/dev/` y `/private/` como rutas deshabilitadas; todas respondieron `404 Not Found` al ser verificadas.
- `sitemap.xml` referencia `http://api.whoami-corp.local/v1/status`, que también respondió `404 Not Found` (y el resto de hosts virtuales devuelve la misma página estática).
- `/.well-known/security.txt` ya fue revisado en la sección 3.3.

![Tecnología web y archivos de reconocimiento](evidencias/09_webtech_nginx.png)

*Figura 9. Cabeceras HTTP (`Server: nginx/1.24.0 (Ubuntu)`), `robots.txt` y `sitemap.xml`.*

### 6.2 FTP anónimo y nota de alcance

El servicio FTP en `10.30.3.20:21` permite autenticación anónima. La configuración observada en el servidor deshabilita el modo pasivo (`pasv_enable=NO`), por lo que las transferencias deben realizarse en modo activo. Con `curl`:

```bash
curl -s --ftp-port - ftp://10.30.3.20/pub/scope.txt
curl -s --ftp-port - ftp://10.30.3.20/pub/readme.txt
```

El directorio `/pub` contiene dos archivos de texto:

- `scope.txt`: confirma el rango autorizado `10.30.3.0/24`, la exclusión del gateway `10.30.3.1`, que deben contarse solo hosts vivos (descubrimiento ICMP/TCP) y las herramientas de referencia (`nmap -sn`, `Attack_Surface_Mapping.py`).
- `readme.txt`: indica que se documenten los servicios TCP abiertos en el host web y que se reporte únicamente el **conteo** de puertos abiertos.

La prueba de escritura (`STOR`) fue rechazada (`550 Permission denied`), de modo que el acceso anónimo es de solo lectura.

![Acceso anónimo por FTP y nota de alcance](evidencias/10_ftp_anonimo_scope.png)

*Figura 10. Descarga de `scope.txt` y `readme.txt` mediante FTP anónimo en modo activo.*

### 6.3 Otros servicios del segmento

Durante la enumeración se identificaron servicios adicionales en los hosts de apoyo, útiles para comprender la superficie completa del escenario:

- **`10.30.3.10:53` (DNS):** BIND `9.18.39-0ubuntu0.24.04.5 (Ubuntu Linux)`. Permite `AXFR` (ver sección 3.2).
- **`10.30.3.25:25` (SMTP):** banner `220 storage relay ready`; responde `250 storage.local` a `EHLO`, y acepta `VRFY`, `EXPN`, `MAIL FROM`, `RCPT TO` y `DATA` con `250 ok`.
- **`10.30.3.25:8080` (HTTP):** servidor `storage-mock` que responde `storage relay online` a cualquier ruta consultada. Este puerto no aparece en el escaneo por defecto de `Attack_Surface_Mapping.py` (que solo analiza `1-1024`) y se identificó mediante el escaneo completo de puertos.
- **`10.30.3.35:43` (WHOIS):** devuelve el registro estático de `WHOAMI-CORP.LOCAL` (IANA ID `4242`) para cualquier consulta.

Estos servicios no modifican el conteo de puertos del host web (`10.30.3.20`), que permanece en **3**, pero amplían la superficie de reconocimiento del segmento.

---

## 7. Acceso inicial al objetivo y post-explotación

### 7.1 Fuerza bruta de credenciales SSH

El entorno atacante incluye listas de apoyo `users.txt` (9 usuarios) y `passwords.txt` (9 contraseñas). Se realizó una prueba de contraseñas por diccionario contra el servicio SSH de `10.30.3.20`:

```bash
hydra -L users.txt -P passwords.txt -t 4 -f ssh://10.30.3.20
```

Hydra encontró un par válido tras **81 intentos** (9 × 9) en aproximadamente 21 segundos:

```text
[22][ssh] host: 10.30.3.20   login: auditor   password: <REDACTADO>
```

Con las credenciales obtenidas se inició sesión interactiva en el objetivo:

```bash
ssh auditor@10.30.3.20
# Contraseña: <REDACTADO>
```

El login fue exitoso y mostró el banner de bienvenida de Ubuntu 24.04.4 LTS con el prompt `auditor@target:~$`.

![Fuerza bruta SSH y acceso al objetivo](evidencias/11_acceso_target_hydra.png)

*Figura 11. Obtención de credenciales `auditor:<REDACTADO>` mediante Hydra e inicio de sesión SSH en `10.30.3.20`.*

### 7.2 Enumeración post-explotación

Dentro del host comprometido se ejecutaron las siguientes comprobaciones:

```bash
id; hostname; head -n 6 /etc/os-release; ss -tln
echo '<REDACTADO>' | sudo -S -l
```

Resultados destacados:

```text
uid=1001(auditor) gid=1001(auditor) groups=1001(auditor)
target
PRETTY_NAME="Ubuntu 24.04.4 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.4 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
```

- **Sistema operativo:** Ubuntu 24.04.4 LTS (Noble Numbat), `ID=ubuntu`. Confirma `os=linux` y `distro=ubuntu`.
- **Puertos en escucha dentro del contenedor:** `0.0.0.0:22`, `0.0.0.0:21`, `0.0.0.0:80`, `[::]:22`, `[::]:80` y el resolver interno de Docker `127.0.0.11:34857`. No se encontraron servicios adicionales ligados exclusivamente a `127.0.0.1`.
- **Privilegios:** el usuario `auditor` no puede ejecutar `sudo` (`Sorry, user auditor may not run sudo on target`).
- **Configuración SSH:** `PasswordAuthentication yes`, `KbdInteractiveAuthentication no`, `PermitRootLogin no` y `AllowUsers auditor`.
- **Otros vectores revisados:** no se hallaron archivos escribibles fuera del home del usuario, trabajos cron sospechosos, capacidades adicionales ni binarios SUID fuera de los estándares de Ubuntu. El usuario `ubuntu` (UID 1000) existe, pero su directorio personal no es accesible para `auditor`.
- **Conclusión de la fase:** el acceso obtenido es no privilegiado y no se identificó una vía de escalada a `root` desde la superficie disponible del contenedor.

![Enumeración post-explotación en el objetivo](evidencias/12_target_postexplotacion.png)

*Figura 12. Verificación de identidad, versión de Ubuntu, puertos en escucha y denegación de `sudo` en el objetivo.*

---

## 8. Construcción y validación de la flag

Con los siete segmentos medidos y verificados se construyó la flag final:

| Segmento | Valor obtenido | Fuente de verificación |
|---|---|---|
| `subdomains` | `17` | Conteo de subdominios resolubles con `Domain_OSINT.sh` y `dig` |
| `iana` | `4242` | `Registrar IANA ID` en el WHOIS interno |
| `webtech` | `nginx` | Cabecera `Server: nginx/1.24.0 (Ubuntu)` y `nmap -sV` |
| `openports` | `3` | `nmap -p-` en `10.30.3.20`: 21, 22, 80 |
| `hosts` | `5` | `nmap -sn` y `Attack_Surface_Mapping.py` |
| `os` | `linux` | `nmap -sV`: `OS: Linux`; `nmap -O`; `/etc/os-release` |
| `distro` | `ubuntu` | Banners SSH/HTTP y `/etc/os-release` |

```text
SHADOWMAP{REDACTADO}
```

La validación se realizó con el validador del laboratorio (`bash startlab.sh check`). La captura muestra la cabecera del laboratorio (`LAB: SHADOWMAP`), el acceso al entorno atacante, la solicitud de la flag final y el mensaje de confirmación:

```text
LAB: SHADOWMAP
Ingresa la flag final (formato SHADOWMAP{...}): SHADOWMAP{REDACTADO}
¡Felicitaciones! Has completado SHADOWMAP.
```

![Validación de la flag final](evidencias/13_validacion_flag.png)

*Figura 13. Validación de la flag final con `startlab.sh check`.*

---

## 9. Hallazgos y recomendaciones

| ID | Hallazgo | Severidad | Activo | Evidencia | Recomendación |
|---|---|---|---|---|---|
| F-01 | Credenciales SSH débiles y adivinables (`auditor:<REDACTADO>`) | **Alta** | `10.30.3.20:22` | Hydra obtiene credenciales válidas en 81 intentos (Fig. 11) | Contraseñas robustas y únicas, MFA, deshabilitar `PasswordAuthentication` y migrar a llaves SSH, limitar intentos (`fail2ban`), monitoreo de fuerza bruta |
| F-02 | Transferencia de zona DNS (`AXFR`) abierta a cualquier cliente | **Alta** | `10.30.3.10:53` | `dig axfr` devuelve la zona completa (Fig. 4) | Restringir `allow-transfer` a servidores secundarios autorizados, usar TSIG, DNS split-horizon y monitoreo de consultas AXFR |
| F-03 | FTP anónimo con notas operativas internas | **Media** | `10.30.3.20:21` | Descarga de `scope.txt` y `readme.txt` sin credenciales (Fig. 10) | Deshabilitar acceso anónimo si no es imprescindible o limitarlo a contenido público sin información de reconocimiento; registrar y auditar accesos |
| F-04 | Divulgación de versiones y huella del sistema | **Baja** | `10.30.3.20:21,22,80` | `Server: nginx/1.24.0 (Ubuntu)`, banners SSH/FTP y `nmap -sV` (Figs. 7 y 9) | `server_tokens off` en nginx, minimizar banners, mantener parches al día y proteger con WAF/IDS |
| F-05 | Servicio WHOIS interno sin restricción y anunciado en `security.txt` | **Baja** | `10.30.3.35:43`, web | Registro estático con IANA ID `4242` para cualquier consulta (Fig. 5) | Restringir el acceso por red, revisar la necesidad de exponer el servicio y la información publicada en `security.txt` |
| F-06 | Servicios tipo mock/relay SMTP y HTTP en host de apoyo | **Informativa** | `10.30.3.25:25,8080` | Banner `storage relay ready` y HTTP `storage relay online` | Retirar servicios de laboratorio o mock en entornos productivos, segmentar y limitar métodos/consultas |
| F-07 | Registros DNS de hosts no activos (`vpn`, `old-vpn`, `files`) | **Baja** | DNS `10.30.3.10` | Registros en AXFR hacia `.40/.41/.42`, sin respuesta a descubrimiento | Higiene DNS: eliminar registros obsoletos y revisar inventario de activos |
| F-08 | Rutas y endpoints publicados en `robots.txt`/`sitemap.xml` | **Informativa** | `10.30.3.20:80` | Rutas `/archive/`, `/dev/`, `/private/` y `/v1/status` responden 404 (Fig. 9) | Revisar contenido publicado y evitar revelar rutas internas o endpoints no disponibles |

### 9.1 Controles positivos observados

- `PermitRootLogin no` y `AllowUsers auditor` en el servidor SSH del objetivo limitan la superficie de autenticación.
- El usuario comprometido `auditor` no dispone de privilegios `sudo`.
- No se encontraron binarios SUID personalizados, capacidades adicionales ni archivos de sistema escribibles.
- El acceso FTP anónimo es de solo lectura (`write_enable=NO`).
- El host web expone únicamente los tres servicios necesarios para el escenario y no presenta servicios ocultos en `localhost`.

### 9.2 Recomendaciones prioritarias

1. **Eliminar el uso de contraseñas débiles en SSH:** aplicar política de contraseñas fuertes, MFA y autenticación por clave pública; bloquear la autenticación por contraseña cuando sea posible y desplegar limitación de intentos y alertas.
2. **Cerrar la transferencia de zona DNS:** configurar `allow-transfer { none; };` o permitir únicamente los NS secundarios con TSIG.
3. **Restringir el FTP anónimo:** deshabilitarlo o publicar solo contenido expresamente autorizado, sin notas de alcance ni pistas operativas.
4. **Reducir la divulgación de información:** desactivar `server_tokens`, revisar banners y retirar de `robots.txt`/`sitemap.xml` las rutas que no deban ser públicas.
5. **Gobernar los servicios internos de apoyo:** restringir por red los servicios WHOIS, SMTP y HTTP de almacenamiento, y eliminar registros DNS huérfanos.

---

## 10. Mapeo MITRE ATT&CK y NIST

### 10.1 MITRE ATT&CK

| Técnica | Táctica | Actividad observada |
|---|---|---|
| **T1046** — Network Service Discovery | Discovery | `nmap -sn`, `nmap -p-`, `nmap -sV`, `Attack_Surface_Mapping.py` sobre `10.30.3.0/24` y `10.30.3.20` |
| **T1590.002** — Gather Victim Network Information: DNS | Reconnaissance | `Domain_OSINT.sh`, `dig` de subdominios y `dig axfr whoami-corp.local` |
| **T1592** — Gather Victim Host Information | Reconnaissance | Huella de servicios con `nmap -sV`, `nmap -O` y cabeceras HTTP |
| **T1595.001** — Active Scanning: Scanning IP Blocks | Reconnaissance | Descubrimiento ICMP/TCP de los 255 hosts del rango `/24` |
| **T1110.001** — Brute Force: Password Guessing | Credential Access | `hydra -L users.txt -P passwords.txt ssh://10.30.3.20` |
| **T1078** — Valid Accounts | Initial Access / Persistence | Inicio de sesión con la cuenta válida `auditor` |
| **T1049** — System Network Connections Discovery | Discovery | `ss -tln` en el host comprometido |
| **T1087** — Account Discovery | Discovery | `id`, revisión de `/etc/passwd` y del directorio `/home` |
| **T1548** — Abuse Elevation Control Mechanism | Privilege Escalation | Comprobación de `sudo -l` (denegado) y búsqueda de SUID/capacidades |

### 10.2 NIST

La auditoría se alinea con el rol **PR-VAM-001 (Vulnerability Assessment Analyst)** del NIST NICE Framework y con las funciones del NIST Cybersecurity Framework 2.0:

- **IDENTIFY (ID.AM, ID.RA):** inventario de activos y servicios (`10.30.3.0/24`), identificación de servicios expuestos y evaluación de debilidades.
- **PROTECT (PR.AA, PR.PS):** gestión de identidades y credenciales, autenticación robusta, configuración segura de DNS/FTP/SSH y reducción de exposición de información.
- **DETECT (DE.CM):** monitoreo de intentos de autenticación fallidos, consultas AXFR y escaneos de red.

---

## 11. Conclusión

El escenario SHADOWMAP pudo resolverse completamente mediante reconocimiento de red y OSINT interno. La combinación de una transferencia de zona DNS abierta, un servicio FTP anónimo con notas operativas y credenciales SSH débiles permitió reconstruir la superficie de ataque, obtener acceso no privilegiado al host web y recopilar todos los valores necesarios para la flag.

La flag final validada es:

```text
SHADOWMAP{REDACTADO}
```

El acceso al objetivo se limitó al usuario no privilegiado `auditor`; no se identificaron vectores de escalada a `root` en la superficie observada del contenedor. Las recomendaciones de la sección 9 permiten corregir los hallazgos de mayor impacto y reducir la exposición de información en el segmento auditado.

---

## Anexo A — Comandos principales utilizados

| Objetivo | Comando |
|---|---|
| Acceso al contenedor atacante | `sshpass -p osint ssh -p 2222 pentester@127.0.0.1` |
| Lectura del briefing y notas | `cat ~/BRIEF.txt; ls ~/notes` |
| Enumeración DNS y subdominios | `cd ~/Scripts/Module_3 && ./Domain_OSINT.sh whoami-corp.local > /tmp/dns_osint.log` |
| Conteo de subdominios | `sed -n '/=== Subdomains ===/,/=== WHOIS Lookup ===/p' domain_info_whoami-corp.local.txt \| grep -c 'whoami-corp.local'` |
| Transferencia de zona | `dig @10.30.3.10 axfr whoami-corp.local +noall +answer` |
| WHOIS interno | `whois -h whois.whoami-corp.local whoami-corp.local` |
| `security.txt` | `curl -s http://www.whoami-corp.local/.well-known/security.txt` |
| Descubrimiento de hosts | `nmap -sn 10.30.3.0/24 --exclude 10.30.3.1` |
| Mapeo de superficie | `python3 Attack_Surface_Mapping.py 10.30.3.0/24 --exclude 10.30.3.1 --timeout 0.3` |
| Escaneo completo de puertos | `nmap -p- -T4 --min-rate 2000 10.30.3.20` |
| Detección de versiones | `nmap -sV -p 21,22,80 10.30.3.20` |
| Detección de SO | `sudo nmap -O -p 21,22,80 10.30.3.20` |
| Cabeceras y reconocimiento web | `curl -sI http://www.whoami-corp.local/; curl -s http://www.whoami-corp.local/robots.txt; curl -s http://www.whoami-corp.local/sitemap.xml` |
| FTP anónimo (modo activo) | `curl -s --ftp-port - ftp://10.30.3.20/pub/scope.txt` y `.../readme.txt` |
| Fuerza bruta SSH | `hydra -L users.txt -P passwords.txt -t 4 -f ssh://10.30.3.20` |
| Acceso al objetivo | `ssh auditor@10.30.3.20` |
| Enumeración en el objetivo | `id; hostname; head -n 6 /etc/os-release; ss -tln; echo '<REDACTADO>' \| sudo -S -l` |
| Validación de la flag | `bash startlab.sh check` |

---

## Anexo B — Índice de evidencias

| Figura | Archivo | Descripción |
|---|---|---|
| 1 | `evidencias/01_acceso_inicial_ssh.png` | Acceso SSH al contenedor atacante |
| 2 | `evidencias/02_briefing_notas.png` | Briefing y notas del laboratorio |
| 3 | `evidencias/03_dns_subdominios.png` | Subdominios resolubles y conteo (17) |
| 4 | `evidencias/04_dns_axfr.png` | Transferencia de zona DNS (`AXFR`) |
| 5 | `evidencias/05_whois_iana_securitytxt.png` | WHOIS interno (IANA ID 4242) y `security.txt` |
| 6 | `evidencias/06_hosts_activos.png` | Descubrimiento de hosts y mapeo de superficie (5 hosts) |
| 7 | `evidencias/07_puertos_servicios.png` | Puertos abiertos (3) y versiones de servicio |
| 8 | `evidencias/08_os_detection.png` | Detección de sistema operativo con Nmap |
| 9 | `evidencias/09_webtech_nginx.png` | Tecnología web nginx, `robots.txt` y `sitemap.xml` |
| 10 | `evidencias/10_ftp_anonimo_scope.png` | FTP anónimo: `scope.txt` y `readme.txt` |
| 11 | `evidencias/11_acceso_target_hydra.png` | Hydra SSH y acceso al objetivo como `auditor` |
| 12 | `evidencias/12_target_postexplotacion.png` | Enumeración post-explotación en el objetivo |
| 13 | `evidencias/13_validacion_flag.png` | Validación de la flag final con `startlab.sh check` (evidencia aportada por el autor) |

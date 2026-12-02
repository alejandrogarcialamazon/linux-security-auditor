# Auditor y Auto-Remediador de Seguridad para Linux

Herramienta Python sin dependencias externas para revisar controles básicos de endurecimiento inspirados en CIS Benchmark. Está pensada para laboratorios, Vagrant y home labs: aporta una señal rápida, no una certificación CIS ni un sustituto de una revisión de seguridad.

## Controles incluidos

| Área | ID | Comprobación |
|---|---|---|
| Cuentas | CIS-LITE-001 | `/etc/passwd`: propietario root y permisos como máximo `0644` |
| Cuentas | CIS-LITE-002 | `/etc/shadow`: propietario root, máximo `0640` y lectura de grupo restringida |
| ACL | CIS-LITE-001-ACL / 002-ACL | Permisos POSIX ACL de passwd y shadow |
| Ampliados | CIS-LITE-008 / 009 / 010 | Cuentas UID 0, sudoers y sincronización con `--extended` |
| ACL ampliada | CIS-LITE-009-ACL | Permisos ACL de sudoers con `--extended` |
| SSH | CIS-LITE-003 | `PermitRootLogin no` en la configuración efectiva |
| SSH | CIS-LITE-004 | `PasswordAuthentication no` como recomendación |
| SSH | CIS-LITE-007 | Interacción, métodos requeridos y límites de la interpretación de MFA |
| Servicios | CIS-LITE-005 | Telnet, rsh, rexec, tftp y xinetd activos |
| Firewall | CIS-LITE-006 | Estado de UFW o política de entrada de iptables |

> SSH consulta la configuración en disco con `sshd -T`, incluidos `Include` y valores por defecto. `--ssh-context` permite evaluar contextos concretos de `Match` mediante `-C`; el resultado global no cubre todas las conexiones ni acredita MFA. Si la consulta falla, informa `WARN`.

## Requisitos

- Linux con Python 3.10 o superior.
- Para detectar servicios: systemd.
- Para inspeccionar SSH: OpenSSH Server (`sshd`).
- Para las correcciones: ejecutar con `sudo`.

No requiere instalar paquetes con `pip`.

## Uso

```bash
# Auditoría en consola (JSON)
python3 security_auditor.py

# Reporte Markdown y JSON
python3 security_auditor.py --format markdown --output reports/auditoria.md
python3 security_auditor.py --format json --output reports/auditoria.json
```

El código de salida es `0` sin `FAIL`, `1` con `FAIL` y `2` ante errores operativos. `--fail-on-exceptions` añade salida `1` por excepciones vigentes; `--fail-on-inconclusive` devuelve `2` con prioridad cuando falta evidencia, incluso exceptuada. Un `0` con `WARN` no significa auditoría completa: revise `assessment`, `reason` y el resumen.

### Remediación explícita

La auditoría es siempre de solo lectura salvo que se indiquen ambas opciones `--remediate` y `--yes`.

```bash
# Corrige propietario y quita permisos excedentes sin ampliar los existentes
sudo python3 security_auditor.py --remediate permissions --yes

# Deshabilita el login SSH directo de root
# Se valida con sshd -t y sshd -T y se conserva un .bak privado.
# Ante Match/Include se exige revisión manual. No se recarga el servicio.
sudo python3 security_auditor.py --remediate ssh-root-login --yes
```

`PasswordAuthentication` **no se modifica automáticamente**: desactivarlo puede perder el acceso remoto si antes no se verificó una llave SSH funcional. Defínalo manualmente solo después de validar una cuenta administrativa con llave pública.

## Flujo sugerido

1. Ejecute la auditoría y guarde los reportes.
2. Revise cada `FAIL` y `WARN` con el responsable del host.
3. Asegure una consola local o una segunda sesión SSH antes de cualquier cambio de red/SSH.
4. Aplique únicamente una remediación, vuelva a auditar y pruebe el acceso.
5. Conserve el JSON/Markdown como evidencia.

## Limitaciones y seguridad

- `/etc/shadow` admite lectura de grupo únicamente para GID 0 o el grupo local `shadow`. Con otro grupo se exige como máximo `0600`; se conserva el GID. Las ACL POSIX se evalúan por separado; no se auditan todas las pertenencias transitivas de grupos.
- La revisión de iptables solo mira la política por defecto de `INPUT`; no puede determinar si todas las reglas son adecuadas ni si son persistentes.
- Los servicios se marcan por su estado activo, no se deshabilitan automáticamente.
- Consulta de forma acotada nftables, firewalld e IPv6; no analiza todas las reglas ni gestiona esos backends. No cubre SELinux/AppArmor, kernel, actualizaciones ni controles CIS completos.

Consulte el manual ampliado en [docs/MANUAL.md](docs/MANUAL.md). El mismo contenido se entrega como [docs/MANUAL.pdf](docs/MANUAL.pdf).

## Estructura

```text
security_auditor.py  # Auditoría, reporte y remediación controlada
README.md            # Documentación consolidada y uso
docs/MANUAL.md       # Diseño, controles, operación y riesgos
docs/MANUAL.pdf      # Versión imprimible del manual
```

## Licencia

Publicado sin licencia de software por decisión del titular. La visibilidad pública no concede por sí sola una licencia de reutilización. Valide los cambios en un entorno no productivo antes de aplicarlos en servidores reales.

## Desarrollo y revisión

```bash
python3 -m unittest discover -s tests -v
python3 tools/build_pdf.py docs/MANUAL.md docs/MANUAL.pdf
```

GitHub Actions verifica Python 3.10–3.14 en Linux. Las pruebas de remediación usan archivos temporales y mocks: no modifican las cuentas ni SSH del equipo.

Consulte [la evaluación del proyecto](docs/REVISION.md)

Corrección de permisos: [mejora 1](docs/MEJORA-01-PERMISOS.md).

Clasificación de comprobaciones inconclusas: [mejora 2](docs/MEJORA-02-INCONCLUSOS.md).

Reportes con criterios, riesgos e identificadores únicos: [mejora 3](docs/MEJORA-03-REPORTES.md).

## Contextos SSH

```bash
python3 security_auditor.py --ssh-context 'user=root,addr=127.0.0.1,host=localhost' --format markdown
python3 security_auditor.py --ssh-config /ruta/sshd_config --ssh-context 'user=root,addr=127.0.0.1' --format json
```

`addr` representa el origen del cliente, no la IP del servidor que se audita.
El ejemplo es un contexto simulado de loopback. Puede repetir `--ssh-context`
hasta 16 veces; siempre se conserva la evaluación global como referencia.
`host`, `laddr` y `lport` son opcionales y deben aportarse si los bloques Match los
necesitan. Estas opciones son sólo de auditoría y no se combinan con remediaciones.

Detalles y pruebas: [mejora 4](docs/MEJORA-04-CONTEXTO-SSH.md).

Ampliaciones: [firewall por backend](docs/MEJORA-05-FIREWALL.md) y [servicios, procesos y puertos](docs/MEJORA-06-SERVICIOS.md).

## Planificar una remediación sin aplicarla

```bash
python3 security_auditor.py --remediate permissions --dry-run --format json
python3 security_auditor.py --remediate ssh-root-login --dry-run --format markdown
```

No requiere root ni `--yes`. Devuelve estado `planned`, `no_changes` o `blocked`,
con diferencias, requisitos y recuperación. No modifica configuración ni servicios;
`--output` sólo guarda el informe solicitado. Las aplicaciones reales siguen
requiriendo root y `--yes`. Los planes no se ejecutan ni se reutilizan como órdenes.

Detalles: [mejora 7](docs/MEJORA-07-PLAN-REMEDIACION.md).
Al copiar la herramienta fuera del repositorio deben acompañarla `host_checks.py`
y `remediation_plan.py`; no son dependencias de pip.

Remediaciones recuperables: [mejora 8](docs/MEJORA-08-RECUPERACION.md).
Integración en fixtures/VM: [mejora 9](docs/MEJORA-09-INTEGRACION-VM.md).
Al distribuir por copia de archivos también debe incluirse `remediation_transaction.py`.


### Auditoría ampliada y seguimiento

`python3 security_auditor.py --extended --profile servidor --compare reports/antes.json --output reports/actual.json`

Perfiles y excepciones temporales, controles de cuentas/sudoers/reloj, ejecución SSH y plantilla Jenkins, JSON versionado y resumen de cobertura: documentación en `docs/MEJORA-10-*` a `docs/MEJORA-14-*`. Para uso remoto copie todos los módulos Python de la raíz o utilice `tools/audit_remote.py`, que prepara el directorio temporal. Los reportes reales permanecen fuera del repositorio.


### Distribución portable

`python3 tools/build_distribution.py` genera el ejecutable `.pyz` y `SHA256SUMS` en `reports/distribution/`. Verifique con `python3 tools/build_distribution.py --verify reports/distribution`. Instalación local, uso y límites de los hashes: [mejora 15](docs/MEJORA-15-DISTRIBUCION-INTEGRIDAD.md). No requiere pip.

## Mejoras 16 y 17

Fecha: 2026-12-01. Versión: **0.17.0**. Documento consolidado de diseño,
operación, compatibilidad, validación y límites de ambas mejoras.

### Problema y comportamiento resultante

Un WARN podía representar tanto una recomendación consultiva como la imposibilidad
de evaluar un control. Además, comprobar solamente modo y propietario no identifica
los destinatarios adicionales de una ACL extendida. Ahora cada hallazgo expresa
su evaluación y causa; los archivos sensibles reciben controles ACL independientes.
La auditoría sigue siendo de solo lectura. No se instalan paquetes, modifican ACL,
recargan servicios ni conceden privilegios automáticamente.

### Mejora 16: causas estructuradas y modo estricto

Cada hallazgo JSON añade campos compatibles con schema_version=1:

| Campo | Significado |
|---|---|
| assessment | conclusive: criterio determinado; advisory: revisión de política; inconclusive: falta evidencia |
| reason | Código estable de la causa o del criterio |
| diagnostics | Lista de sondas parciales que no pudieron completarse, con probe y reason |

PASS y FAIL conservan su significado. Un WARN con PasswordAuthentication=yes
conocido es consultivo en el perfil servidor; un valor desconocido es inconcluso.
UFW inactivo es una advertencia sobre ese gestor, sin demostrar ausencia global
de filtrado. Una unidad habilitada e inactiva con consultas completas es consultiva;
una consulta fallida de systemd es inconclusa. Si una concesión ACL o un proceso conocido demuestra
un FAIL aunque otra sonda falle, se conserva FAIL y el diagnóstico parcial.

Causas de falta de evidencia:

| reason | Situación |
|---|---|
| permission_denied | Acceso denegado por syscall o diagnóstico reconocido de una herramienta |
| tool_missing | Ejecutable no encontrado |
| timeout | Tiempo máximo de consulta agotado |
| unsupported_platform | API no implementada o diagnóstico reconocido de plataforma incompatible |
| unsupported_filesystem | Operación ACL no soportada por el filesystem |
| file_missing | Archivo requerido ausente |
| io_error | Otro fallo de entrada/salida |
| command_failed | Comando fallido cuya causa precisa no se pudo identificar |
| unexpected_output | Salida ausente, inválida, desconocida o inconsistente |
| lookup_failed | Fallo operativo de resolución de grupos |
| unsafe_file_type | Enlace o archivo no regular, que no se evalúa como archivo sensible ordinario |
| changed_during_check | Identidad o metadatos cambiaron durante la observación |
| visibility_incomplete | Evidencia incompleta sin diagnóstico más específico |

Los criterios conocidos usan criterion_met, criterion_failed, policy_review,
backend_inactive o acl_masked_grants. No se infiere una causa precisa de mensajes
arbitrarios: los errores del proceso conservan códigos/errno; para herramientas
se reconocen algunos mensajes conocidos en locale C y el resto usa command_failed.
Estos códigos describen la observación; no certifican por sí solos su causa raíz.

El bloque diagnostics del reporte contiene inconclusive_checks, advisory_checks,
by_reason y counts_include_excepted. Cada causa se cuenta una vez por control,
aunque falle en varias sondas del mismo control. Un FAIL puede contar también como
comprobación con evidencia parcial. Por ello esos totales no son una partición de
PASS/FAIL/WARN/INFO/EXCEPTED. Markdown incluye evaluación, causa y diagnósticos.

#### Uso y códigos de salida

```bash
python3 security_auditor.py --extended --fail-on-inconclusive --output reports/auditoria.json
python3 security_auditor.py --extended --fail-on-inconclusive --format markdown
python3 tools/audit_remote.py HOST_AUTORIZADO --user USUARIO --extended --fail-on-inconclusive
```

Sin la nueva opción se mantiene la compatibilidad: 0 sin FAIL, 1 con FAIL;
--fail-on-exceptions sigue devolviendo 1 por excepciones aplicadas. Los errores
operativos de CLI/política/comparación/remediación devuelven 2.

Con --fail-on-inconclusive, **2 tiene prioridad sobre 1** si cualquier control
conserva evidencia inconclusa, incluso un FAIL con sondas incompletas o un
EXCEPTED. Las excepciones no reparan falta de visibilidad. Sin inconclusos, el
resultado sigue siendo 1 ante FAIL (o excepciones con la opción correspondiente)
y 0 en otro caso. El reporte se emite antes de devolver 2 por modo estricto.
Las advertencias exclusivamente consultivas no activan este modo.

La opción se rechaza junto con --remediate, tanto en aplicación como en dry-run.
Perfiles y excepciones conservan la causa de falta de evidencia; las reclasificaciones
conocidas de perfil actualizan assessment/reason a su nuevo criterio.

Muchos backends opcionales ausentes producen inconclusos individuales aunque otro
backend pueda evaluarse. El modo estricto es deliberadamente conservador: no elija
una excepción para ocultar falta de herramientas o permisos. Selección de backends
requeridos por inventario queda fuera de esta entrega.

### Mejora 17: permisos efectivos POSIX ACL

Se incorporan por defecto CIS-LITE-001-ACL (/etc/passwd) y CIS-LITE-002-ACL
(/etc/shadow). --extended añade CIS-LITE-009-ACL (/etc/sudoers). Los controles de
modo/propietario permanecen independientes: un PASS allí no significa PASS de ACL.

La consulta usa getfacl con salida numérica, sin comentarios de permisos efectivos
y sin seguir el enlace final. Si getfacl no existe, en Linux usa os.getxattr sobre
system.posix_acl_access y decodifica exclusivamente el formato POSIX ACL v2.
No necesita dependencias Python ni instalar herramientas en el host. Si la API o
el filesystem no permite consultar ACL, devuelve WARN/inconclusive. ENODATA se
interpreta como ausencia de ACL extendida y se evalúan las entradas base del modo.
No se cambia a otro backend para ocultar un error de un getfacl existente.

Se valida estructura, IDs, duplicados, máscara obligatoria para entradas nombradas,
permisos y correspondencia con los bits del modo. Se comprueba identidad, propietario,
grupo, modo y tiempos antes/después para detectar cambios observables. No es una
instantánea atómica frente a editores concurrentes; no se afirma tal garantía.

#### Criterios de acceso

| Archivo | Derechos máximos por identidad |
|---|---|
| passwd | UID 0: lectura/escritura; demás usuarios, grupos y otros: lectura |
| shadow | UID 0: lectura/escritura; GID 0 y grupos resueltos como shadow: lectura; demás identidades: ninguno |
| sudoers | UID 0 y GID 0: lectura; demás identidades: ninguno |

La entrada propietaria se aplica primero. Las entradas de usuario nombrado que
repiten el UID propietario no la reemplazan. La máscara limita usuarios nombrados
y grupos; no limita al propietario ni a otros. Las entradas de grupos se evalúan
por GID, incluyendo grupos adicionales nombrados, sin confundir la máscara del
modo con la identidad real que recibe acceso.

Ejemplo: shadow puede tener modo 0640 y una entrada user:1234:r-- bajo mask::r--.
El control tradicional puede pasar; el control ACL informa FAIL por la concesión
adicional. Si mask::--- bloquea ese permiso, informa WARN/advisory con
acl_masked_grants: no hay acceso efectivo concedido por esa entrada en la observación,
pero queda una concesión latente que debe revisarse. No se presenta como FAIL.

observed contiene backend, entries con configured/effective/allowed en bits numéricos,
shadowed_by_owner, clasificación de groups, violations y masked_grants. Los IDs
numéricos evitan que nombres ambiguos cambien la evaluación. Los reportes reales
pueden revelar información interna y deben mantenerse fuera del repositorio.

#### Límites

Se evalúan concesiones discrecionales potenciales del archivo, no una prueba de
login o lectura de sus contenidos. No se enumeran todas las membresías primarias,
suplementarias o transitivas de NSS/LDAP, ni se certifica quién integra root/shadow.
La confianza en esos grupos continúa siendo el criterio explícito del proyecto;
una revisión completa de cuentas debe complementarlo. No se evalúan ACL NFSv4,
ACL predeterminadas de directorios, permisos de tránsito de padres, capacidades,
SELinux/AppArmor ni acceso efectivo de todos los procesos.

No hay remediación de ACL en esta entrega. Las remediaciones tradicionales siguen
exigiendo --yes; recuerde que chmod puede afectar la máscara POSIX ACL. Después de
una corrección explícita se debe volver a revisar el control ACL independiente.

### Pruebas y evidencias

```bash
python3 -m unittest discover -s tests -v
python3 tools/build_pdf.py docs/MANUAL.md docs/MANUAL.pdf
python3 tools/build_distribution.py
python3 tools/build_distribution.py --verify reports/distribution
python3 reports/distribution/linux-security-auditor.pyz --version
```

Las pruebas específicas están en tests/test_diagnostics.py y tests/test_acl_checks.py:
clasificación de errores, compatibilidad y prioridad de salidas, consultas parciales,
perfiles, excepciones, transporte SSH, serialización/Markdown, parsing ACL textual
y binario, máscara, propietario, grupos confiables/desconocidos, sudoers, carreras,
fallos de consulta y ACL reales exclusivamente sobre archivos temporales.

El fixture real crea ACL con xattr en un archivo sintético: comprueba concesión
efectiva y concesión bloqueada por máscara; cuando getfacl está disponible compara
ambos backends. Se omite explícitamente si falta soporte/permisos o no hay un UID
adicional mapeado en el namespace. Un formato inválido no se oculta como omisión.

Resultado de esta entrega: **172 pruebas remotas aprobadas sin omisiones** con
Python 3.10.12 en el laboratorio. Localmente, 170 aprobadas y dos integraciones
SSH omitidas por falta de sshd; el fixture ACL real sí pasó fuera del namespace
restringido. Fuentes y zipapp produjeron el mismo resumen y salida estricta 2
por evidencia incompleta. Metadatos de los archivos sensibles comprobados intactos.
También se corrige el generador PDF para conservar guiones bajos de identificadores
y comandos, y eliminar cercas de código y separadores Markdown de tablas.

La validación de laboratorio transfiere la copia completa a un directorio temporal,
ejecuta suite, PDF, construcción/verificación y auditorías de fuentes y zipapp.
Comprueba metadatos de archivos sensibles antes/después; no remedia el host ni
instala paquetes. Evidencia operacional y reportes permanecen en reports/, ignorado
por Git. Las pruebas de ACL no leen hashes de contraseñas ni contenidos de sudoers.

### Referencias técnicas

- [Linux ACL: entradas, máscara y algoritmo de acceso](https://man7.org/linux/man-pages/man5/acl.5.html).
- [getfacl: opciones, identificadores numéricos y límites](https://man7.org/linux/man-pages/man1/getfacl.1.html).
- Formato xattr Linux: include/uapi/linux/posix_acl_xattr.h y posix_acl.h del kernel.

Los PASS se limitan al criterio declarado. Esta herramienta no certifica conformidad
CIS ni seguridad completa del host.

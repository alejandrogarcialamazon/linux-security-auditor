# Mejoras 16 y 17 — Diagnóstico y ACL de archivos sensibles

Fecha: 2026-12-01. Versión: **0.17.0**. Documento consolidado de diseño,
operación, compatibilidad, validación y límites de ambas mejoras.

## Problema y comportamiento resultante

Un WARN podía representar tanto una recomendación consultiva como la imposibilidad
de evaluar un control. Además, comprobar solamente modo y propietario no identifica
los destinatarios adicionales de una ACL extendida. Ahora cada hallazgo expresa
su evaluación y causa; los archivos sensibles reciben controles ACL independientes.
La auditoría sigue siendo de solo lectura. No se instalan paquetes, modifican ACL,
recargan servicios ni conceden privilegios automáticamente.

## Mejora 16: causas estructuradas y modo estricto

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

### Uso y códigos de salida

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

## Mejora 17: permisos efectivos POSIX ACL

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

### Criterios de acceso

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

### Límites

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

## Pruebas y evidencias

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

## Referencias técnicas

- [Linux ACL: entradas, máscara y algoritmo de acceso](https://man7.org/linux/man-pages/man5/acl.5.html).
- [getfacl: opciones, identificadores numéricos y límites](https://man7.org/linux/man-pages/man1/getfacl.1.html).
- Formato xattr Linux: include/uapi/linux/posix_acl_xattr.h y posix_acl.h del kernel.

Los PASS se limitan al criterio declarado. Esta herramienta no certifica conformidad
CIS ni seguridad completa del host.

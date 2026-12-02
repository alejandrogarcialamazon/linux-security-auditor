# Manual técnico: Auditor y Auto-Remediador de Seguridad Linux

Versión actual: 0.17.0 (2026-12-01). Diagnósticos y ACL: sección final consolidada.

## 1. Objetivo y alcance

Este proyecto realiza una inspección rápida de configuraciones críticas habituales en un servidor Linux y emite evidencia legible por personas (Markdown) y máquinas (JSON). Su referencia es un subconjunto educativo de prácticas CIS, llamado aquí “CIS ligero”.

El alcance es deliberadamente reducido: permisos tradicionales y ACL de archivos de cuentas, configuración efectiva de SSH, servicios heredados y firewall; cuentas/sudoers/reloj con --extended. No afirma conformidad con CIS Benchmark ni reemplaza un análisis de vulnerabilidades, una gestión de parches o una política de seguridad.

## 2. Arquitectura

El ejecutable `security_auditor.py` tiene cuatro etapas:

1. **Descubrimiento:** lee metadatos locales y ejecuta comandos sin `shell=True`.
2. **Evaluación:** convierte cada resultado en un hallazgo `PASS`, `FAIL`, `WARN` o `INFO`.
3. **Reporte:** serializa los hallazgos y el resumen a JSON o Markdown.
4. **Remediación opcional:** solo se habilita al indicar un control y la confirmación `--yes`.

La auditoría local no transmite datos ni instala software. El ejecutor SSH transmite únicamente los módulos de la aplicación al host expresamente indicado. El modo de auditoría no requiere privilegios de root, aunque puede tener menor visibilidad sobre algunos recursos.

## 3. Controles evaluados

### 3.1 Archivos de cuentas

| ID | Revisión | Criterio de aprobación | Riesgo mitigado |
|---|---|---|---|
| CIS-LITE-001 | `/etc/passwd` | Archivo regular, UID 0 y permisos como máximo `0644` | Alteración de cuentas y hashes de contraseña |
| CIS-LITE-002 | `/etc/shadow` | Archivo regular, UID 0 y permisos como máximo `0640`; grupo autorizado para lectura | Exposición de hashes de contraseña |

Los modos son máximos, no valores obligatorios: `0400` y `0600` se conservan. Se rechazan ejecución, bits especiales y escritura de grupo/otros. Para `shadow`, la lectura de grupo se admite con GID 0 o grupo local `shadow` resuelto mediante NSS; con otro grupo se exige como máximo `0600`. No se cambia el GID. Los enlaces, archivos no regulares y metadatos/grupos inaccesibles producen `WARN` sin remediación automática.

### 3.2 SSH

| ID | Parámetro efectivo | Aprobación | Tratamiento |
|---|---|---|---|
| CIS-LITE-003 | `PermitRootLogin` | `no` | Puede remediarse de forma controlada |
| CIS-LITE-004 | `PasswordAuthentication` | `no` | Solo recomendación manual |
| CIS-LITE-007 | Interacción y AuthenticationMethods | Interpretación consultiva | No acredita MFA real |

La consulta se realiza con `sshd -T -f /etc/ssh/sshd_config`, sobre la configuración en disco. No garantiza coincidencia con opciones de arranque personalizadas ni con el estado cargado por una instancia en ejecución. Si hay una configuración con sintaxis inválida, el resultado será `WARN`; corrija primero el archivo y ejecute `sshd -t`.

### 3.3 Servicios heredados

Se consultan variantes socket/service de los servicios heredados, procesos y puertos convencionales. Una unidad o proceso reconocido activo produce FAIL. Habilitación al arranque o escucha convencional requieren revisión; consultas incompletas, unidades fallidas y errores producen WARN. PASS exige consultas completas sin evidencia de exposición según ese criterio; no demuestra desinstalación del software. Consulte MEJORA-06 y los diagnósticos de la mejora 16.

La herramienta no deshabilita servicios: su eliminación puede afectar aplicaciones antiguas que requieren una autorización explícita.

### 3.4 Firewall

- Si UFW existe, la comprobación aprueba solo si `ufw status` informa `Status: active`. Un error, estado vacío, desconocido, contradictorio o inactivo produce `WARN` en la auditoría completa: el gestor UFW no es obligatorio si existen otros filtros.
- Si UFW no existe pero iptables sí, aprueba sólo si la consulta termina correctamente y contiene una única política por defecto `INPUT DROP`. `REJECT` no es una política por defecto válida; políticas desconocidas, duplicadas, ausentes o `ACCEPT` producen `WARN`, pues no se evalúa el conjunto completo de reglas.
- Si no existe ninguno, informa `WARN`.

Una política restrictiva por sí sola no demuestra que las reglas sean correctas. Las mejoras 5 y 6 incorporan consultas acotadas de nftables, firewalld e IPv6, unidades, procesos y puertos. Consulte sus documentos para criterios y límites.

## 4. Ejecución y reportes

```bash
python3 security_auditor.py --format json --output reports/host.json
python3 security_auditor.py --format markdown --output reports/host.md
```

Campos principales del JSON:

- `generated_at`, `host`, `platform`: contexto de la ejecución.
- `summary`: número de resultados por estado.
- `findings`: ID, título, severidad, evidencia, criterio esperado (`expected`), riesgo potencial (`risk`), recomendación y si es remediable.
- `scope`: cantidad de comprobaciones y familias de controles. Los cinco servicios tienen IDs propios `CIS-LITE-005-TELNET`, `-RSH`, `-REXEC`, `-TFTP` y `-XINETD`; pertenecen a una misma familia.

Los reportes Markdown separan observación, criterio, riesgo y acción. Los PASS muestran «Sin cambios necesarios». La severidad expresa el impacto potencial del incumplimiento, no una corrección pendiente en un control aprobado. Los lectores JSON deben aceptar los campos adicionales; cambia el ID de cada servicio. Los reportes anteriores todavía pueden renderizarse, indicando los campos no registrados. No se calcula un porcentaje de cumplimiento CIS.

Los hallazgos tienen estas interpretaciones:

| Estado | Significado | Acción esperada |
|---|---|---|
| PASS | El criterio revisado se cumple | Conservar como evidencia |
| FAIL | Se detectó una configuración insegura | Revisar, aprobar y corregir |
| WARN | No se cumple una recomendación o no se pudo concluir | Analizar el contexto |
| INFO | Información contextual o inaplicabilidad explícitamente establecida | Revisar el alcance |

El programa usa `0` sin FAIL, `1` con FAIL (también con excepciones si se indica --fail-on-exceptions) y `2` ante errores operativos. --fail-on-inconclusive da prioridad a 2 cuando falta evidencia, incluso exceptuada; las advertencias puramente consultivas no lo activan. `0` no garantiza que todos los controles hayan podido evaluarse. Los errores de ejecución, herramientas ausentes y datos incompletos producen `WARN`, no `INFO` ni un PASS por defecto.

Los comandos se ejecutan con `LC_ALL=C`, `LANG=C` y `LANGUAGE=C` en su entorno hijo, manteniendo sin cambios el entorno del proceso padre. El tiempo máximo de consulta es 12 segundos; un timeout se registra internamente con código 124 y un error al iniciar el comando con 127. SSH informa los tres controles como WARN cuando la consulta efectiva falla, y no ofrece remediar valores ausentes o desconocidos.

## 5. Remediación y protección contra bloqueos

No existe una opción “arreglar todo”. Se debe elegir un control y confirmar el cambio:

```bash
sudo python3 security_auditor.py --remediate permissions --yes
sudo python3 security_auditor.py --remediate ssh-root-login --yes
```

`permissions` comprueba ambos archivos antes de modificar, rechaza enlaces y archivos no regulares, establece UID root solo cuando corresponde y elimina únicamente permisos excedentes. Conserva los permisos más restrictivos y el grupo; no lee contenidos. Usa descriptores y verifica los metadatos después del cambio. La mejora 8 intenta restaurar y verificar los metadatos ante fallos, sin garantizar atomicidad entre archivos ni recuperación ante corte de energía. `ssh-root-login` rechaza configuraciones con `Match` o `Include` para exigir revisión manual de las excepciones. En configuraciones simples crea una copia privada con modo `0600` y marca temporal con microsegundos, aplica `PermitRootLogin no` al principio y ejecuta `sshd -t` y `sshd -T`. Si falla la validación o el valor efectivo no es `no`, restaura el contenido original. No recarga el servicio: el operador debe recargarlo y probar una nueva conexión antes de cerrar su sesión existente.

La auditoría predeterminada con `sshd -T` consulta valores globales. `--ssh-context 'user=root,addr=127.0.0.1,host=localhost'` agrega una consulta `-C` para ese contexto, sin abrir una sesión SSH. Es repetible hasta 16 veces; user/addr son obligatorios, host/laddr/lport opcionales. addr es la IP de origen del cliente; laddr/lport son dirección y puerto locales del servidor. Si faltan atributos exigidos por Match, la consulta puede quedar como WARN. Se rechazan campos desconocidos, duplicados, valores vacíos, separadores y puertos inválidos. Contextos equivalentes se deduplican y los IDs usan un sufijo CTX estable. JSON añade context y source a cada hallazgo. Sólo se evalúan los contextos suministrados, no todas las conexiones posibles.

`--ssh-config` selecciona otro archivo para consulta. No se admite --remediate junto a --ssh-context o --ssh-config. Los hallazgos contextuales y de archivos alternativos no se anuncian como remediables. No se recargan servicios.

without-password se interpreta como alias de prohibit-password: deshabilita contraseña e interacción para root, pero incumple la política de prohibir todo login directo de root. forced-commands-only tiene una explicación diferente. CIS-LITE-007 incorpora PubkeyAuthentication, KbdInteractiveAuthentication, UsePAM y AuthenticationMethods. Una secuencia con llave y otro método se informa como INFO si los parámetros necesarios están reconocidos y habilitados; alternativas que admiten interacción, datos incompletos o métodos requeridos deshabilitados producen WARN. Ningún resultado confirma factores independientes, la configuración interna de PAM ni MFA real. PASS en el control 004 sólo se refiere a PasswordAuthentication: no implica que keyboard-interactive esté deshabilitado.

No se cambia automáticamente `PasswordAuthentication`: una configuración incorrecta de llaves puede bloquear al operador. Antes de desactivarla, mantenga una segunda sesión abierta, confirme que una cuenta no-root accede por llave y valide la configuración con `sudo sshd -t`.

Tampoco se aplican reglas de firewall ni se deshabilitan servicios porque esos cambios requieren conocer puertos, dependencias y ruta de acceso de cada host.

## 6. Operación en Vagrant / home lab

Ejemplo de uso desde una copia del repositorio compartida como /vagrant:

```bash
python3 /vagrant/tools/build_distribution.py --output /vagrant/reports/distribution
python3 /vagrant/tools/build_distribution.py --verify /vagrant/reports/distribution
python3 /vagrant/reports/distribution/linux-security-auditor.pyz \
  --extended --fail-on-inconclusive --output /vagrant/reports/initial.json
```

No requiere instalar módulos globalmente. Examine el código de salida: 1 indica
hallazgos y 2 puede indicar auditoría incompleta bajo el modo estricto; no oculte
indiscriminadamente errores de construcción o verificación. Los reportes quedan
en la carpeta privada de trabajo. La ejecución sin sudo tiene visibilidad limitada.

## 7. Buenas prácticas posteriores

1. Haga copia o snapshot de la VM antes de cambiar SSH/firewall.
2. Pruebe en una VM equivalente antes que en producción.
3. Documente excepciones y su fecha de revisión.
4. Compruebe el acceso tras cada modificación.
5. Complete la evaluación con actualizaciones, MFA/bastion, logs, backups, SELinux/AppArmor, nftables/firewalld y escáneres de vulnerabilidades.

## 8. Generación del PDF

`MANUAL.pdf` es la versión imprimible de este documento. Para regenerarlo con Python:

```bash
python3 tools/build_pdf.py docs/MANUAL.md docs/MANUAL.pdf
```

El script utiliza solo la biblioteca estándar de Python y genera un PDF básico, por lo que no requiere Pandoc ni conexión a Internet.

## Ampliaciones 5 y 6

Consulte [firewall](MEJORA-05-FIREWALL.md) y [servicios](MEJORA-06-SERVICIOS.md). Las consultas son de solo lectura. Se evalúan gestores y familias por separado; un PASS de política no garantiza seguridad global. Los servicios combinan unidades, habilitación, procesos y puertos; un puerto convencional sin identificación genera WARN.

## Mejora 7: planificación

`--remediate permissions --dry-run` y `--remediate ssh-root-login --dry-run`
seleccionan un control sin aplicarlo. Se exponen diferencias semánticas, archivos,
precondiciones y recuperación, sin incluir el contenido completo de SSH. No se
requiere root/--yes; incluso --yes no convierte dry-run en aplicación.
Con --output se escribe únicamente el informe pedido; sin él sólo se emite stdout.

Los estados planned/no_changes devuelven 0 y blocked devuelve 2. Es un esquema de
plan diferente del reporte de auditoría: no tiene summary/findings. La sintaxis
SSH se valida durante la aplicación, no se certifica al planificar. No hay rollback
transaccional de permisos. Un plan bloqueado no constituye una orden aplicable.
Las correcciones reales exigen root y --yes y vuelven a inspeccionar el host.
Match/Include, enlaces o configuración inaccesible bloquean la corrección SSH;
los hallazgos ya no la anuncian como remediable en esos casos.

## Recuperación e integración (8 y 9)

Consulte MEJORA-08-RECUPERACION.md para locks, restauración y --remediation-log.
La aplicación SSH valida un candidato y conserva respaldo antes de sustituir
atómicamente el archivo. No se recargan servicios. La recuperación es de mejor
esfuerzo y no debe sobrescribir ediciones concurrentes. Registros nuevos 0600 y
journals ajenos no se sobrescriben. Mantener evidencia y snapshot para producción.

integration/vm_checks.py --fixtures-only ejercita el recorrido sobre archivos
sintéticos y UID aislado. No remedia /etc. Ver MEJORA-09-INTEGRACION-VM.md para
VMs configurables y CI en Ubuntu/Debian. No confundir una omisión con prueba exitosa.


## Mejoras 10–14

Perfiles explícitos y excepciones temporales (MEJORA-10); controles adicionales con --extended (MEJORA-11); ejecución SSH de lectura y plantilla Jenkins (MEJORA-12); --compare para reportes versionados (MEJORA-13); resumen coverage y duración (MEJORA-14). Consulte los documentos individuales para comandos, criterios y límites. Ningún PASS certifica conformidad CIS.


## Distribución portable (mejora 15)

Ejecute `python3 tools/build_distribution.py` y verifique con `python3 tools/build_distribution.py --verify reports/distribution`. El archivo `reports/distribution/linux-security-auditor.pyz` funciona con Python 3.10+ sin pip. Consulte MEJORA-15-DISTRIBUCION-INTEGRIDAD.md para instalación en la cuenta del operador. SHA-256 detecta alteraciones respecto de un manifiesto confiable; no es una firma de autoría. La distribución conserva la auditoría de lectura predeterminada y las confirmaciones de remediación.


## Versión 0.17.0 — Diagnósticos y ACL (mejoras 16–17)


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

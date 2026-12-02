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
README.md            # Inicio rápido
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


### Versión 0.17.0: diagnóstico y ACL

```bash
python3 security_auditor.py --extended --fail-on-inconclusive --output reports/actual.json
python3 tools/audit_remote.py HOST_AUTORIZADO --user USUARIO --extended --fail-on-inconclusive
```

Los estados se complementan con causas estructuradas. Los controles ACL distinguen
concesiones efectivas y permisos bloqueados por máscara; usan getfacl o la API xattr
de Linux sin instalar paquetes. Consulte la [documentación consolidada 16–17](docs/MEJORAS-16-17.md)
para interpretación, códigos de salida, pruebas y límites.

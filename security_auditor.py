#!/usr/bin/env python3
"""Auditor de endurecimiento ligero para hosts Linux.

No sustituye una evaluación CIS certificada. Ejecutar como root mejora la
visibilidad, pero el modo de auditoría no modifica el sistema.
"""

from __future__ import annotations

import argparse
import grp
import hashlib
import ipaddress
import json
import os
import shutil
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
import audit_diagnostics as diagnostics
import acl_checks
import host_checks
import remediation_plan
import remediation_transaction
from auditor_version import VERSION
import audit_policy
import extended_controls
import report_analysis
import time


@dataclass
class Finding:
    id: str
    title: str
    status: str  # PASS, FAIL, WARN, INFO
    severity: str
    evidence: str
    recommendation: str
    remediable: bool = False
    expected: str = ""
    risk: str = ""
    context: dict[str, str] = field(default_factory=dict)
    source: str = ""
    observed: dict[str, object] = field(default_factory=dict)
    assessment: str = ''
    reason: str = ''
    diagnostics: list[dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.assessment, self.reason = diagnostics.defaults(self.status, self.assessment, self.reason)
        family = control_family(self.id)
        details = {
            "CIS-LITE-001": ("Archivo regular, UID 0 y permisos contenidos en 0644.", "Alteración de las cuentas del sistema."),
            "CIS-LITE-002": ("Archivo regular, UID 0; máximo 0640 para grupo root/shadow, o 0600 para otro grupo.", "Exposición o alteración de hashes de contraseñas."),
            "CIS-LITE-003": ("PermitRootLogin no en el contexto evaluado.", "Acceso administrativo directo con la cuenta root."),
            "CIS-LITE-004": ("PasswordAuthentication no, según la política de acceso por llave.", "Intentos de autenticación mediante contraseñas."),
            "CIS-LITE-005": ("La unidad consultada no debe estar activa.", "Exposición de servicios heredados o innecesarios."),
            "CIS-LITE-006": ("Firewall soportado consultable y criterio restrictivo comprobado.", "Exposición de servicios sin el filtrado previsto."),
            "CIS-LITE-007": ("Identificar vías interactivas y requisitos de autenticación; MFA requiere verificación adicional.", "Confundir una secuencia de métodos con factores independientes o una política sin contraseñas."),
        }
        expected, risk = details.get(family, ("Consultar la definición del control.", "Evaluar el impacto del incumplimiento."))
        self.expected = self.expected or expected
        self.risk = self.risk or risk
        if self.status == "PASS":
            self.recommendation = "Sin cambios necesarios."


def control_family(identifier: str) -> str:
    return "-".join(identifier.split("-")[:3]) if identifier.startswith("CIS-LITE-") else identifier


def command(args: list[str]) -> tuple[int, str, str]:
    """Run a command without a shell and return decoded output."""
    environment = os.environ.copy()
    environment.update(LC_ALL="C", LANG="C", LANGUAGE="C")
    try:
        result = subprocess.run(args, text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=12, check=False, env=environment)
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", diagnostics.ReasonText("Tiempo de espera agotado (12 segundos); comprobación inconclusa.", "timeout")
    except OSError as exc:
        reason = "tool_missing" if isinstance(exc, FileNotFoundError) else diagnostics.os_reason(exc)
        return 127, "", diagnostics.ReasonText(f"No se pudo ejecutar el comando: {exc}", reason)


ACCOUNT_FILES = (
    (Path("/etc/passwd"), "CIS-LITE-001", "Permisos de /etc/passwd"),
    (Path("/etc/shadow"), "CIS-LITE-002", "Permisos de /etc/shadow"),
)


def allowed_account_mode(path: Path, metadata: os.stat_result) -> int:
    """Maximum mode, never a target to which restrictive modes are expanded.

    shadow may be group-readable only by GID 0 or the local NSS group `shadow`.
    An unrelated/unknown group is preserved, but must have no access.
    """
    if path.name == "passwd":
        return 0o644
    if not metadata.st_mode & 0o040 or metadata.st_gid == 0:
        return 0o640
    try:
        trusted = grp.getgrgid(metadata.st_gid).gr_name == "shadow"
    except KeyError:
        trusted = False
    return 0o640 if trusted else 0o600


def audit_file_permissions() -> list[Finding]:
    findings: list[Finding] = []
    for path, check_id, title in ACCOUNT_FILES:
        metadata_available = False
        try:
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode):
                findings.append(Finding(check_id, title, "WARN", "high", f"{path} no es un archivo regular (o es un enlace).", "Revise el tipo de archivo manualmente.", reason="unsafe_file_type"))
                continue
            metadata_available = True
            allowed = allowed_account_mode(path, metadata)
        except OSError as exc:
            findings.append(Finding(check_id, title, "WARN", "medium", f"No se pudieron evaluar metadatos/grupo de {path}: {exc}", "Revise existencia, acceso a metadatos y resolución del grupo; vuelva a auditar.", reason="lookup_failed" if metadata_available else diagnostics.os_reason(exc)))
            continue
        mode = stat.S_IMODE(metadata.st_mode)
        status = "FAIL" if metadata.st_uid != 0 or mode & ~allowed else "PASS"
        target = mode & allowed
        evidence = f"modo={mode:04o}, uid={metadata.st_uid}, gid={metadata.st_gid}; máximo permitido={allowed:04o}"
        recommendation = (
            f"Asegure propietario root y quite permisos excedentes (modo resultante {target:04o}); conserve el grupo."
            if status == "FAIL" else "Sin cambios necesarios."
        )
        findings.append(Finding(
            check_id, title, status, "high", evidence,
            recommendation,
            remediable=status == "FAIL",
        ))
    if any(item.status == 'WARN' for item in findings):
        for item in findings:
            item.remediable = False
    return findings


def normalize_ssh_context(context: dict[str, str]) -> dict[str, str]:
    """Validate -C values; never accept an extra field hidden in a value."""
    if not {"user", "addr"} <= context.keys():
        raise ValueError("Cada contexto SSH requiere user y addr.")
    if context.keys() - {"user", "addr", "host", "laddr", "lport"}:
        raise ValueError("Contexto SSH con campos no soportados.")
    normalized = {}
    for key, value in sorted(context.items()):
        if not isinstance(value, str) or not value or any(char in ",=" or char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError(f"Valor inválido para {key}.")
        if key in {"addr", "laddr"}:
            value = str(ipaddress.ip_address(value))
        if key == "lport":
            if not value.isascii() or not value.isdigit() or not 1 <= int(value) <= 65535:
                raise ValueError("lport debe estar entre 1 y 65535.")
            value = str(int(value))
        normalized[key] = value
    return normalized


def parse_ssh_context(value: str) -> dict[str, str]:
    try:
        context = {}
        for item in value.split(","):
            key, separator, data = item.partition("=")
            if not separator or key in context:
                raise ValueError("Contexto SSH inválido o con campos duplicados.")
            context[key] = data
        return normalize_ssh_context(context)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def ssh_context_spec(context: dict[str, str]) -> str:
    return ",".join(f"{key}={value}" for key, value in normalize_ssh_context(context).items())


SSH_KEYS = {"permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication", "usepam", "authenticationmethods"}


def ssh_effective_settings(context: dict[str, str] | None = None, config: Path | None = None) -> tuple[dict[str, str], str]:
    sshd = shutil.which("sshd")
    config = config if config is not None else Path("/etc/ssh/sshd_config")
    try:
        available = bool(sshd) and config.exists()
    except OSError as exc:
        return {}, diagnostics.ReasonText(f"No se pudo comprobar el archivo de configuración SSH: {exc}", diagnostics.os_reason(exc))
    if not available:
        return {}, diagnostics.ReasonText("sshd o /etc/ssh/sshd_config no está disponible", "tool_missing" if not sshd else "file_missing")
    args = [sshd, "-T", "-f", str(config)]
    if context is not None:
        try:
            args.extend(["-C", ssh_context_spec(context)])
        except ValueError as exc:
            return {}, diagnostics.ReasonText(f"Contexto SSH inválido: {exc}", "unexpected_output")
    code, stdout, stderr = command(args)
    if code != 0:
        return {}, diagnostics.ReasonText(f"sshd -T falló (código {code}): {stderr or stdout or 'sin detalles'}", diagnostics.command_reason(code, stdout, stderr))
    settings: dict[str, str] = {}
    for line in stdout.splitlines():
        parts = line.split(None, 1)
        if not parts:
            continue
        key, value = parts[0], parts[1] if len(parts) == 2 else ""
        if key in SSH_KEYS:
            if key in settings:
                return {}, diagnostics.ReasonText(f"sshd -T devolvió un parámetro duplicado: {key}", "unexpected_output")
            settings[key] = value.strip().lower()
    return (settings, "") if settings else ({}, diagnostics.ReasonText("sshd -T no devolvió parámetros reconocidos.", "unexpected_output"))


def ssh_authentication_finding(settings: dict[str, str]) -> Finding:
    keys = ("passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication", "usepam")
    methods = settings.get("authenticationmethods", "unknown")
    evidence = "; ".join(f"{key}={settings.get(key, 'unknown')}" for key in (*keys, "authenticationmethods"))
    action = "Revise las rutas de autenticación y verifique los factores reales; no desactive métodos sin probar acceso alternativo."
    if any(settings.get(key) not in {"yes", "no"} for key in keys):
        return Finding("CIS-LITE-007", "SSH: interacción y requisitos de autenticación", "WARN", "medium", evidence + "; datos incompletos", action, reason="unexpected_output")
    if methods == "any":
        status = "PASS" if settings["passwordauthentication"] == settings["kbdinteractiveauthentication"] == "no" and settings["pubkeyauthentication"] == "yes" else "WARN"
        evidence += "; sin secuencia obligatoria de métodos; MFA no verificada"
    else:
        alternatives = [item.split(",") for item in methods.split()]
        supported = {"publickey", "password", "keyboard-interactive", "gssapi-with-mic", "hostbased"}
        valid = bool(alternatives) and all(
            method.split(":", 1)[0] in supported and (":" not in method or (method.startswith("keyboard-interactive:") and bool(method.partition(":")[2])))
            for chain in alternatives for method in chain
        )
        if not valid:
            return Finding("CIS-LITE-007", "SSH: interacción y requisitos de autenticación", "WARN", "medium", evidence + "; secuencia desconocida", action, reason="unexpected_output")
        bases = [[method.split(":", 1)[0] for method in chain] for chain in alternatives]
        options = {"publickey": "pubkeyauthentication", "password": "passwordauthentication", "keyboard-interactive": "kbdinteractiveauthentication"}
        disabled = any(settings[options[method]] == "no" for chain in bases for method in chain if method in options)
        multiple = all("publickey" in chain and len(chain) > 1 for chain in bases)
        interactive = any(method in {"password", "keyboard-interactive"} for chain in bases for method in chain)
        only_key = all(chain == ["publickey"] for chain in bases)
        status = "WARN" if disabled else ("PASS" if only_key else ("INFO" if multiple else ("WARN" if interactive else "INFO")))
        evidence += "; " + ("hay secuencias con métodos deshabilitados" if disabled else ("todas las alternativas exigen llave y una secuencia adicional" if multiple else "alternativas explícitas de autenticación"))
        evidence += "; la configuración no demuestra independencia de factores ni MFA real"
    return Finding("CIS-LITE-007", "SSH: interacción y requisitos de autenticación", status, "medium", evidence, action, assessment="advisory" if status in {"WARN", "INFO"} else "conclusive")


def audit_ssh_context(context: dict[str, str] | None = None, config: Path | None = None) -> list[Finding]:
    settings, error = ssh_effective_settings() if context is None and config is None else ssh_effective_settings(context, config)
    if error:
        return [Finding(check_id, title, "WARN", "medium", error, "Revise disponibilidad, permisos y configuración de sshd; vuelva a auditar.", reason=getattr(error, "reason", "visibility_incomplete")) for check_id, title in (
            ("CIS-LITE-003", "SSH: acceso directo de root"),
            ("CIS-LITE-004", "SSH: autenticación por contraseña"),
            ("CIS-LITE-007", "SSH: interacción y requisitos de autenticación"),
        )]

    findings: list[Finding] = []
    root_login = settings.get("permitrootlogin", "unknown")
    root_meanings = {
        "no": "acceso SSH de root prohibido",
        "yes": "la configuración permite el acceso SSH directo de root",
        "without-password": "alias de prohibit-password: prohíbe contraseña e interacción para root, pero no todas las formas de acceso",
        "prohibit-password": "prohíbe contraseña e interacción para root, pero no todas las formas de acceso",
        "forced-commands-only": "permite llave de root sólo con comando forzado",
    }
    root_known = root_login in {"yes", "no", "prohibit-password", "without-password", "forced-commands-only"}
    findings.append(Finding(
        "CIS-LITE-003", "SSH: acceso directo de root",
        ("PASS" if root_login == "no" else "FAIL") if root_known else "WARN", "high",
        f"permitrootlogin={root_login}; {root_meanings.get(root_login, 'valor no reconocido')}",
        "Defina PermitRootLogin no." if root_known else "No se obtuvo un valor válido; revise sshd -T antes de corregir.",
        reason="unexpected_output" if not root_known else "",
        remediable=root_known and root_login != "no" and context is None and config is None and ssh_remediation_capability()[0],
    ))
    password_auth = settings.get("passwordauthentication", "unknown")
    # Password auth can be required by an organization's access model, therefore
    # this remains advisory and is intentionally not auto-remediated.
    findings.append(Finding(
        "CIS-LITE-004", "SSH: autenticación por contraseña",
        "PASS" if password_auth == "no" else "WARN", "medium",
        f"passwordauthentication={password_auth}",
        "No se obtuvo un valor válido; revise sshd -T antes de corregir." if password_auth not in {"yes", "no"} else "Tras verificar acceso por llave para una cuenta administrativa, defina PasswordAuthentication no.",
        assessment="advisory" if password_auth == "yes" else "",
        reason="unexpected_output" if password_auth not in {"yes", "no"} else "",
    ))
    findings.append(ssh_authentication_finding(settings))
    for finding in findings:
        finding.observed = {key: value for key, value in settings.items() if key in SSH_KEYS}
    return findings


def audit_ssh(contexts: list[dict[str, str]] | None = None, config: Path | None = None) -> list[Finding]:
    if contexts and len(contexts) > 16:
        raise ValueError("Se admiten como máximo 16 contextos SSH.")
    results = []
    seen = set()
    for context in [None, *(contexts or [])]:
        spec = ssh_context_spec(context) if context is not None else "global (sin evaluación Match por conexión)"
        if spec in seen:
            continue
        seen.add(spec)
        source = str(config) if config is not None else "/etc/ssh/sshd_config"
        for finding in audit_ssh_context(context, config):
            if context is not None:
                suffix = hashlib.sha256(spec.encode()).hexdigest()[:12].upper()
                finding.id += f"-CTX-{suffix}"
                finding.context = normalize_ssh_context(context)
                finding.remediable = False
            if config is not None:
                finding.remediable = False
            finding.source = source
            finding.evidence = f"archivo={source}; contexto={spec}; {finding.evidence}"
            results.append(finding)
    return results


def service_is_active(name: str) -> tuple[bool | None, str]:
    if not shutil.which("systemctl"):
        return None, diagnostics.ReasonText("systemctl no está disponible", "tool_missing")
    code, stdout, stderr = command(["systemctl", "is-active", name])
    if code == 0 and stdout == "active":
        return True, stdout
    if code == 3 and stdout in {"inactive", "failed"}:
        return False, stdout
    return None, diagnostics.ReasonText(f"Estado no concluyente (código {code}): {stderr or stdout or 'sin salida'}", diagnostics.command_reason(code, stdout, stderr))


def audit_services_legacy() -> list[Finding]:
    legacy = {
        "telnet.socket": "Telnet transmite credenciales sin cifrado",
        "rsh.socket": "rsh no proporciona autenticación ni cifrado modernos",
        "rexec.socket": "rexec es un servicio remoto obsoleto",
        "tftp.socket": "TFTP no proporciona autenticación",
        "xinetd.service": "xinetd suele exponer servicios heredados",
    }
    findings: list[Finding] = []
    for unit, reason in legacy.items():
        check_id = f"CIS-LITE-005-{unit.split('.')[0].upper()}"
        active, evidence = service_is_active(unit)
        if active is None:
            findings.append(Finding(check_id, f"Servicio {unit}", "WARN", "medium", evidence, "No se pudo comprobar el estado; revise systemd, permisos y nombre de unidad.", reason=getattr(evidence, "reason", "visibility_incomplete")))
        elif active:
            findings.append(Finding(check_id, f"Servicio {unit}", "FAIL", "medium", reason, f"Deshabilite el servicio si no existe una necesidad documentada: systemctl disable --now {unit}"))
        else:
            findings.append(Finding(check_id, f"Servicio {unit}", "PASS", "low", evidence, "Sin cambios necesarios."))
    return findings


def audit_firewall_primary() -> list[Finding]:
    findings: list[Finding] = []
    ufw = shutil.which("ufw")
    if ufw:
        code, stdout, stderr = command([ufw, "status"])
        statuses = [line.strip() for line in stdout.splitlines() if line.strip().startswith("Status:")]
        status = "WARN"
        if code == 0 and len(statuses) == 1 and statuses[0] in {"Status: active", "Status: inactive"}:
            status = "PASS" if statuses[0] == "Status: active" else "FAIL"
        findings.append(Finding(
            "CIS-LITE-006", "Firewall UFW",
            status, "high", f"código={code}; {stdout or stderr or 'Sin salida'}",
            "No se pudo interpretar o ejecutar ufw status; revise el diagnóstico antes de cambiar reglas." if status == "WARN" else "Defina reglas explícitas de acceso administrativo y active UFW.",
            expected="Consulta UFW correcta y un único Status: active.",
            reason=diagnostics.command_reason(code, stdout, stderr) if status == "WARN" else "",
        ))
        return findings

    iptables = shutil.which("iptables")
    if iptables:
        code, stdout, stderr = command([iptables, "-S"])
        policies = [line.split() for line in stdout.splitlines() if line.split()[:2] == ["-P", "INPUT"]]
        # Only DROP is a recognized restrictive built-in policy. REJECT is a
        # rule target, not a valid default policy. ACCEPT alone says too little
        # about filtering rules to establish either protection or its absence.
        drop_default = len(policies) == 1 and policies[0] == ["-P", "INPUT", "DROP"]
        findings.append(Finding(
            "CIS-LITE-006", "Firewall iptables",
            "PASS" if code == 0 and drop_default else "WARN", "high",
            f"código={code}; " + ("; ".join(" ".join(policy) for policy in policies) if code == 0 and policies else (stderr or stdout or "No se pudieron leer políticas")),
            "Revise reglas persistentes y use una política INPUT restrictiva sin bloquear su acceso actual.",
            expected="Consulta iptables correcta y una única política INPUT DROP; no evalúa todas las reglas.",
            assessment="advisory" if code == 0 and len(policies) == 1 and policies[0] == ["-P", "INPUT", "ACCEPT"] else "",
            reason="policy_review" if code == 0 and policies == [["-P", "INPUT", "ACCEPT"]] else (diagnostics.command_reason(code, stdout, stderr) if code != 0 or not drop_default else ""),
        ))
        return findings

    return [Finding("CIS-LITE-006", "Firewall", "WARN", "high", "No se encontró UFW ni iptables.", "Instale y configure un firewall compatible con su distribución.", reason="tool_missing")]


def audit_services() -> list[Finding]:
    return host_checks.services(command, shutil.which, Finding)


def audit_firewall() -> list[Finding]:
    primary = audit_firewall_primary()
    for item in primary:
        if 'UFW' in item.title and item.status == 'FAIL':
            item.status = 'WARN'
            item.assessment, item.reason = 'advisory', 'backend_inactive'
            item.evidence += '; gestor UFW inactivo, no demuestra ausencia de otros filtros'
            item.recommendation = 'Revise los demás backends antes de elegir gestor; no active UFW automáticamente sobre reglas existentes.'
            item.expected = 'Identificar el estado de UFW sin inferir por sí solo la protección global del host.'
    return primary + host_checks.firewall_extensions(command, shutil.which, Finding, include_ipv4=any('UFW' in f.title for f in primary))


def audit(ssh_contexts: list[dict[str, str]] | None = None, ssh_config: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(audit_file_permissions())
    findings.extend(acl_checks.audit(ACCOUNT_FILES, command, shutil.which, Finding))
    findings.extend(audit_ssh(ssh_contexts, ssh_config) if ssh_contexts or ssh_config is not None else audit_ssh())
    findings.extend(audit_services())
    findings.extend(audit_firewall())
    return findings


def replace_or_append_directive(content: str, directive: str, value: str) -> str:
    """Set the global value before Include, preserving all Match sections."""
    lines = [f"{directive} {value}\n"]
    in_match = False
    for line in content.splitlines(keepends=True):
        stripped = line.strip()
        keyword = stripped.lower().split(None, 1)[0] if stripped else ""
        if keyword == "match":
            in_match = True
        if not in_match and keyword == directive.lower():
            continue
        lines.append(line)
    return "".join(lines)


def require_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("La remediación exige ejecutar como root (sudo).")


def ssh_remediation_capability(config: Path | None = None):
    return remediation_plan.ssh_capability(config if config is not None else Path('/etc/ssh/sshd_config'), shutil.which)


def plan_remediation(control: str) -> dict:
    if control == 'permissions':
        return remediation_plan.permissions(ACCOUNT_FILES, allowed_account_mode)
    if control == 'ssh-root-login':
        return remediation_plan.ssh(Path('/etc/ssh/sshd_config'), ssh_remediation_capability, replace_or_append_directive)
    raise ValueError('Control no soportado para planificación.')


def remediate_permissions(journal: Path | None = None) -> str:
    require_root()
    result = remediation_transaction.fix_permissions(ACCOUNT_FILES, allowed_account_mode, journal)
    return 'Sin cambios necesarios en los permisos de cuentas.' if not result['changed'] else json.dumps(result, ensure_ascii=False)


def remediate_ssh_root_login(journal: Path | None = None) -> str:
    require_root()
    config = Path("/etc/ssh/sshd_config")
    sshd = shutil.which("sshd")
    allowed, reason, original = ssh_remediation_capability(config)
    if not allowed:
        raise RuntimeError(reason)
    updated = replace_or_append_directive(original, "PermitRootLogin", "no")
    if updated == original:
        code, stdout, stderr = command([sshd, '-t', '-f', str(config)])
        settings, error = ssh_effective_settings()
        if code != 0 or error or settings.get('permitrootlogin') != 'no':
            raise RuntimeError(f'No se pudo validar SSH sin cambios: {stderr or stdout or error}')
        remediation_transaction.save_record(journal, {'control': 'ssh-root-login', 'status': 'no_changes', 'changed': False})
        return 'Sin cambios necesarios en PermitRootLogin.'
    def validate(path):
        code, stdout, stderr = command([sshd, '-t', '-f', str(path)])
        if code != 0:
            raise RuntimeError(f'Configuración SSH inválida: {stderr or stdout}')
    def effective(path):
        settings, error = ssh_effective_settings(config=path)
        if error:
            raise RuntimeError(error)
        return settings.get('permitrootlogin')
    result = remediation_transaction.fix_ssh(config, original, updated, validate, effective, journal)
    return f"PermitRootLogin no guardado y validado. Recargue SSH manualmente y pruebe el acceso. Respaldo: {result.get('backup')}"


def report_data(findings: list[Finding]) -> dict:
    counts = {status: sum(item.status == status for item in findings) for status in ("PASS", "FAIL", "WARN", "INFO")}
    return {
        "tool": "security_auditor",
        "tool_version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "host": os.uname().nodename,
        "platform": " ".join(os.uname()),
        "summary": counts,
        "scope": {
            "checks": len(findings),
            "control_families": len({control_family(item.id) for item in findings}),
        },
        "findings": [asdict(item) for item in findings],
    }


def markdown_report(data: dict) -> str:
    summary = data["summary"]
    rows = [
        "# Reporte de seguridad (CIS ligero)",
        "",
        f"- Host: `{data['host']}`",
        f"- Fecha UTC: `{data['generated_at']}`",
        f"- Resultado: {summary['PASS']} PASS, {summary['FAIL']} FAIL, {summary['WARN']} WARN, {summary['INFO']} INFO",
        f"- Perfil: {data.get('policy', {}).get('profile', 'servidor')}; exceptuados: {summary.get('EXCEPTED', 0)} (no se cuentan como PASS).",
        f"- Alcance: {data.get('scope', {}).get('checks', len(data['findings']))} comprobaciones; no representa un porcentaje de cumplimiento CIS.",
        "- Severidad: impacto potencial si el criterio se incumple; un PASS no requiere corrección.",
        "- SSH: configuración en disco; los resultados globales no cubren todos los Match ni prueban acceso real o MFA.",
        "",
        "| ID | Estado | Severidad | Control | Evaluación / causa | Evidencia | Criterio esperado | Riesgo del incumplimiento | Acción propuesta |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for item in data["findings"]:
        clean = lambda value: str(value).replace("|", "\\|").replace("\n", " ")
        values = dict(item)
        if item['status'] == 'EXCEPTED':
            values['status'] = f"EXCEPTED (criterio: {item['policy_status']}; base: {item['baseline_status']})"
        values["diagnosis"] = f"{item.get('assessment', 'no registrada')} / {item.get('reason', 'no registrada')}"
        values.setdefault("expected", "No registrado en este reporte anterior.")
        values.setdefault("risk", "No registrado en este reporte anterior.")
        rows.append("| {id} | {status} | {severity} | {title} | {diagnosis} | {evidence} | {expected} | {risk} | {recommendation} |".format(**{key: clean(value) for key, value in values.items()}))
    if 'diagnostics' in data:
        rows.extend(['', 'Comprobaciones con evidencia inconclusa: ' + str(data['diagnostics']['inconclusive_checks']), 'Causas: ' + json.dumps(data['diagnostics']['by_reason'], ensure_ascii=False)])
        for item in data['findings']:
            if item.get('diagnostics'):
                clean_diag = json.dumps(item['diagnostics'], ensure_ascii=False).replace('|', '\\|').replace('<', '&lt;').replace('>', '&gt;')
                rows.append(f"- {item['id']}: {clean_diag}")
    if 'coverage' in data:
        coverage = data['coverage']
        rows.extend(['', f"Revisión pendiente: {coverage['review']}; exceptuados: {coverage['excepted']}; duración: {data['execution']['duration_seconds']} s.", coverage['limitation']])
    if 'comparison' in data:
        rows.extend(['', 'Comparación de estados: ' + json.dumps(data['comparison']['counts'], ensure_ascii=False), 'Controles retirados o exceptuados no se consideran resueltos.'])
    exceptions = data.get('policy', {}).get('exceptions', [])
    if exceptions:
        import html
        rows.extend(['', '## Excepciones revisadas', '', '| ID | Host | Estado | Responsable | Vencimiento | Motivo |', '|---|---|---|---|---|---|'])
        for exception in exceptions:
            cells = [html.escape(str(exception[key])).replace('|', '\\|').replace('\n', ' ').replace('\r', ' ') for key in ('id', 'host', 'state', 'responsible', 'expires_at', 'reason')]
            rows.append('| ' + ' | '.join(cells) + ' |')
    return "\n".join(rows) + "\n"


def write_report(data: dict, output: Path, report_format: str) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    if report_format == "json":
        output.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    else:
        output.write_text(markdown_report(data), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fail-on-inconclusive', action='store_true', help='Devuelve 2 si queda evidencia inconclusa, incluso exceptuada')
    parser.add_argument("--version", action="version", version="linux-security-auditor " + VERSION)
    parser.add_argument("--format", choices=("json", "markdown"), default="json", help="Formato del reporte")
    parser.add_argument("--output", type=Path, help="Ruta de salida (por defecto: stdout)")
    parser.add_argument("--remediate", choices=("permissions", "ssh-root-login"), help="Control seguro que desea remediar")
    parser.add_argument("--yes", action="store_true", help="Confirma el cambio solicitado; obligatorio con --remediate")
    parser.add_argument('--extended', action='store_true', help='Controles adicionales de cuentas, sudoers y reloj, sólo lectura')
    parser.add_argument('--compare', type=Path, help='Reporte JSON anterior del mismo host y perfil')
    parser.add_argument('--profile', choices=tuple(audit_policy.PROFILES), default='servidor', help='Perfil explícito de evaluación')
    parser.add_argument('--exceptions', type=Path, help='JSON privado de excepciones por host/control con responsable y vencimiento')
    parser.add_argument('--fail-on-exceptions', action='store_true', help='Devuelve 1 también si se aplica alguna excepción')
    parser.add_argument('--remediation-log', type=Path, help='Registro privado de la operación, antes/después y recuperación; sólo al aplicar')
    parser.add_argument('--dry-run', action='store_true', help='Planifica el control indicado sin aplicar cambios ni requerir --yes/root')
    parser.add_argument("--ssh-context", action="append", type=parse_ssh_context, default=[], metavar="user=USUARIO,addr=IP[,host=NOMBRE,laddr=IP,lport=PUERTO]", help="Contexto de conexión SSH; repetible, máximo 16")
    parser.add_argument("--ssh-config", type=Path, help="Archivo de configuración SSH a consultar; sólo auditoría")
    args = parser.parse_args()
    if args.remediate and (args.profile != 'servidor' or args.exceptions or args.fail_on_exceptions):
        parser.error('Perfiles/excepciones son sólo de auditoría; no alteran una aplicación o plan explícitos.')
    if args.remediate and (args.extended or args.compare or args.fail_on_inconclusive):
        parser.error('--extended, --compare y --fail-on-inconclusive son sólo de auditoría.')
    if args.fail_on_exceptions and args.exceptions is None:
        parser.error('--fail-on-exceptions requiere --exceptions.')
    try:
        exceptions = audit_policy.load(args.exceptions) if args.exceptions else []
    except (OSError, ValueError) as exc:
        print(f'ERROR DE POLÍTICA: {exc}', file=sys.stderr)
        return 2
    if args.remediation_log and (not args.remediate or args.dry_run):
        parser.error('--remediation-log requiere una aplicación explícita, no auditoría ni dry-run.')
    if args.dry_run and not args.remediate:
        parser.error('--dry-run requiere seleccionar --remediate CONTROL.')
    if len(args.ssh_context) > 16:
        parser.error("Se admiten como máximo 16 contextos SSH.")
    if args.remediate and (args.ssh_context or args.ssh_config is not None):
        parser.error("--remediate no admite --ssh-context ni --ssh-config; estas opciones son de auditoría.")

    if args.dry_run:
        plan = plan_remediation(args.remediate)
        rendered = json.dumps(plan, ensure_ascii=False, indent=2) + '\n' if args.format == 'json' else remediation_plan.markdown(plan)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding='utf-8')
        else:
            print(rendered, end='')
        return 2 if plan['status'] == 'blocked' else 0

    if args.remediate:
        if not args.yes:
            parser.error("--remediate requiere --yes para evitar cambios accidentales.")
        actions: dict[str, Callable[[], str]] = {
            "permissions": lambda: remediate_permissions(args.remediation_log),
            "ssh-root-login": lambda: remediate_ssh_root_login(args.remediation_log),
        }
        try:
            print(f"REMEDITADO: {actions[args.remediate]()}", file=sys.stderr)
        except (PermissionError, RuntimeError, OSError) as exc:
            print(f"ERROR DE REMEDIACIÓN: {exc}", file=sys.stderr)
            return 2

    started = time.monotonic()
    data = report_data(audit(args.ssh_context, args.ssh_config) if args.ssh_context or args.ssh_config is not None else audit())
    if args.extended:
        extra = extended_controls.audit(command, Finding)
        extra.extend(acl_checks.audit([(Path('/etc/sudoers'), 'CIS-LITE-009', 'sudoers principal')], command, shutil.which, Finding))
        data['findings'].extend(asdict(item) for item in extra)
        data['scope']['checks'] = len(data['findings'])
        data['scope']['control_families'] = len({control_family(item['id']) for item in data['findings']})
    data = audit_policy.evaluate(data, args.profile, exceptions)
    data = report_analysis.enrich(data, time.monotonic() - started)
    if args.remediate:
        data['execution']['mode'] = 'explicit_remediation_then_audit'
    if args.compare:
        try:
            if args.compare.stat().st_size > 16 * 1024 * 1024:
                raise ValueError('Reporte anterior supera 16 MiB')
            previous = json.loads(args.compare.read_text(encoding='utf-8'))
            data['comparison'] = report_analysis.compare(previous, data)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            print(f'ERROR DE COMPARACIÓN: {exc}', file=sys.stderr)
            return 2
    if args.output:
        write_report(data, args.output, args.format)
        print(f"Reporte escrito en {args.output}", file=sys.stderr)
    elif args.format == "json":
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(markdown_report(data))
    if args.fail_on_inconclusive and data['diagnostics']['inconclusive_checks']:
        return 2
    return 1 if data["summary"]["FAIL"] or (args.fail_on_exceptions and data['summary'].get('EXCEPTED', 0)) else 0


if __name__ == "__main__":
    raise SystemExit(main())

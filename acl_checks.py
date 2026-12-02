"""Read-only Linux POSIX access ACL checks; never read sensitive file bodies."""
import errno
import os
import struct
import sys
import grp
import re
import stat
from audit_diagnostics import command_reason, os_reason


def parse_acl(text):
    entries = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'): continue
        match = re.fullmatch(r'(user|group|mask|other):([0-9]*):([r-][w-][x-])', line)
        if not match: raise ValueError('ACL no numérica o formato desconocido')
        tag, qualifier, permissions = match.groups()
        if tag in {'mask', 'other'} and qualifier: raise ValueError('Calificador inválido')
        if qualifier and int(qualifier) >= 0xffffffff:
            raise ValueError('ID fuera del rango Linux válido')
        qualifier = str(int(qualifier)) if qualifier else ''
        key = (tag, qualifier)
        if key in entries: raise ValueError('Entrada ACL duplicada')
        entries[key] = sum(bit for character, bit in zip(permissions, (4, 2, 1)) if character != '-')
    if not {('user', ''), ('group', ''), ('other', '')} <= entries.keys():
        raise ValueError('ACL base incompleta')
    if any(qualifier for tag, qualifier in entries) and ('mask', '') not in entries:
        raise ValueError('ACL extendida sin máscara')
    return entries



def read_linux_acl(path, metadata):
    """Linux POSIX ACL xattr v2; no contents read, no external executable."""
    if sys.platform != 'linux' or not hasattr(os, 'getxattr'):
        raise OSError(errno.ENOSYS, 'POSIX ACL xattr unavailable')
    try:
        value = os.getxattr(path, 'system.posix_acl_access', follow_symlinks=False)
    except OSError as exc:
        if exc.errno != errno.ENODATA: raise
        mode = stat.S_IMODE(metadata.st_mode)
        return {('user', ''): (mode >> 6) & 7, ('group', ''): (mode >> 3) & 7, ('other', ''): mode & 7}
    if len(value) < 4 or (len(value) - 4) % 8 or struct.unpack_from('<I', value)[0] != 2:
        raise ValueError('Formato xattr ACL no soportado')
    tags = {1: ('user', False), 2: ('user', True), 4: ('group', False), 8: ('group', True), 16: ('mask', False), 32: ('other', False)}
    lines = []
    for offset in range(4, len(value), 8):
        tag, permissions, identifier = struct.unpack_from('<HHI', value, offset)
        if tag not in tags or permissions > 7: raise ValueError('Entrada xattr inválida')
        name, named = tags[tag]
        if (named and identifier == 0xffffffff) or (not named and identifier != 0xffffffff):
            raise ValueError('ID xattr inválido')
        rights = ''.join(char if permissions & bit else '-' for char, bit in zip('rwx', (4, 2, 1)))
        lines.append(f"{name}:{identifier if named else ''}:{rights}")
    return parse_acl('\n'.join(lines))


def fingerprint(metadata):
    return tuple(getattr(metadata, name) for name in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_ctime_ns', 'st_mtime_ns'))


def inspect(entries, metadata, kind, group_lookup=grp.getgrgid):
    """Check potential grants, not whether a particular login can traverse a path."""
    mask = entries.get(('mask', ''), 7)
    mode = stat.S_IMODE(metadata.st_mode)
    expected = (entries[('user', '')] << 6) | (entries.get(('mask', ''), entries[('group', '')]) << 3) | entries[('other', '')]
    if mode & 0o777 != expected: raise ValueError('ACL y modo no coinciden')
    rows, violations, masked, groups, diagnostics = [], [], [], {}, []
    for (tag, qualifier), raw in entries.items():
        if tag == 'mask': continue
        effective = raw & mask if tag == 'group' or (tag == 'user' and qualifier) else raw
        shadowed = tag == 'user' and bool(qualifier) and int(qualifier) == metadata.st_uid
        if shadowed: effective = 0
        identifier = int(qualifier) if qualifier else (metadata.st_uid if tag == 'user' else metadata.st_gid if tag == 'group' else None)
        uncertain_group = False
        if tag == 'user':
            allowed = (4 if kind == 'sudoers' else 6) if identifier == 0 else (4 if kind == 'passwd' else 0)
        elif tag == 'group':
            trusted = identifier == 0
            if kind != 'passwd' and identifier != 0 and effective:
                try:
                    trusted = group_lookup(identifier).gr_name == 'shadow' if kind == 'shadow' else False
                except KeyError:
                    trusted = False
                except OSError:
                    uncertain_group = True
                    diagnostics.append({'probe': f'group:{identifier}', 'reason': 'lookup_failed'})
            groups[str(identifier)] = 'unresolved' if uncertain_group else ('trusted' if trusted else ('read_allowed' if kind == 'passwd' else 'untrusted'))
            allowed = 4 if uncertain_group or kind == 'passwd' or (kind in {'shadow', 'sudoers'} and trusted) else 0
        else:
            allowed = 4 if uncertain_group or kind == 'passwd' else 0
        label = f'{tag}:{qualifier}'
        row = {'entry': label, 'numeric_id': identifier, 'configured': raw, 'effective': effective, 'allowed': None if uncertain_group else allowed, 'shadowed_by_owner': shadowed}
        rows.append(row)
        if effective & ~allowed: violations.append(label)
        elif not shadowed and raw & ~allowed: masked.append(label)
    return rows, violations, masked, groups, diagnostics


def audit(files, run, which, finding, group_lookup=grp.getgrgid):
    results = []
    tool = which('getfacl')
    for path, base_id, title in files:
        kwargs = dict(expected='Sin permisos efectivos POSIX ACL por encima del criterio del archivo; grupos evaluados por GID.', risk='Una ACL puede conceder acceso adicional que el modo tradicional no identifica.', source=str(path))
        def emit(status, evidence, reason='', assessment='', observed=None, diagnostic_entries=None):
            results.append(finding(base_id + '-ACL', 'ACL: ' + title, status, 'high', evidence,
                'Revise las entradas numéricas, la máscara y el grupo; este control no modifica ACL.',
                reason=reason, assessment=assessment, observed=observed or {}, diagnostics=diagnostic_entries or [], **kwargs))
        try:
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode):
                emit('WARN', 'No se consulta ACL de enlaces ni archivos no regulares.', 'unsafe_file_type'); continue
        except OSError as exc:
            emit('WARN', 'Metadatos no disponibles.', os_reason(exc)); continue
        try:
            if tool:
                code, out, err = run([tool, '-acpnEP', '--', str(path)])
                if code != 0:
                    emit('WARN', f'getfacl terminó con código {code}: {err or out}', command_reason(code, out, err)); continue
                entries = parse_acl(out)
                backend = 'getfacl'
            else:
                entries = read_linux_acl(path, before)
                backend = 'linux_xattr'
            if fingerprint(before) != fingerprint(path.lstat()):
                emit('WARN', 'El archivo cambió durante la consulta ACL.', 'changed_during_check'); continue
            rows, violations, masked, groups, partial = inspect(entries, before, path.name, group_lookup)
            if fingerprint(before) != fingerprint(path.lstat()):
                emit('WARN', 'El archivo cambió durante la evaluación ACL.', 'changed_during_check'); continue
        except OSError as exc:
            emit('WARN', 'No se pudo verificar identidad o resolver el grupo.', os_reason(exc)); continue
        except ValueError:
            emit('WARN', 'ACL inválida, incompleta o inconsistente con los metadatos.', 'unexpected_output'); continue
        observation = {'backend': backend, 'entries': rows, 'groups': groups, 'violations': violations, 'masked_grants': masked}
        if violations:
            emit('FAIL', 'Permisos efectivos excedentes: ' + ', '.join(violations), observed=observation, diagnostic_entries=partial)
        elif partial:
            emit('WARN', 'Resolución de grupos incompleta; revise los permisos observados.', 'lookup_failed', observed=observation, diagnostic_entries=partial)
        elif masked:
            emit('WARN', 'Permisos configurados excedentes, actualmente bloqueados por la máscara: ' + ', '.join(masked), 'acl_masked_grants', 'advisory', observation)
        else:
            emit('PASS', 'ACL consultada; no se detectan permisos efectivos excedentes dentro del criterio.', observed=observation)
    return results

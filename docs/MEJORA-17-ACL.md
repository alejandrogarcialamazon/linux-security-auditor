# Mejora 17 — Auditoría de permisos efectivos POSIX ACL

Versión 0.17.0, 2026-12-01. Añade controles de acceso ACL para passwd/shadow
y sudoers con --extended. Consulta getfacl o xattr Linux sin modificar ACL;
evalúa máscara, propietario y grupos por identidad numérica.

Criterios exactos, ejemplos, límites, pruebas y operación en la
[documentación consolidada de las mejoras 16–17](../README.md#mejoras-16-y-17).

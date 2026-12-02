"""Structured assessment reasons, independent from policy severity/status."""
import errno

INCONCLUSIVE_REASONS = frozenset({
    'permission_denied', 'tool_missing', 'timeout', 'unsupported_platform',
    'unsupported_filesystem', 'file_missing', 'io_error', 'command_failed',
    'unexpected_output', 'lookup_failed', 'unsafe_file_type', 'changed_during_check',
    'visibility_incomplete',
})


class ReasonText(str):
    """Preserve the existing text/tuple APIs while carrying an explicit reason."""
    def __new__(cls, value, reason):
        instance = super().__new__(cls, value)
        instance.reason = reason
        return instance


def os_reason(error):
    if isinstance(error, PermissionError): return 'permission_denied'
    if isinstance(error, FileNotFoundError): return 'file_missing'
    if error.errno in {errno.ENOSYS}: return 'unsupported_platform'
    if error.errno in {errno.ENOTSUP, errno.EOPNOTSUPP}: return 'unsupported_filesystem'
    return 'io_error'


def command_reason(code, stdout='', stderr=''):
    explicit = getattr(stderr, 'reason', None)
    if explicit: return explicit
    if code == 124: return 'timeout'
    if code == 127: return 'tool_missing'
    if code == 0: return 'unexpected_output'
    # Known C-locale diagnostics only. Unknown messages remain command_failed.
    text = (str(stderr) + '\n' + str(stdout)).lower()
    if any(value in text for value in ('permission denied', 'operation not permitted', 'must be root', 'you need to be root', 'not authorized', 'access denied')):
        return 'permission_denied'
    if any(value in text for value in ('not been booted with systemd', 'not supported on this platform')):
        return 'unsupported_platform'
    if 'operation not supported' in text: return 'unsupported_filesystem'
    return 'command_failed'


def defaults(status, assessment='', reason=''):
    if not assessment:
        assessment = 'conclusive' if status in {'PASS', 'FAIL'} else ('advisory' if status == 'INFO' else 'inconclusive')
    if not reason:
        reason = ('criterion_met' if status == 'PASS' else 'criterion_failed') if assessment == 'conclusive' else ('policy_review' if assessment == 'advisory' else 'visibility_incomplete')
    return assessment, reason


def incomplete(item):
    return item.get('assessment') == 'inconclusive' or any(entry.get('reason') in INCONCLUSIVE_REASONS for entry in item.get('diagnostics', []))

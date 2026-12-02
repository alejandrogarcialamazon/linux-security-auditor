"""Regressions for policy warnings versus missing/partial evidence."""
from contextlib import redirect_stdout, redirect_stderr
from dataclasses import asdict
import errno
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import audit_diagnostics as d
import audit_policy
import host_checks
import report_analysis
import security_auditor as a
from tools import audit_remote


def finding(status='WARN', **kwargs):
    return a.Finding('CIS-LITE-003', 'fixture', status, 'high', 'fixture', 'review', **kwargs)


def evaluated(items):
    return report_analysis.enrich(audit_policy.evaluate(a.report_data(items)), .01)


class DiagnosticTests(unittest.TestCase):
    def test_os_failures_have_structured_causes(self):
        cases = [(FileNotFoundError(), 'tool_missing'), (PermissionError(), 'permission_denied'), (OSError(errno.ENOSYS, 'fixture'), 'unsupported_platform'), (OSError(errno.EIO, 'fixture'), 'io_error')]
        for error, reason in cases:
            with self.subTest(reason=reason), patch.object(a.subprocess, 'run', side_effect=error):
                code, out, err = a.command(['fixture'])
                self.assertEqual(code, 127)
                self.assertEqual(d.command_reason(code, out, err), reason)
        with patch.object(a.subprocess, 'run', side_effect=subprocess.TimeoutExpired('fixture', 12)):
            self.assertEqual(d.command_reason(*a.command(['fixture'])), 'timeout')

    def test_command_causes_and_unknown_fallback(self):
        for response, reason in [((1,'','Permission denied'),'permission_denied'), ((1,'','not been booted with systemd'),'unsupported_platform'), ((1,'','Operation not supported'),'unsupported_filesystem'), ((1,'','other error'),'command_failed'), ((0,'strange',''),'unexpected_output'), ((124,'',''),'timeout')]:
            self.assertEqual(d.command_reason(*response), reason)

    def test_known_password_advisory_and_unknown_are_distinct(self):
        for value, assessment in [('yes','advisory'), ('invalid','inconclusive')]:
            with patch.object(a, 'ssh_effective_settings', return_value=({'permitrootlogin':'no','passwordauthentication':value}, '')):
                item = a.audit_ssh_context()[1]
            self.assertEqual(item.status, 'WARN')
            self.assertEqual(item.assessment, assessment)

    def test_ssh_error_reason_survives_context_wrapper(self):
        with patch.object(a, 'ssh_effective_settings', return_value=({}, d.ReasonText('fixture', 'permission_denied'))):
            items = a.audit_ssh([{'user':'fixture','addr':'127.0.0.1'}])
        self.assertTrue(all(item.reason == 'permission_denied' for item in items))

    def test_account_group_lookup_failure_has_own_reason(self):
        metadata = SimpleNamespace(st_mode=0o100640, st_uid=0, st_gid=42)
        with patch.object(a.Path,'lstat',return_value=metadata),patch.object(a.grp,'getgrgid',side_effect=OSError('NSS unavailable')):
            item=a.audit_file_permissions()[1]
        self.assertEqual(item.reason,'lookup_failed')

    def test_ufw_inactive_is_advisory_not_missing_evidence(self):
        with patch.object(a.shutil, 'which', return_value='ufw'), patch.object(a, 'command', return_value=(0,'Status: inactive','')), patch.object(host_checks, 'firewall_extensions', return_value=[]):
            item = a.audit_firewall()[0]
        self.assertEqual((item.status,item.assessment,item.reason), ('WARN','advisory','backend_inactive'))

    def test_nft_successful_unrestricted_query_is_advisory(self):
        items = host_checks.firewall_extensions(lambda argv:(0,json.dumps({'nftables':[]}),''), lambda name:'nft' if name == 'nft' else None, a.Finding)
        self.assertEqual(items[0].assessment,'advisory')
        items = host_checks.firewall_extensions(lambda argv:(0,'not JSON',''), lambda name:'nft' if name == 'nft' else None, a.Finding)
        self.assertEqual(items[0].reason,'unexpected_output')

    def test_partial_failure_does_not_hide_a_known_service_failure(self):
        def run(argv):
            if argv[0] == 'ps': return 0,'telnetd',''
            return 124,'','timeout'
        items = host_checks.services(run, lambda name:name, a.Finding)
        telnet = items[0]
        self.assertEqual(telnet.status, 'FAIL')
        self.assertTrue(d.incomplete(asdict(telnet)))
        self.assertIn('timeout', {entry['reason'] for entry in telnet.diagnostics})

    def test_boot_enabled_with_complete_probes_is_advisory(self):
        def run(argv):
            if argv[0] == 'ss': return 0,'',''
            if argv[0] == 'ps': return 0,'init',''
            return 0,'LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled',''
        items = host_checks.services(run, lambda name:name, a.Finding)
        self.assertTrue(all(item.status == 'WARN' and item.assessment == 'advisory' for item in items))

    def test_policy_change_and_exception_preserve_diagnostics(self):
        item = finding('FAIL', observed={'permitrootlogin':'without-password'})
        data = audit_policy.evaluate(a.report_data([item]), 'laboratorio')
        self.assertEqual(data['findings'][0]['assessment'], 'advisory')
        item = finding(reason='permission_denied')
        entry = {'host':a.report_data([])['host'],'id':item.id,'reason':'fixture','responsible':'fixture','expires_at':'2099-01-01T00:00:00Z'}
        data = report_analysis.enrich(audit_policy.evaluate(a.report_data([item]), entries=[entry]), 0)
        self.assertEqual(data['findings'][0]['status'],'EXCEPTED')
        self.assertEqual(data['diagnostics']['inconclusive_checks'],1)

    def test_aggregate_deduplicates_reasons_per_check(self):
        item = finding(reason='timeout', diagnostics=[{'probe':'one','reason':'timeout'},{'probe':'two','reason':'timeout'}])
        data = evaluated([item])
        self.assertEqual(data['diagnostics']['by_reason'], {'timeout':1})
        markdown = a.markdown_report(data)
        self.assertIn('inconclusive / timeout',markdown)
        self.assertIn('Comprobaciones con evidencia inconclusa: 1',markdown)


class StrictCLITests(unittest.TestCase):
    def run_cli(self, items, options):
        stream=io.StringIO()
        with patch.object(a.sys,'argv',['auditor']+options), patch.object(a,'audit',return_value=items), redirect_stdout(stream), redirect_stderr(io.StringIO()):
            code=a.main()
        return code,json.loads(stream.getvalue())

    def test_strict_exits_and_default_compatibility(self):
        self.assertEqual(self.run_cli([finding()],[])[0],0)
        self.assertEqual(self.run_cli([finding()],['--fail-on-inconclusive'])[0],2)
        self.assertEqual(self.run_cli([finding(assessment='advisory')],['--fail-on-inconclusive'])[0],0)
        self.assertEqual(self.run_cli([finding('FAIL')],['--fail-on-inconclusive'])[0],1)
        item=finding('FAIL',diagnostics=[{'probe':'x','reason':'tool_missing'}])
        self.assertEqual(self.run_cli([item],['--fail-on-inconclusive'])[0],2)

    def test_strict_cannot_be_used_with_application_or_plan(self):
        for tail in [['--yes'],['--dry-run']]:
            with patch.object(a.sys,'argv',['auditor','--remediate','permissions','--fail-on-inconclusive']+tail), redirect_stderr(io.StringIO()), patch.object(a,'remediate_permissions') as apply:
                with self.assertRaises(SystemExit): a.main()
                apply.assert_not_called()

    def test_exception_cannot_mask_strict_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'exceptions.json'
            path.write_text(json.dumps({'version':1,'exceptions':[{'host':a.report_data([])['host'],'id':'CIS-LITE-003','reason':'fixture','responsible':'fixture','expires_at':'2099-01-01T00:00:00Z'}]}))
            code,data=self.run_cli([finding()],['--fail-on-inconclusive','--exceptions',str(path)])
        self.assertEqual(code,2)
        self.assertEqual(data['summary']['EXCEPTED'],1)

    def test_remote_forwards_strict_option_and_exit_code(self):
        with patch.object(audit_remote.subprocess,'run',return_value=SimpleNamespace(returncode=2)) as run:
            self.assertEqual(audit_remote.main(['fixture','--user','fixture','--fail-on-inconclusive']),2)
        self.assertIn('STRICT=True', run.call_args.args[0][-1])

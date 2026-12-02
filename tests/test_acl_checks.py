"""POSIX ACL parser/policy/race checks and real temporary-file integration."""
import errno
import os
from pathlib import Path
import shutil
import stat
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import acl_checks as c
import security_auditor as a

BASE='user::rw-\ngroup::r--\nother::---\n'


def metadata(mode=0o640, uid=0, gid=0):
    return SimpleNamespace(st_mode=stat.S_IFREG|mode,st_uid=uid,st_gid=gid,st_dev=1,st_ino=1,st_ctime_ns=1,st_mtime_ns=1)


def acl_blob(entries):
    return struct.pack('<I',2)+b''.join(struct.pack('<HHI',tag,rights,identifier) for tag,rights,identifier in entries)


class ACLTests(unittest.TestCase):
    def audit(self, text=BASE, mode=0o640, name='shadow', gid=0, lookup=lambda gid:SimpleNamespace(gr_name='shadow')):
        path=Path('/fixture')/name
        with patch.object(Path,'lstat',return_value=metadata(mode,gid=gid)):
            return c.audit([(path,'CIS-LITE-002','fixture')], lambda argv:(0,text,''), lambda name:'/usr/bin/getfacl', a.Finding, lookup)[0]

    def test_base_acl_pass(self):
        self.assertEqual(self.audit().status,'PASS')

    def test_named_owner_entry_cannot_override_owner_permissions(self):
        text='user::rw-\nuser:0:rwx\ngroup::r--\nmask::r--\nother::---'
        item=self.audit(text)
        self.assertEqual(item.status,'PASS')
        self.assertTrue(next(row for row in item.observed['entries'] if row['entry']=='user:0')['shadowed_by_owner'])

    def test_named_user_read_hidden_by_mode_is_fail(self):
        item=self.audit('user::rw-\nuser:1234:r--\ngroup::r--\nmask::r--\nother::---')
        self.assertEqual(item.status,'FAIL')
        self.assertEqual(item.observed['violations'],['user:1234'])
        self.assertFalse(item.remediable)

    def test_named_group_shadow_resolution_and_rejection(self):
        text='user::rw-\ngroup::---\ngroup:42:r--\nmask::r--\nother::---'
        self.assertEqual(self.audit(text).status,'PASS')
        self.assertEqual(self.audit(text,lookup=lambda gid:SimpleNamespace(gr_name='users')).status,'FAIL')
        def unknown(gid): raise KeyError(gid)
        self.assertEqual(self.audit(text,lookup=unknown).status,'FAIL')
        def failed(gid): raise OSError(errno.EIO,'fixture')
        self.assertEqual(self.audit(text,lookup=failed).reason,'lookup_failed')

    def test_known_acl_failure_survives_partial_group_lookup(self):
        text='user::rw-\nuser:1234:r--\ngroup::---\ngroup:42:r--\nmask::r--\nother::---'
        def failed(gid): raise OSError(errno.EIO,'fixture')
        item=self.audit(text,lookup=failed)
        self.assertEqual(item.status,'FAIL')
        self.assertEqual(item.diagnostics,[{'probe':'group:42','reason':'lookup_failed'}])

    def test_all_mask_combinations_for_shadow_named_user(self):
        for raw in range(8):
            for mask in range(8):
                rights=lambda bits: ''.join(char if bits & bit else '-' for char,bit in zip('rwx',(4,2,1)))
                text=f'user::rw-\nuser:1234:{rights(raw)}\ngroup::---\nmask::{rights(mask)}\nother::---'
                expected='FAIL' if raw & mask else ('WARN' if raw else 'PASS')
                self.assertEqual(self.audit(text,mode=0o600 | mask << 3).status,expected,(raw,mask))

    def test_owning_group_uses_same_restrictions(self):
        self.assertEqual(self.audit(gid=42).status,'PASS')
        self.assertEqual(self.audit(gid=42,lookup=lambda gid:SimpleNamespace(gr_name='users')).status,'FAIL')

    def test_masked_grants_are_advisory(self):
        text='user::rw-\nuser:1234:rw-\ngroup::---\nmask::---\nother::---'
        item=self.audit(text,mode=0o600)
        self.assertEqual((item.status,item.assessment,item.reason),('WARN','advisory','acl_masked_grants'))
        self.assertEqual(next(row['effective'] for row in item.observed['entries'] if row['entry']=='user:1234'),0)

    def test_passwd_allows_read_but_rejects_write_and_execute(self):
        for rights, mode, expected in [('r--',0o644,'PASS'),('rw-',0o664,'FAIL'),('r-x',0o654,'FAIL')]:
            text=f'user::rw-\nuser:1234:{rights}\ngroup::r--\nmask::{rights}\nother::r--'
            self.assertEqual(self.audit(text,mode=mode,name='passwd').status,expected)

    def test_sudoers_root_group_read_is_allowed_but_owner_write_is_not(self):
        self.assertEqual(self.audit('user::r--\ngroup::r--\nother::---',mode=0o440,name='sudoers').status,'PASS')
        self.assertEqual(self.audit(BASE,name='sudoers').status,'FAIL')

    def test_sudoers_only_root_may_read(self):
        text='user::r--\ngroup::---\ngroup:42:r--\nmask::r--\nother::---'
        self.assertEqual(self.audit(text,mode=0o440,name='sudoers').status,'FAIL')
        self.assertEqual(self.audit('user::r--\ngroup::---\nother::---',mode=0o400,name='sudoers').status,'PASS')

    def test_malformed_acl_is_inconclusive(self):
        cases=['',BASE+'user::rw-',BASE+'default:user::rwx',BASE+'user:username:r--',BASE+'user:42:r--',BASE+'mask:42:r--',BASE+'mask::zzz']
        for text in cases:
            with self.subTest(text=text):
                self.assertEqual(self.audit(text).reason,'unexpected_output')
        self.assertEqual(self.audit(mode=0o600).reason,'unexpected_output')
        with self.assertRaises(ValueError): c.parse_acl(BASE+'user:01:r--\nuser:1:r--\nmask::r--')

    def test_command_failure_and_nonregular_file(self):
        path=Path('/fixture/shadow')
        for code,reason in [(124,'timeout'),(1,'permission_denied')]:
            with patch.object(Path,'lstat',return_value=metadata()):
                item=c.audit([(path,'CIS-LITE-002','fixture')],lambda argv:(code,'','Permission denied'),lambda name:'getfacl',a.Finding)[0]
            self.assertEqual(item.reason,reason)
        with patch.object(Path,'lstat',return_value=SimpleNamespace(st_mode=stat.S_IFLNK)), patch.object(c,'read_linux_acl') as read:
            item=c.audit([(path,'CIS-LITE-002','fixture')],lambda argv:(_ for _ in ()).throw(AssertionError()),lambda name:None,a.Finding)[0]
            self.assertEqual(item.reason,'unsafe_file_type');read.assert_not_called()

    def test_file_change_is_inconclusive(self):
        before,after=metadata(),metadata();after.st_ino=2
        with patch.object(Path,'lstat',side_effect=[before,after]):
            item=c.audit([(Path('/fixture/shadow'),'CIS-LITE-002','fixture')],lambda argv:(0,BASE,''),lambda name:'getfacl',a.Finding)[0]
        self.assertEqual(item.reason,'changed_during_check')

    def test_xattr_missing_unsupported_denied_and_invalid(self):
        path=Path('/fixture/shadow')
        with patch.object(c.os,'getxattr',side_effect=OSError(errno.ENODATA,'fixture')):
            self.assertEqual(c.read_linux_acl(path,metadata()),c.parse_acl(BASE))
        for error,reason in [(PermissionError(),'permission_denied'),(OSError(errno.EOPNOTSUPP,'fixture'),'unsupported_filesystem')]:
            with patch.object(Path,'lstat',return_value=metadata()),patch.object(c.os,'getxattr',side_effect=error):
                item=c.audit([(path,'CIS-LITE-002','fixture')],None,lambda name:None,a.Finding)[0]
            self.assertEqual(item.reason,reason)
        for value in [b'',struct.pack('<I',3),struct.pack('<I',2)+b'broken',acl_blob([(99,4,0xffffffff)]),acl_blob([(1,8,0xffffffff)]),acl_blob([(2,4,0xffffffff)])]:
            with patch.object(c.os,'getxattr',return_value=value):
                with self.assertRaises(ValueError): c.read_linux_acl(path,metadata())

    def test_binary_acl_parser(self):
        value=acl_blob([(1,6,0xffffffff),(2,4,1234),(4,4,0xffffffff),(16,4,0xffffffff),(32,0,0xffffffff)])
        with patch.object(c.os,'getxattr',return_value=value):
            entries=c.read_linux_acl(Path('/fixture/shadow'),metadata())
        self.assertEqual(entries[('user','1234')],4)


class RealACLIntegrationTests(unittest.TestCase):
    def test_effective_and_masked_grants_in_temporary_file(self):
        if not hasattr(os,'setxattr'): self.skipTest('Linux xattr no disponible')
        with tempfile.TemporaryDirectory(prefix='auditor-acl-fixture-') as directory:
            path=Path(directory)/'passwd';path.write_text('synthetic fixture\n');path.chmod(0o444)
            alternate=65534 if os.getuid()!=65534 else 65533
            mapping=Path('/proc/self/uid_map')
            if mapping.exists():
                ranges=[tuple(map(int,line.split())) for line in mapping.read_text().splitlines()]
                if not any(start <= alternate < start+count for start, outer, count in ranges):
                    self.skipTest('Namespace sin UID adicional mapeado para el fixture ACL')
            for mask,expected in [(6,'FAIL'),(4,'WARN')]:
                value=acl_blob([(1,4,0xffffffff),(2,6,alternate),(4,4,0xffffffff),(16,mask,0xffffffff),(32,4,0xffffffff)])
                try: os.setxattr(path,'system.posix_acl_access',value)
                except OSError as exc:
                    if exc.errno in {errno.ENOTSUP,errno.EOPNOTSUPP,errno.EPERM,errno.EACCES,errno.ENOSYS}:
                        self.skipTest('El entorno no permite ACL POSIX en archivos temporales')
                    raise
                native=c.audit([(path,'CIS-LITE-001','fixture')],a.command,lambda name:None,a.Finding)[0]
                self.assertEqual(native.status,expected)
                self.assertEqual(native.observed['backend'],'linux_xattr')
                if shutil.which('getfacl'):
                    external=c.audit([(path,'CIS-LITE-001','fixture')],a.command,shutil.which,a.Finding)[0]
                    self.assertEqual(external.status,native.status)
                    self.assertEqual(external.observed['entries'],native.observed['entries'])
                self.assertEqual(path.read_text(),'synthetic fixture\n')

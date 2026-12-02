"""Technical commands and report fields must survive PDF preprocessing."""
import unittest
from tools.build_pdf import markdown_lines


class DocumentationTests(unittest.TestCase):
    def test_identifiers_and_commands_preserve_underscores(self):
        lines=markdown_lines('`permission_denied` and `audit_remote.py`\n\n```bash\npython3 tools/audit_remote.py --fail-on-inconclusive\n```')
        self.assertIn('permission_denied and audit_remote.py', lines)
        self.assertIn('python3 tools/audit_remote.py --fail-on-inconclusive',lines)
        self.assertFalse(any('```' in line for line in lines))

    def test_markdown_table_separators_are_not_printed(self):
        lines=markdown_lines('| Campo | Causa |\n|---|---|\n| reason | timeout |')
        self.assertEqual(lines,['Campo  Causa','reason  timeout'])

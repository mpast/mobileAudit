import tempfile
from pathlib import Path

from django.test import SimpleTestCase

from app import analysis


class SourceHighlightingTests(SimpleTestCase):
    """get_lines renders a finding's source file for the detail view. Every line it returns, including
    the first one and the only line of a single-line file, has to go through the syntax highlighter."""

    def _render(self, name, content):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory, name))
            Path(path).write_text(content)
            return analysis.get_lines(path=path)

    def test_first_line_is_highlighted(self):
        lines = self._render('Example.java', 'public class Example {\n    int value = 1;\n}\n')
        self.assertEqual(len(lines), 3)
        self.assertIn('<span', lines[0])

    def test_single_line_file_is_highlighted(self):
        lines = self._render('Solo.java', 'int value = 1;\n')
        self.assertEqual(len(lines), 1)
        self.assertIn('<span', lines[0])

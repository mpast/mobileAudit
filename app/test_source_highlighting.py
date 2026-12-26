import tempfile
from pathlib import Path
from unittest.mock import patch

from django.template.loader import render_to_string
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


class SourceEscapingTests(SimpleTestCase):
    """The viewer prints get_lines output as safe HTML, and the files come from the scanned APK, so no
    line may reach the page unescaped."""

    MARKUP = '<img src=x onerror=alert(1)>'

    def _lines(self, name, content):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, name)
            path.write_bytes(content)
            return analysis.get_lines(path=str(path))

    def _assert_escaped(self, lines):
        self.assertTrue(lines)
        for line in lines:
            self.assertNotIn('<img', line)
        self.assertIn('&lt;img', ''.join(lines))

    def test_files_without_a_known_lexer_are_escaped(self):
        content = (self.MARKUP + '\n').encode() * 3
        for name in ('payload', 'payload.unknownext'):
            with self.subTest(name=name):
                lines = self._lines(name, content)
                self.assertEqual(len(lines), 3)
                self._assert_escaped(lines)
                self.assertNotIn(self.MARKUP, render_to_string('file.html', {'lines': lines}))

    def test_lines_are_escaped_when_highlighting_fails(self):
        with patch.object(analysis, 'highlight', side_effect=ValueError):
            lines = self._lines('Example.java', (self.MARKUP + '\n').encode())
        self._assert_escaped(lines)

    def test_lines_read_before_a_decoding_error_are_escaped(self):
        # Large enough for the first lines to be decoded before the invalid byte is reached.
        content = (self.MARKUP + '\n').encode() * 5000 + b'\xff'
        self._assert_escaped(self._lines('payload.txt', content))

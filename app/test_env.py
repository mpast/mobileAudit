import os
from unittest.mock import patch

from django.test import SimpleTestCase

from app.config.env import env_bool


class EnvBoolTests(SimpleTestCase):
    def read(self, value, default=True):
        with patch.dict(os.environ, {'EXAMPLE_SETTING': value}):
            return env_bool('EXAMPLE_SETTING', default)

    def test_off_values(self):
        for value in ('False', 'false', 'FALSE', '0', 'no', 'off', ' false ', "'False'", '"false"'):
            with self.subTest(value=value):
                self.assertIs(self.read(value), False)

    def test_on_values(self):
        for value in ('True', 'true', '1', 'yes', 'on', '"True"'):
            with self.subTest(value=value):
                self.assertIs(self.read(value, default=False), True)

    def test_missing_variable_uses_default(self):
        with patch.dict(os.environ):
            os.environ.pop('EXAMPLE_SETTING', None)
            self.assertIs(env_bool('EXAMPLE_SETTING', True), True)
            self.assertIs(env_bool('EXAMPLE_SETTING', False), False)

    def test_unknown_value_is_rejected(self):
        for value in ('flase', ''):
            with self.subTest(value=value):
                with self.assertRaisesMessage(ValueError, 'EXAMPLE_SETTING'):
                    self.read(value)

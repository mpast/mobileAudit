from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from app.models import Cwe, Pattern


class PatternPermissionTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user('pattern-user', password='password')
        self.admin = User.objects.create_user('pattern-admin', password='password', is_staff=True)
        self.pattern = Pattern.objects.create(
            default_cwe=Cwe.objects.create(cwe=9002, description='Rule weakness'),
            default_name='Rule',
            default_description='Rule',
            pattern='rule',
            default_severity='HI',
            active=True,
        )

    def post_status(self, status):
        response = self.client.post(reverse('patterns'), {'status': status, self.pattern.id: 'on'})
        self.pattern.refresh_from_db()
        return response

    def test_regular_user_can_see_rules_but_not_change_them(self):
        self.client.force_login(self.user)
        page = self.client.get(reverse('patterns'))
        self.assertContains(page, 'Rule')
        self.assertNotContains(page, 'edit_patterns')
        self.assertNotContains(page, 'type="checkbox"')
        self.assertEqual(self.post_status('inactive').status_code, 403)
        self.assertTrue(self.pattern.active)

    def test_anonymous_user_cannot_change_rules(self):
        self.assertEqual(self.post_status('inactive').status_code, 302)
        self.assertTrue(self.pattern.active)

    def test_administrator_can_change_rules(self):
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse('patterns')), 'edit_patterns')
        self.assertEqual(self.post_status('inactive').status_code, 200)
        self.assertFalse(self.pattern.active)
        self.post_status('active')
        self.assertTrue(self.pattern.active)

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.urls import reverse


SIGN_UP = {
    'username': 'newcomer',
    'first_name': 'New',
    'last_name': 'Comer',
    'email': 'newcomer@example.com',
    'password1': 'a-long-pass-123',
    'password2': 'a-long-pass-123',
}


class RegistrationSettingTests(TestCase):
    def test_open_registration_creates_an_account(self):
        self.assertContains(self.client.get(reverse('login')), reverse('register'))
        self.assertEqual(self.client.get(reverse('register')).status_code, 200)

        self.assertRedirects(self.client.post(reverse('register'), SIGN_UP), reverse('home'))
        self.assertTrue(User.objects.filter(username='newcomer').exists())

    @override_settings(REGISTRATION_ENABLED=False)
    def test_closed_registration_creates_no_account(self):
        self.assertEqual(self.client.get(reverse('register')).status_code, 404)
        self.assertEqual(self.client.post(reverse('register'), SIGN_UP).status_code, 404)
        self.assertFalse(User.objects.filter(username='newcomer').exists())

    @override_settings(REGISTRATION_ENABLED=False)
    def test_closed_registration_hides_the_sign_up_links(self):
        for name in ('home', 'login'):
            with self.subTest(name=name):
                self.assertNotContains(self.client.get(reverse(name)), reverse('register'))

    @override_settings(REGISTRATION_ENABLED=False)
    def test_existing_accounts_can_still_log_in(self):
        User.objects.create_user('member', password='member-pass-123')
        response = self.client.post(
            reverse('login'), {'username': 'member', 'password': 'member-pass-123'}
        )
        self.assertRedirects(response, reverse('home'))

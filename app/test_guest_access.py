import json
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from app.models import Application, Scan


def apk():
    return SimpleUploadedFile('app.apk', b'APK test data')


@override_settings(GUEST_ENABLED=False)
class GuestAccessDisabledTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user('member', password='member-pass-123')

    def create_guest_scan(self):
        """Create an app and a scan as a guest while guest access is still on."""
        with override_settings(GUEST_ENABLED=True), patch('app.views.task_create_scan.delay') as delay:
            delay.return_value.id = 'guest-task'
            self.client.post(reverse('create_app'), {'name': 'Guest app', 'description': 'Guest'})
            app = Application.objects.get(name='Guest app')
            self.client.get(reverse('create_scan', kwargs={'app_id': app.id}))
            self.client.post(
                reverse('create_scan', kwargs={'app_id': app.id}),
                {'description': 'Guest scan', 'apk': apk()},
            )
        return app, Scan.objects.get(description='Guest scan')

    def test_web_pages_redirect_guests_to_login(self):
        app, scan = self.create_guest_scan()
        paths = [
            reverse('home'),
            reverse('create_app'),
            reverse('create_scan'),
            reverse('app', kwargs={'id': app.id}),
            reverse('scan', kwargs={'id': scan.id}),
            reverse('findings', kwargs={'scan_id': scan.id}),
            reverse('scan_state', kwargs={'id': scan.id}),
        ]
        for path in paths:
            with self.subTest(path=path):
                self.assertRedirects(
                    self.client.get(path),
                    '{}?next={}'.format(reverse('login'), path),
                    fetch_redirect_response=False,
                )

    @patch('app.views.task_create_scan.delay')
    def test_guests_cannot_create_on_the_web(self, delay):
        app_response = self.client.post(reverse('create_app'), {'name': 'Blocked', 'description': 'x'})
        scan_response = self.client.post(reverse('create_scan'), {'description': 'Blocked', 'apk': apk()})

        self.assertEqual(app_response.status_code, 302)
        self.assertEqual(scan_response.status_code, 302)
        self.assertFalse(Application.objects.exists())
        self.assertFalse(Scan.objects.exists())
        delay.assert_not_called()

    def test_api_rejects_guests(self):
        for name in ('app', 'scan', 'finding', 'permission'):
            with self.subTest(name=name):
                self.assertEqual(self.client.get('/api/v1/{}/'.format(name)).status_code, 401)

    @patch('app.api.task_create_scan.delay')
    def test_guests_cannot_create_through_the_api(self, delay):
        app_response = self.client.post(
            '/api/v1/app/',
            data=json.dumps({'name': 'Blocked', 'description': 'x'}),
            content_type='application/json',
        )
        scan_response = self.client.post('/api/v1/scan/', {'description': 'Blocked', 'apk': apk()})

        self.assertEqual(app_response.status_code, 401)
        self.assertEqual(scan_response.status_code, 401)
        self.assertFalse(Application.objects.exists())
        self.assertFalse(Scan.objects.exists())
        delay.assert_not_called()

    def test_api_hides_an_existing_guest_scan_from_its_session(self):
        _, scan = self.create_guest_scan()
        self.assertEqual(self.client.get('/api/v1/scan/{}/'.format(scan.id)).status_code, 401)

    def test_login_and_registration_stay_reachable(self):
        self.assertEqual(self.client.get(reverse('login')).status_code, 200)
        self.assertEqual(self.client.get(reverse('register')).status_code, 200)

        response = self.client.post(
            reverse('login'), {'username': 'member', 'password': 'member-pass-123'}
        )
        self.assertRedirects(response, reverse('home'))

    def test_logged_in_user_keeps_full_access(self):
        self.client.force_login(self.user)
        self.client.post(reverse('create_app'), {'name': 'Member app', 'description': 'x'})
        self.assertEqual(Application.objects.get(name='Member app').user, self.user)

    def test_api_token_keeps_working(self):
        response = self.client.post(
            '/api/v1/auth-token/', {'username': 'member', 'password': 'member-pass-123'}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['token'], Token.objects.get(user=self.user).key)

        api = APIClient()
        api.credentials(HTTP_AUTHORIZATION='Token ' + response.json()['token'])
        self.assertEqual(
            api.post('/api/v1/app/', {'name': 'API app', 'description': 'x'}, format='json').status_code, 201
        )
        self.assertEqual(api.get('/api/v1/scan/').status_code, 200)

import os
import tempfile
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from app.models import Application, Scan

APK_CONTENT = b'APK test data'


class ApkDownloadTests(TestCase):
    def setUp(self):
        media = tempfile.TemporaryDirectory()
        self.addCleanup(media.cleanup)
        media_settings = override_settings(MEDIA_ROOT=media.name)
        media_settings.enable()
        self.addCleanup(media_settings.disable)

        self.owner = User.objects.create_user('apk-owner', password='password')
        self.other_user = User.objects.create_user('apk-other', password='password')
        app = Application.objects.create(name='App', description='App', user=self.owner)
        self.scan = Scan.objects.create(
            app=app,
            user=self.owner,
            description='Scan',
            apk=SimpleUploadedFile('sample.apk', APK_CONTENT),
        )

    def token_client(self, user):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION='Token ' + Token.objects.create(user=user).key)
        return client

    def download_url(self, scan):
        return '/api/v1/scan/{}/apk/'.format(scan.id)

    def assert_downloads_apk(self, response):
        self.assertEqual(response.status_code, 200)
        self.assertEqual(b''.join(response.streaming_content), APK_CONTENT)

    def test_owner_can_download_from_the_url_in_the_api(self):
        client = self.token_client(self.owner)
        detail = client.get('/api/v1/scan/{}/'.format(self.scan.id)).json()
        listed = client.get('/api/v1/scan/').json()['results'][0]

        self.assertEqual(detail['apk'], self.download_url(self.scan))
        self.assertEqual(listed['apk'], detail['apk'])
        response = client.get(detail['apk'])
        self.assert_downloads_apk(response)
        self.assertIn('attachment', response['Content-Disposition'])
        self.assertIn('sample.apk', response['Content-Disposition'])
        self.assertEqual(response['X-Content-Type-Options'], 'nosniff')

    def test_other_user_and_anonymous_cannot_download(self):
        url = self.download_url(self.scan)
        self.assertEqual(self.token_client(self.other_user).get(url).status_code, 404)
        self.assertEqual(APIClient().get(url).status_code, 404)

    @patch('app.api.task_create_scan.delay')
    def test_guest_can_download_only_its_own_scan(self, delay):
        delay.return_value.id = 'task'

        def upload():
            return self.client.post('/api/v1/scan/', {
                'description': 'Guest scan',
                'apk': SimpleUploadedFile('guest.apk', APK_CONTENT),
            })

        # The first request only establishes the guest session.
        self.assertEqual(upload().status_code, 409)
        created = upload()
        self.assertEqual(created.status_code, 201)
        url = created.json()['apk']

        self.assert_downloads_apk(self.client.get(url))
        self.assertEqual(self.client.get(self.download_url(self.scan)).status_code, 404)
        self.assertEqual(self.client_class().get(url).status_code, 404)
        self.assertEqual(self.token_client(self.owner).get(url).status_code, 404)

    def test_missing_file_returns_404(self):
        os.remove(self.scan.apk.path)
        response = self.token_client(self.owner).get(self.download_url(self.scan))
        self.assertEqual(response.status_code, 404)

    def test_download_only_allows_reading(self):
        client = self.token_client(self.owner)
        for method in ('post', 'put', 'patch', 'delete'):
            with self.subTest(method=method):
                self.assertEqual(getattr(client, method)(self.download_url(self.scan)).status_code, 405)

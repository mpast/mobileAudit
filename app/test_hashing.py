import hashlib
import tempfile

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings

from app.analysis import set_hash_app
from app.models import Scan


class SetHashAppTests(TestCase):
    def setUp(self):
        media = tempfile.TemporaryDirectory()
        self.addCleanup(media.cleanup)
        media_settings = override_settings(MEDIA_ROOT=media.name)
        media_settings.enable()
        self.addCleanup(media_settings.disable)

    def hash_scan(self, content):
        scan = Scan.objects.create(
            name='Scan',
            description='Scan',
            apk=SimpleUploadedFile('sample.apk', content),
        )
        return set_hash_app(scan)

    def assert_hashes_cover_whole_file(self, content):
        scan = self.hash_scan(content)
        self.assertEqual(scan.md5, hashlib.md5(content).hexdigest())
        self.assertEqual(scan.sha1, hashlib.sha1(content).hexdigest())
        self.assertEqual(scan.sha256, hashlib.sha256(content).hexdigest())

    def test_single_chunk_apk_hashes_cover_the_whole_file(self):
        # Files at or below the 64 KiB chunk size take the single read branch.
        self.assert_hashes_cover_whole_file(b'small apk content')

    def test_multi_chunk_apk_hashes_cover_the_whole_file(self):
        self.assert_hashes_cover_whole_file(b'x' * (64 * 1024 + 1))

from django.db import migrations


# Built so the file itself does not contain a private-key header for scanners to flag.
PGP_HEADER = '-' * 5 + 'BEGIN PGP PRIVATE KEY BLOCK' + '-' * 5

# (shipped value, new value) per field. A rule whose pattern an administrator
# changed is left alone, and each field is only updated while it still holds
# the shipped value, so customized names, severities or activation survive.
UPDATES = {2: {'default_description': ('The application uses insecure functions that could lead to arbitrary code '
                             'execution.',
                             'The application runs operating-system commands. Commands built from untrusted '
                             'input can lead to arbitrary code execution.'),
     'pattern': ('(exec\\(|eval\\(|subprocess\\(|popen\\(|command\\(|system\\()',
                 '(Runtime\\.getRuntime\\(\\)\\.exec\\(|new\\s+ProcessBuilder\\(|\\.command\\(\\s*"(?:sh|su|/system/bin/sh)")')},
 8: {'pattern': ('[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}',
                 '(?<![\\d.])(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?!\\.?\\d)')},
 12: {'default_severity': ('HI', 'LO')},
 13: {'pattern': ('\\b(?:pass|pwd|password|secret|key|contrasenia)\\s*=\\s*"[^"\\r\\n]+"',
                  '\\b(?:pass|passwd|pwd|password|secret|contrasenia)\\s*=\\s*"[^"\\r\\n]+"')},
 14: {'pattern': ('(content:|smtp|pop3|backdoor|vmware|Cryptor\\.decrypt\\(\\(String\\).*|DES_KEY\\.*=*|SPECIAL_TOKEN*|private\\.*\\.getBytes|getSecurityString|securityPutString|PUBLIC_KEY.*|LIVE_KEY.*|PRIVATE_KEY.*|api_key|sKEY.=|siv.=|local.*KeySpec|byte\\[\\]\\.*key)',
                  '(backdoor|Cryptor\\.decrypt\\(|\\bDES_KEY\\b|\\bSPECIAL_TOKEN\\b|getSecurityString|securityPutString|\\b(?:PUBLIC|LIVE|PRIVATE)_KEY\\b|\\bapi_key\\b|local\\w*KeySpec)')},
 19: {'pattern': ('(HttpsURLConnection|HttpsURLConnection|HttpURLConnection|org\\.apache\\.http|HttpRequest|HttpPost|HttpClient|HttpResponse|AndroidHttpClient|AbstractHttpClient|URLConnection|openConnection|openStream|TrustAllSSLSocket\\-Factory|AllTrustSSLSocketFactory|NonValidatingSSLSocketFactory|SSLCertificateSocketFactory|ALLOW_ALL_HOSTNAME_VERIFIER|\\.setDefaultHostnameVerifier\\(|NullHostnameVerifier\\()',
                  '(HttpsURLConnection|HttpURLConnection|org\\.apache\\.http|HttpRequest|HttpPost|HttpClient|HttpResponse|AndroidHttpClient|AbstractHttpClient|URLConnection|openConnection|openStream|SSLCertificateSocketFactory|\\.setDefaultHostnameVerifier\\()')},
 23: {'default_description': ('This application uses cryptography without padding. The purpose of the '
                              'padding scheme is to prevent a number of attacks on that only work when the '
                              'encryption is performed',
                              'The application uses RSA without padding (textbook RSA). Unpadded RSA is '
                              'deterministic and malleable, so ciphertexts can be guessed or altered.'),
      'default_mitigation': ('Use padding', 'Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding.'),
      'default_name': ('Cipher with no padding', 'RSA without padding'),
      'pattern': ('\\/nopadding', '(?i)"RSA/[^"]*/NoPadding"')},
 24: {'default_description': ('The application uses ECB mode in encryption algorithm. ECB mode is known to '
                              'be weak as it results in the same ciphertext for identical blocks of '
                              'plaintext.',
                              'The application uses ECB mode, either explicitly or through a transformation '
                              'without a mode, which defaults to ECB. ECB produces the same ciphertext for '
                              'identical blocks of plaintext.'),
      'default_mitigation': ('Do not use ECB',
                             'Use an authenticated mode such as AES/GCM/NoPadding with a random IV.'),
      'default_severity': ('LO', 'ME'),
      'pattern': ('\\/ECB',
                  '(?i)("(?:AES|DES|DESede|Blowfish)/ECB/|Cipher\\.getInstance\\(\\s*"(?:AES|DES|DESede)"\\s*\\))')},
 27: {'pattern': ('(3des|des3|TripleDES|Triple-DES|Cipher.newInstance\\s?\\(\\s?"DES|Cipher.getInstance\\s?\\(\\s?"DES)',
                  '(?i)(Cipher\\.getInstance\\(\\s*"(?:DES|DESede|TripleDES|RC2|RC4|ARCFOUR|Blowfish)\\b|\\b(?:3DES|TripleDES|Triple-DES)\\b)')},
 28: {'default_name': ('Weak Hash algortithm used', 'Weak hash algorithm used'),
      'pattern': ('(md4|md5|arcfour|rc2|rc4|sha-1|DigestUtils\\.sha\\()',
                  '(?i)(MessageDigest\\.getInstance\\(\\s*"(?:MD2|MD4|MD5|SHA-?1)"|DigestUtils\\.(?:md2|md5|sha1?)(?:Hex)?\\(|Hashing\\.(?:md5|sha1)\\(\\))')},
 29: {'default_description': ('The application uses insecure Initialization Vectors. This makes ciphertext '
                              'much more predictable and susceptible to a dictionary attack',
                              'The application builds an IV from a constant: a zero-filled or literal byte '
                              'array, or a string. A predictable IV makes ciphertext susceptible to '
                              'dictionary and replay attacks.'),
      'pattern': ('(0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00|0x01,0x02,0x03,0x04,0x05,0x06,0x07)',
                  '(new\\s+IvParameterSpec\\(\\s*(?:new\\s+byte\\[|"[^"]*"\\.getBytes)|0x00,\\s*0x00,\\s*0x00,\\s*0x00,\\s*0x00,\\s*0x00,\\s*0x00,\\s*0x00|0x01,\\s*0x02,\\s*0x03,\\s*0x04,\\s*0x05,\\s*0x06,\\s*0x07)')},
 31: {'default_description': ('The app uses jackson deserialization library, which is insecure. '
                              'Deserialization of untrusted input can result in arbitary code execution',
                              'The application deserializes Java objects or enables Jackson polymorphic '
                              'typing. Deserializing untrusted input can result in arbitrary code '
                              'execution.'),
      'default_mitigation': ('The application must use a secure deseralization library',
                             'Do not deserialize untrusted data with Java serialization, and do not enable '
                             'Jackson default typing.'),
      'pattern': ('com\\.fasterxml\\.jackson',
                  '(enableDefaultTyping|activateDefaultTyping|ObjectInputStream|\\.readUnshared\\()')},
 35: {'default_description': ('The application does not validate, or incorrectly validates, a certificate. '
                              'If the host is not checked, it is possible for a redirection or spoofing '
                              'attack to allow a malicious host with a valid certificate to provide data, '
                              'impersonating a trusted host. In order to ensure data integrity, the '
                              'certificate must be valid and it must pertain to the site that is being '
                              'accessed.',
                              'The application disables TLS certificate or hostname validation: a trust-all '
                              'TrustManager, a hostname verifier that accepts every host, or a WebView that '
                              'proceeds on SSL errors. An attacker on the network can intercept and modify '
                              'traffic.'),
      'default_mitigation': ("The certificate's host-specific data must be properly checked",
                             'Use the platform default TrustManager and HostnameVerifier, and cancel the '
                             'request in onReceivedSslError.'),
      'default_severity': ('ME', 'HI'),
      'pattern': ('(X509Certificate\\[s?\\]\\s*getAcceptedIssuers\\(s?\\))',
                  '(TrustAllSSLSocketFactory|AllTrustSSLSocketFactory|NonValidatingSSLSocketFactory|ALLOW_ALL_HOSTNAME_VERIFIER|NullHostnameVerifier\\(|NoopHostnameVerifier|void\\s+checkServerTrusted\\([^)]*\\)\\s*(?:throws\\s+[\\w.]+\\s*)?\\{\\s*\\}|boolean\\s+verify\\(String\\s+\\w+,\\s*SSLSession\\s+\\w+\\)\\s*\\{\\s*return\\s+true;|onReceivedSslError\\([^)]*\\)\\s*\\{[^}]{0,200}?\\.proceed\\(\\))')},
 36: {'default_severity': ('CR', 'ME')},
 37: {'default_severity': ('ME', 'LO')},
 38: {'default_severity': ('HI', 'ME')},
 100: {'pattern': ('(xox[p|b|o|a]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32})',
                   '\\bxox[abposr]-[0-9A-Za-z-]{10,72}')},
 104: {'pattern': (PGP_HEADER, '-{5}BEGIN PGP PRIVATE KEY BLOCK-{5}')},
 105: {'pattern': ('([^A-Z0-9]|^)(AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{12,}',
                   '\\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|A3T[A-Z0-9])[A-Z0-9]{16}\\b')},
 107: {'active': (True, False)},
 109: {'pattern': ("[f|F][a|A][c|C][e|E][b|B][o|O][o|O][k|K].*['|'][0-9a-f]{32}['|']",
                   '(?i)facebook.{0,40}?["\'][0-9a-f]{32}["\']')},
 111: {'pattern': ("[g|G][i|I][t|T][h|H][u|U][b|B].*['|'][0-9a-zA-Z]{35,40}['|']",
                   '(?i)github.{0,40}?["\'][0-9a-z]{35,40}["\']')},
 112: {'pattern': ("[a|A][p|P][i|I][_]?[k|K][e|E][y|Y].*['|'][0-9a-zA-Z]{32,45}['|']",
                   '(?i)api[_-]?key.{0,40}?["\'][0-9a-z]{32,45}["\']')},
 113: {'pattern': ("[s|S][e|E][c|C][r|R][e|E][t|T].*['|'][0-9a-zA-Z]{32,45}['|']",
                   '(?i)secret.{0,40}?["\'][0-9a-z]{32,45}["\']')},
 119: {'active': (True, False)},
 120: {'default_severity': ('HI', 'NO')},
 131: {'pattern': ('[t|T][w|W][i|I][t|T][t|T][e|E][r|R].*[1-9][0-9]+-[0-9a-zA-Z]{40}',
                   '(?i)twitter.{0,40}?[1-9][0-9]+-[0-9a-z]{40}')},
 132: {'pattern': ("[t|T][w|W][i|I][t|T][t|T][e|E][r|R].*['|'][0-9a-zA-Z]{35,44}['|']",
                   '(?i)twitter.{0,40}?["\'][0-9a-z]{35,44}["\']')}}

SHIPPED_PATTERNS = {2: '(exec\\(|eval\\(|subprocess\\(|popen\\(|command\\(|system\\()',
 8: '[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}',
 12: '\\b(?:admin|login|user|username|usr|usuario|root)\\s*=\\s*"[^"\\r\\n]+"',
 13: '\\b(?:pass|pwd|password|secret|key|contrasenia)\\s*=\\s*"[^"\\r\\n]+"',
 14: '(content:|smtp|pop3|backdoor|vmware|Cryptor\\.decrypt\\(\\(String\\).*|DES_KEY\\.*=*|SPECIAL_TOKEN*|private\\.*\\.getBytes|getSecurityString|securityPutString|PUBLIC_KEY.*|LIVE_KEY.*|PRIVATE_KEY.*|api_key|sKEY.=|siv.=|local.*KeySpec|byte\\[\\]\\.*key)',
 19: '(HttpsURLConnection|HttpsURLConnection|HttpURLConnection|org\\.apache\\.http|HttpRequest|HttpPost|HttpClient|HttpResponse|AndroidHttpClient|AbstractHttpClient|URLConnection|openConnection|openStream|TrustAllSSLSocket\\-Factory|AllTrustSSLSocketFactory|NonValidatingSSLSocketFactory|SSLCertificateSocketFactory|ALLOW_ALL_HOSTNAME_VERIFIER|\\.setDefaultHostnameVerifier\\(|NullHostnameVerifier\\()',
 23: '\\/nopadding',
 24: '\\/ECB',
 27: '(3des|des3|TripleDES|Triple-DES|Cipher.newInstance\\s?\\(\\s?"DES|Cipher.getInstance\\s?\\(\\s?"DES)',
 28: '(md4|md5|arcfour|rc2|rc4|sha-1|DigestUtils\\.sha\\()',
 29: '(0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00|0x01,0x02,0x03,0x04,0x05,0x06,0x07)',
 31: 'com\\.fasterxml\\.jackson',
 35: '(X509Certificate\\[s?\\]\\s*getAcceptedIssuers\\(s?\\))',
 36: '(TYPE_SYSTEM_ALERT|FLAG_NOT_TOUCH_MODAL|FLAG_NOT_TOUCHABLE|startOverlayService)',
 37: '\\((Error|RuntimeException|Throwable|Exception)',
 38: 'android:exported="true"',
 100: '(xox[p|b|o|a]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32})',
 104: PGP_HEADER,
 105: '([^A-Z0-9]|^)(AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{12,}',
 107: 'AKIA[0-9A-Z]{16}',
 109: "[f|F][a|A][c|C][e|E][b|B][o|O][o|O][k|K].*['|'][0-9a-f]{32}['|']",
 111: "[g|G][i|I][t|T][h|H][u|U][b|B].*['|'][0-9a-zA-Z]{35,40}['|']",
 112: "[a|A][p|P][i|I][_]?[k|K][e|E][y|Y].*['|'][0-9a-zA-Z]{32,45}['|']",
 113: "[s|S][e|E][c|C][r|R][e|E][t|T].*['|'][0-9a-zA-Z]{32,45}['|']",
 119: '(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])',
 120: "(?:'|')(((?:[a-zA-Z]{1,10}:\\/\\/|\\/\\/)[^''\\/]{1,}\\.[a-zA-Z]{2,}[^'']{0,})|((?:\\/|\\.\\.\\/|\\.\\/)[^''><,;| "
      "*()(%%$^\\/\\\\\\[\\]][^''><,;|()]{1,})|([a-zA-Z0-9_\\-\\/]{1,}\\/[a-zA-Z0-9_\\-\\/]{1,}\\.(?:[a-zA-Z]{1,4}|action)(?:[\\?|#][^'|']{0,}|))|([a-zA-Z0-9_\\-\\/]{1,}\\/[a-zA-Z0-9_\\-\\/]{3,}(?:[\\?|#][^'|']{0,}|))|([a-zA-Z0-9_\\-]{1,}\\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)(?:[\\?|#][^'|']{0,}|)))(?:'|')",
 131: '[t|T][w|W][i|I][t|T][t|T][e|E][r|R].*[1-9][0-9]+-[0-9a-zA-Z]{40}',
 132: "[t|T][w|W][i|I][t|T][t|T][e|E][r|R].*['|'][0-9a-zA-Z]{35,44}['|']"}


def update_rules(apps, schema_editor):
    Pattern = apps.get_model('app', 'Pattern')
    database = schema_editor.connection.alias
    for pk, fields in UPDATES.items():
        if not Pattern.objects.using(database).filter(pk=pk, pattern=SHIPPED_PATTERNS[pk]).exists():
            continue
        for field, (previous, replacement) in fields.items():
            Pattern.objects.using(database).filter(pk=pk, **{field: previous}).update(**{field: replacement})


class Migration(migrations.Migration):
    dependencies = [('app', '0009_malware_url_index')]
    operations = [migrations.RunPython(update_rules, migrations.RunPython.noop)]

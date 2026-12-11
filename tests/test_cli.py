import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
API = 'https://api.github.com'


class WatchTests(unittest.TestCase):
    def fixture(self, secret='plain text'):
        return {
            API + '/users/your-github-user/repos?per_page=100&page=1': [
                {'name': 'sample', 'owner': {'login': 'your-github-user'}, 'default_branch': 'main'}],
            API + '/repos/your-github-user/sample/git/trees/main?recursive=1': {
                'tree': [{'type': 'blob', 'sha': 'blob-one'}], 'truncated': False},
            API + '/repos/your-github-user/sample/git/blobs/blob-one': {
                'encoding': 'base64', 'content': base64.b64encode(secret.encode()).decode()},
            API + '/users/your-github-user/gists?per_page=100&page=1': [{'id': 'sample-id'}],
            API + '/gists/sample-id': {'files': {'notes.txt': {'content': secret, 'truncated': False}}},
            'https://example.com/': secret,
        }

    def run_watch(self, fixture, extra=()):
        with tempfile.TemporaryDirectory(dir=ROOT / 'tests') as folder:
            path = Path(folder) / 'fixture.json'
            path.write_text(json.dumps(fixture), encoding='utf-8')
            before = (path.stat().st_size, path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONIOENCODING='utf-8')
            args = [sys.executable, '-B', str(ROOT / 'watch.py'), '--account', 'your-github-user',
                    '--site', 'https://example.com/', '--fixture', str(path), *extra]
            result = subprocess.run(args, capture_output=True, text=True, encoding='utf-8', env=env)
            after = (path.stat().st_size, path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(before, after)
            self.assertEqual(list(Path(folder).iterdir()), [path])
        return result

    def test_clean_scan_and_get_only_requests(self):
        result = self.run_watch(self.fixture())
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['status'], 'complete')
        self.assertEqual(data['findings'], [])
        self.assertEqual(len(data['requests']), 6)
        self.assertTrue(all(r['method'] == 'GET' for r in data['requests']))
        self.assertEqual(data['requests'][0]['url'], 'github-api')
        self.assertEqual(data['requests'][-1]['url'], 'configured-site')

    def test_redaction_in_every_source_and_encoding(self):
        secret = 'ghp_' + 'A' * 36
        escaped = ''.join('\\u%04x' % ord(c) for c in secret)
        encoded = ''.join('%%%02X' % ord(c) for c in secret)
        for value in (secret, encoded, escaped, escaped.replace('\\', '\\\\')):
            with self.subTest(encoding=value[:5]):
                result = self.run_watch(self.fixture('café " \\ ' + value))
                self.assertEqual(result.returncode, 1, result.stderr)
                data = json.loads(result.stdout)
                self.assertEqual(len(data['findings']), 3)
                for text in (secret, encoded, escaped, quote(secret)):
                    self.assertNotIn(text, result.stdout + result.stderr)

    def test_remote_error_text_and_locations_are_not_echoed(self):
        secret = 'ghp_' + 'B' * 36
        fixture = self.fixture()
        fixture['https://example.com/'] = {'error': secret}
        result = self.run_watch(fixture)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)['status'], 'partial')
        self.assertNotIn(secret, result.stdout + result.stderr)

    def test_truncated_tree_and_gist_are_partial(self):
        fixture = self.fixture()
        fixture[API + '/repos/your-github-user/sample/git/trees/main?recursive=1']['truncated'] = True
        fixture[API + '/gists/sample-id']['files']['notes.txt']['truncated'] = True
        result = self.run_watch(fixture)
        self.assertEqual(result.returncode, 2)
        self.assertGreaterEqual(len(json.loads(result.stdout)['issues']), 2)

    def test_pagination(self):
        fixture = self.fixture()
        first = API + '/users/your-github-user/gists?per_page=100&page=1'
        fixture[first] = {'response': [], 'next': first.replace('page=1', 'page=2')}
        fixture[first.replace('page=1', 'page=2')] = [{'id': 'sample-id'}]
        result = self.run_watch(fixture)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(json.loads(result.stdout)['requests']), 7)

    def test_invalid_input_and_fixture_never_falls_back_to_network(self):
        for extra in (('--account', '../invalid'), ('--site', 'http://example.com/')):
            result = self.run_watch({}, extra)
            self.assertEqual(result.returncode, 2)
            json.loads(result.stdout)
        result = self.run_watch({})
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)['status'], 'partial')

    def test_fixture_cannot_send_notifications(self):
        result = self.run_watch(self.fixture('ghp_' + 'C' * 36), ('--notifier', 'telegram'))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)['status'], 'error')

    def test_long_empty_and_unicode_content(self):
        for text in ('', 'é"\\' * 50000):
            result = self.run_watch(self.fixture(text))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['findings'], [])

    def test_malformed_api_shapes_keep_json_and_other_source_coverage(self):
        for target, value in (
            (API + '/users/your-github-user/repos?per_page=100&page=1', [{'name': 'sample', 'owner': {'login': 4}, 'default_branch': 'main'}]),
            (API + '/repos/your-github-user/sample/git/trees/main?recursive=1', []),
            (API + '/repos/your-github-user/sample/git/trees/main?recursive=1', {'tree': [None]}),
            (API + '/gists/sample-id', {'files': []}),
            (API + '/gists/sample-id', {'files': {'bad': None}}),
        ):
            with self.subTest(target=target, value=value):
                fixture = self.fixture('ghp_' + 'D' * 36)
                fixture[target] = value
                result = self.run_watch(fixture)
                self.assertEqual(result.returncode, 2, result.stderr)
                data = json.loads(result.stdout)
                self.assertEqual(data['status'], 'partial')
                self.assertTrue(any(row['source'] == 'site:1' for row in data['findings']))
                self.assertNotIn('Traceback', result.stderr)


if __name__ == '__main__':
    unittest.main()

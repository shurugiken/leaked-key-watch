"""Scan public source snapshots and emit value-free alerts. Python 3.11+."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import quote, unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

API = 'https://api.github.com'
MAX_BYTES = 2 * 1024 * 1024
RULES = {
    'github-token': r'(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})',
    'cloud-access-id': r'(?:AKIA|ASIA)[A-Z0-9]{16}',
    'service-secret': r'(?:sk-(?:proj-|ant-)[A-Za-z0-9_-]{20,}|[sr]k_live_[A-Za-z0-9]{24,})',
    'google-api-key': r'AIza[A-Za-z0-9_-]{35}',
    'private-key': r'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----',
}


def mapping(value):
    if not isinstance(value, dict):
        raise ValueError('Source object required')
    return value


def string(value):
    if not isinstance(value, str) or not value:
        raise ValueError('Source string required')
    return value


def normalized(text):
    for _ in range(3):
        text = unquote(text)
        text = text.replace('\\\\', '\\')
        text = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m[1], 16)), text)
    return text


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Redirect refused')


class Reader:
    """All scan requests pass through this GET-only interface."""
    def __init__(self, fixture=None):
        self.fixture = fixture
        self.requests = []

    def get(self, url, api=False):
        # Keep untrusted URL values out of diagnostics and saved output.
        self.requests.append({'method': 'GET', 'url': 'github-api' if api else 'configured-site'})
        if self.fixture is not None:
            if url not in self.fixture:
                raise ValueError('Fixture response missing')
            value = self.fixture[url]
            if isinstance(value, dict) and 'error' in value:
                raise ValueError('Fixture request failed')
            if isinstance(value, dict) and 'response' in value:
                return value['response'], value.get('next')
            return value, None
        headers = {'User-Agent': 'leaked-key-watch', 'Accept': 'application/vnd.github+json' if api else 'text/plain'}
        if api and os.environ.get('GITHUB_TOKEN'):
            headers['Authorization'] = 'Bearer ' + os.environ['GITHUB_TOKEN']
        request = Request(url, headers=headers, method='GET')
        with build_opener(NoRedirect).open(request, timeout=15) as response:
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError('Response too large')
            text = raw.decode('utf-8', errors='replace')
            link = response.headers.get('Link', '')
            next_link = re.search(r'<([^>]+)>;\s*rel="next"', link)
            return (json.loads(text) if api else text), (next_link[1] if next_link else None)

    def pages(self, start):
        url, seen = start, set()
        for _ in range(20):
            if url in seen:
                raise ValueError('Pagination loop')
            seen.add(url)
            # Do not trust API Link headers to move credentials to another host.
            if urlsplit(url).scheme != 'https' or urlsplit(url).netloc != 'api.github.com' or urlsplit(url).path != urlsplit(start).path:
                raise ValueError('Pagination outside source')
            rows, following = self.get(url, True)
            if not isinstance(rows, list):
                raise ValueError('Invalid listing')
            yield from rows
            if not following:
                return
            url = following
        raise ValueError('Page limit reached')


class ConsoleNotifier:
    def send(self, report):
        print(json.dumps(report, ensure_ascii=True))


class TelegramNotifier:
    """Explicit opt-in alert delivery; scan transport remains GET-only."""
    def send(self, report):
        token, chat = os.environ['TELEGRAM_BOT_TOKEN'], os.environ['TELEGRAM_CHAT_ID']
        if not re.fullmatch(r'\d+:[A-Za-z0-9_-]+', token):
            raise ValueError('Invalid notifier configuration')
        text = 'Leak watch: %d findings; %s coverage.' % (len(report['findings']), report['status'])
        body = json.dumps({'chat_id': chat, 'text': text}).encode()
        request = Request('https://api.telegram.org/bot' + token + '/sendMessage', data=body,
                          headers={'Content-Type': 'application/json'}, method='POST')
        with build_opener(NoRedirect).open(request, timeout=15) as response:
            result = json.loads(response.read(MAX_BYTES))
            if not result.get('ok'):
                raise ValueError('Notifier failed')
        ConsoleNotifier().send(report)


def scan(account, sites, reader):
    findings, issues = [], []

    def inspect(text, source):
        if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_BYTES:
            raise ValueError('Invalid source body')
        for name, pattern in RULES.items():
            if re.search(pattern, normalized(text)):
                findings.append({'source': source, 'rule': name, 'value': '[REDACTED]'})

    try:
        for index, repo in enumerate(reader.pages(API + '/users/' + account + '/repos?per_page=100&page=1'), 1):
            try:
                repo = mapping(repo)
                owner = string(mapping(repo['owner'])['login'])
                name, branch = string(repo['name']), string(repo['default_branch'])
                if owner.casefold() != account.casefold():
                    continue
                root = API + '/repos/' + quote(account, safe='') + '/' + quote(name, safe='')
                tree, _ = reader.get(root + '/git/trees/' + quote(branch, safe='') + '?recursive=1', True)
                tree = mapping(tree)
                if tree.get('truncated'):
                    issues.append('A repository tree was truncated')
                for item in tree['tree']:
                    item = mapping(item)
                    if item.get('type') != 'blob':
                        continue
                    blob, _ = reader.get(root + '/git/blobs/' + quote(item['sha'], safe=''), True)
                    blob = mapping(blob)
                    if blob.get('encoding') != 'base64':
                        raise ValueError('Unsupported blob encoding')
                    raw = base64.b64decode(blob['content'], validate=False)
                    if b'\0' not in raw:
                        inspect(raw.decode('utf-8', errors='replace'), 'repository:' + str(index))
            except (ValueError, KeyError, TypeError, OSError):
                issues.append('A repository could not be fully scanned')
    except (ValueError, KeyError, TypeError, OSError):
        issues.append('Repository enumeration was incomplete')
    try:
        for index, gist in enumerate(reader.pages(API + '/users/' + account + '/gists?per_page=100&page=1'), 1):
            try:
                gist = mapping(gist)
                value, _ = reader.get(API + '/gists/' + quote(string(gist['id']), safe=''), True)
                for item in mapping(mapping(value)['files']).values():
                    item = mapping(item)
                    if item.get('truncated'):
                        issues.append('A gist file was truncated')
                    else:
                        inspect(item['content'], 'gist:' + str(index))
            except (ValueError, KeyError, TypeError, OSError):
                issues.append('A gist could not be fully scanned')
    except (ValueError, KeyError, TypeError, OSError):
        issues.append('Gist enumeration was incomplete')
    for index, site in enumerate(sites, 1):
        try:
            text, _ = reader.get(site)
            inspect(text, 'site:' + str(index))
        except (ValueError, KeyError, TypeError, OSError):
            issues.append('A configured page could not be scanned')
    return {'status': 'partial' if issues else 'complete', 'findings': findings,
            'issues': issues, 'requests': reader.requests}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Alert-only public source leak scan')
    parser.add_argument('--account', required=True)
    parser.add_argument('--site', action='append', default=[])
    parser.add_argument('--fixture', help='Offline response map; no network fallback')
    parser.add_argument('--notifier', choices=('console', 'telegram'), default='console')
    args = parser.parse_args(argv)
    try:
        if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?', args.account):
            raise ValueError('Invalid account')
        for site in args.site:
            parts = urlsplit(site)
            if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.port:
                raise ValueError('Invalid site')
        if args.fixture and args.notifier != 'console':
            raise ValueError('Offline mode only supports console output')
        fixture = json.loads(Path(args.fixture).read_text(encoding='utf-8')) if args.fixture else None
        if fixture is not None and not isinstance(fixture, dict):
            raise ValueError('Invalid fixture')
        report = scan(args.account, args.site, Reader(fixture))
        notifier = ConsoleNotifier() if args.notifier == 'console' else TelegramNotifier()
        notifier.send(report)
        return 2 if report['issues'] else 1 if report['findings'] else 0
    except (OSError, ValueError, KeyError, TypeError):
        print(json.dumps({'status': 'error', 'message': 'Scan or notification failed; check configuration.'}))
        return 2


if __name__ == '__main__':
    sys.exit(main())

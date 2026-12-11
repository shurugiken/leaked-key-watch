"""Run an offline scan of invented responses without delivering notifications."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
responses = {
    'https://api.github.com/users/your-github-user/repos?per_page=100&page=1': [],
    'https://api.github.com/users/your-github-user/gists?per_page=100&page=1': [],
    'https://example.com/': 'ghp_' + 'A' * 36,
}
with tempfile.TemporaryDirectory(dir=root) as folder:
    path = Path(folder) / 'responses.json'
    path.write_text(json.dumps(responses), encoding='utf-8')
    result = subprocess.run([sys.executable, '-B', str(root / 'watch.py'), '--account', 'your-github-user',
                             '--site', 'https://example.com/', '--fixture', str(path)], capture_output=True, text=True)
    assert result.returncode == 1, result.stderr
    json.loads(result.stdout)
    print(result.stdout, end='')

"""Run with python3 tests/import_smoke.py /path/to/ghidra and GHIDRA_INSTALL_DIR set.

Uses only a fresh project, temporary home and two tiny local C programs on macOS/Linux.
"""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
CLI = Path(sys.argv[1]).resolve()
assert os.environ.get('GHIDRA_INSTALL_DIR') and os.name == 'posix'


def exercise(home):
    env = dict(os.environ, HOME=str(home), GHIDRA_PROJECT_DIR=str(home / 'projects'),
               GHIDRA_CLI_CONFIG=str(home / 'config.yaml'), XDG_DATA_HOME=str(home / 'data'),
               XDG_CONFIG_HOME=str(home / 'config'), JAVA_TOOL_OPTIONS=f'-Duser.home={home}')
    for key in ('GHIDRA_DEFAULT_PROGRAM', 'GHIDRA_DEFAULT_PROJECT'):
        env.pop(key, None)
    (home / 'projects').mkdir()

    def cli(*args, status=0):
        result = subprocess.run([CLI, *args], env=env, cwd=home, timeout=150,
                                capture_output=True, text=True)
        assert result.returncode == status, (args, result.returncode, result.stdout[-600:], result.stderr[-1000:])
        return result.stdout

    def query(*args, **kwargs):
        return cli('--project', 'study', '--json', *args, **kwargs)

    for i, name in enumerate(('demo', 'second')):
        code = f'int add_{name}(int x){{return x+{i+1};}} int main(void){{return add_{name}(3);}}'
        subprocess.run(['cc', '-O0', '-x', 'c', '-', '-o', home / name],
                       input=code, text=True, check=True)
    assert 'script' not in cli('-h').split('Commands:')[1].split('Options:')[0]
    assert 'script' in cli('--help') and '--expect' in cli('script', 'run', '--help')
    skill = (ROOT / '.claude/skills/ghidra-cli/SKILL.md').read_text()
    examples = skill.split('```bash\n')[1].split('```')[0].splitlines()
    try:
        for line in examples:
            args = shlex.split(line)[1:]
            if 'entry' in args and sys.platform != 'darwin':
                args[args.index('entry')] = 'main'
            text = cli(*args)
            if '--json' in args:
                json.loads(text)
            if '-o' in args:
                assert text.strip() and not text.lstrip().startswith('['), text[:120]
        query('type', 'create', 'Tiny')
        query('type', 'delete', 'Tiny')
        for name in ('second', 'second.0'):
            row = json.loads(query('import', './second'))[0]
            assert row['program'] == name and row['status'] == 'success', row
            assert row['data']['analyze']['function_count'] >= 2
            rows = json.loads(query('function', 'list', '--program', name))
            assert any(r['name'].endswith('add_second') and r['size'] > 1 for r in rows)
        query('stop')
        for name in ('demo', 'second', 'second.0'):
            rows = json.loads(query('function', 'list', '--program', name))
            assert any(r['name'].endswith('add_' + name.split('.')[0]) for r in rows)
        query('program', 'export', 'json', '-o', 'result.json')
        assert json.loads((home / 'result.json').read_text())['functions']
        (home / 'result.hex').write_text('keep')
        assert not query('program', 'export', 'hex', '-o', 'result.hex', status=1)
        assert (home / 'result.hex').read_text() == 'keep'
        assert json.loads(query('diff', 'programs', 'demo', 'second', status=1))[0]['status'] == 'partial'
        assert not query('function', 'list', '-o', 'bad', status=2)
        assert not query('decompile', 'nonexistent_xyz', status=1)
        script = ROOT / 'tests/fixtures/scripts/EchoArgs.java'
        assert 'ARG0=demo' in query('script', 'run', str(script), '--', 'demo')
    finally:
        query('stop')
    for logfile in home.rglob('application.log'):
        log = logfile.read_text(errors='replace')
        for marker in ('NoTransactionException', 'No transaction is open', 'Not in a transaction',
                       'Unable to lock due to active transaction', 'REPORT SCRIPT ERROR'):
            assert marker not in log, marker
    print('PASS: skill examples, type deletion, append, duplicate, persistence, export, partial, errors, script')


with tempfile.TemporaryDirectory(dir='/tmp', prefix='gcli-smoke-') as tmp:
    exercise(Path(tmp))

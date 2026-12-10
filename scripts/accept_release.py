#!/usr/bin/env python3
"""Smoke-test an extracted native release without Go or source checkout access."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.parse
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    args = parser.parse_args()
    archive = args.archive.resolve()
    expected = archive.with_name(archive.name + '.sha256').read_text().split()[0]
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == expected, 'archive checksum mismatch'
    with tempfile.TemporaryDirectory(prefix='agentprov release test ') as tmp:
        root = Path(tmp)
        with tarfile.open(archive) as tar:
            tar.extractall(root, filter='data')
        cli = root / 'agentprov'
        meta = json.loads((root / 'build-info.json').read_text())
        for program in meta['programs']:
            assert hashlib.sha256((root / program).read_bytes()).hexdigest() == meta['program_sha256'][program], program
        home = root / 'private home'
        home.mkdir()
        scratch = root / 'temporary state'
        scratch.mkdir()
        env = dict(os.environ, PATH=str(root / 'no-tools'), HOME=str(home), TMPDIR=str(scratch))
        env.pop('AGENTPROV_DAEMON_URL', None)
        def run(*args):
            return subprocess.check_output([str(cli), *args], cwd=root, env=env, text=True, timeout=30)
        version = run('--version')
        cli_size = cli.stat().st_size
        assert cli_size <= 35_000_000, f'core CLI exceeds 35 MB ({cli_size} bytes)'
        assert 'agentprov-tools' in meta['programs']
        tools = root / 'agentprov-tools'
        with tempfile.TemporaryDirectory(dir=root) as isolation:
            moved = Path(isolation) / tools.name
            tools.rename(moved)
            try:
                assert json.loads(run('demo', '--list', '--json'))
                missing = subprocess.run([cli, 'demo', '--json'], cwd=scratch, env=env, capture_output=True, text=True, timeout=15)
                assert missing.returncode and 'agentprov-tools' in missing.stderr, missing
                tools.write_bytes(b'#!/bin/sh\nexit 0\n')
                tools.chmod(0o700)
                wrong = subprocess.run([cli, 'demo', '--json'], cwd=scratch, env=env, capture_output=True, text=True, timeout=15)
                assert wrong.returncode and 'checksum mismatch' in wrong.stderr, wrong
            finally:
                moved.replace(tools)
        assert '--kubeconfig' in run('sandbox', 'watch', '--help')
        assert meta['version'] in version and meta['commit'] in version, version
        verifier = root / 'agentprov-verify'
        assert 'agentprov-verify' in meta['programs'] and verifier.is_file()
        verifier_version = subprocess.check_output([str(verifier), '--version'], cwd=root, env=env, text=True, timeout=15)
        assert meta['version'] in verifier_version and meta['commit'] in verifier_version, verifier_version
        if meta['os'] == 'linux':
            for extra in ('agentprov-sensor', 'agentprov-codex-observer'):
                assert extra in meta['programs'] and (root / extra).is_file(), extra
            sensor_help = subprocess.run([str(root / 'agentprov-sensor'), '--help'], cwd=root, env=env, capture_output=True, text=True, timeout=15)
            assert sensor_help.returncode in (0, 2) and ('workspace-read' in sensor_help.stdout or 'workspace-read' in sensor_help.stderr), sensor_help
            obs_help = subprocess.run([str(root / 'agentprov-codex-observer'), '-h'], cwd=root, env=env, capture_output=True, text=True, timeout=15)
            assert obs_help.returncode in (0, 2) and ('codex' in obs_help.stdout or 'codex' in obs_help.stderr), obs_help
        # Exercise the shipped verifier with real signed bytes, no Go, and a
        # separate recipient policy. All fixture secrets stay in this temp tree.
        private, public = root / 'exporter.private', root / 'exporter.public'
        run('forensics', 'keygen', '--priv', str(private), '--pub', str(public))
        public_bytes = bytes.fromhex(public.read_text().strip())
        policy = root / 'recipient-trust.json'
        policy.write_text(json.dumps({'schema_version': 'agentprovenance.reader_trust/v1', 'id': 'release-fixture',
            'keys': [{'key_id': hashlib.sha256(public_bytes).hexdigest()[:16],
                      'public_key_hex': public_bytes.hex(), 'roles': ['exporter']}]}))
        data, workspace = root / 'fixture-store', root / 'fixture-workspace'
        workspace.mkdir()
        run('--data-dir', str(data), 'record', '--run', 'release-verifier', '--workdir', str(workspace),
            '--json', '--', '/bin/echo', 'portable verifier fixture')
        signed = root / 'signed-reader.zip'
        run('--data-dir', str(data), 'dashboard', 'export', '--run', 'release-verifier', '--output', str(signed),
            '--sign-key', str(private), '--exporter-id', 'release-fixture')
        private.unlink()
        def verify(expected_code, *args):
            result = subprocess.run([str(verifier), *map(str, args)], cwd=root, env=env,
                                    capture_output=True, text=True, timeout=30)
            assert result.returncode == expected_code, (result.returncode, result.stderr)
            return json.loads(result.stdout)
        trusted = verify(0, '--trust-policy', policy, signed)
        assert trusted['file_integrity'] == 'passed' and trusted['derived_signature']['trusted']
        unknown = verify(2, signed)
        assert unknown['derived_signature']['status'] == 'unknown_key'
        assert unknown['derived_signature']['cryptographic'] == 'passed'
        catalog = json.loads(run('demo', '--list', '--json'))
        replay = [d for d in catalog if d.get('run')]
        expected_replays = {
            'evidence-attribution', 'evidence-attribution-repaired', 'endpoint-attribution',
            'investigation-workflow', 'investigation-repaired',
            'snake-supply-chain', 'multiagent-provenance', 'k8s-cross-pod-a2a',
            'k8s-substrate', 'grok-codebase-exfil', 'grok-3routes', 'deepseek-context',
        }
        expected_catalog = expected_replays | {'llm-judge', 'jev-judge'}
        assert {entry['id'] for entry in replay} == expected_replays, catalog
        assert {entry['id'] for entry in catalog} == expected_catalog, catalog
        assert len(catalog) == len(expected_catalog), 'duplicate demo entries'
        assert (root / 'demo/jev-judge/workbench.py').is_file()
        assert (root / 'demo/llm-judge/judge.py').is_file()
        # Optional Python evaluators must resolve their shared language assets
        # from the extracted archive, without the repository or Go on PATH.
        for script in ('demo/llm-judge/judge.py', 'demo/jev-judge/judge.py', 'demo/jev-judge/workbench.py'):
            help_text = subprocess.check_output([sys.executable, str(root / script), '--help', '--lang', 'zh-CN'],
                                                cwd=root, env=env, text=True, timeout=15)
            assert '显示帮助并退出' in help_text, script
        assert (root / 'demo/jev-judge/review.zh-CN.png').is_file()

        assert '(START_HERE.zh-CN.md)' in (root / 'START_HERE.md').read_text()
        chinese_start = (root / 'START_HERE.zh-CN.md').read_text(encoding='utf-8')
        assert '(START_HERE.md)' in chinese_start and '使用入门' in chinese_start
        assert '(demo/jev-judge/README.zh-CN.md)' in chinese_start
        assert 'demo deepseek-context' in chinese_start
        for entry in catalog:
            assert (root / 'demo' / entry['directory'] / 'README.zh-CN.md').is_file()
        process = subprocess.Popen([str(cli), 'demo', '--json'], cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(process.stdout.readline()), daemon=True).start()
        try:
            try:
                line = ready.get(timeout=120)
            except queue.Empty:
                raise AssertionError('demo did not become ready in 120 seconds')
            if not line:
                raise AssertionError('demo exited before ready: ' + process.stderr.read())
            report = json.loads(line)
            assert len(report['verifications']) == len(replay)
            for result in report['verifications']:
                assert result['signature_verified'] and result['graph']['error_count'] == 0, result
            base = report['url'].removesuffix('/demos/')
            # Do not use host proxy configuration for loopback acceptance requests.
            http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            def get(path, headers=None):
                request = urllib.request.Request(base + path, headers=headers or {})
                with http.open(request, timeout=30) as response:
                    return response.read().decode()
            gallery = get('/demos/')
            assert '<html lang="en">' in gallery
            assert '示例库' in get('/demos/', {'Accept-Language': 'zh-CN,en;q=0.8'})
            assert '<html lang="en">' in get('/demos/', {'Accept-Language': 'fr-FR'})
            assert '<html lang="en">' in get('/demos/', {'Accept-Language': 'zh-CN', 'Cookie': 'agentprov_language=en'})
            runs = json.loads(get('/api/runs'))
            assert {r['run'] for r in runs} == {d['run'] for d in replay}
            for entry in replay:
                assert entry['run'] in gallery
                query = urllib.parse.urlencode({'run': entry['run'], 'lens': entry['lens']})
                overview = json.loads(get('/api/overview?' + query))
                assert overview['verify']['error_count'] == 0, overview['verify']
                lens = json.loads(get('/api/lens?' + query))
                assert lens['nodes'], entry
            for entry in catalog:
                for language in ['en', 'zh-CN']:
                    guide = get('/demos/docs/' + entry['id'] + '?lang=' + language)
                    assert '<article class="document">' in guide and '<h1' in guide
                    assert '<html lang="' + language + '">' in guide
                    if language == 'zh-CN':
                        assert '本页目录' in guide and '证据' in guide
            context_run = next(entry['run'] for entry in replay if entry['id'] == 'deepseek-context')
            query = urllib.parse.urlencode({'run': context_run})
            context_report = json.loads(get('/api/context/overview?' + query))
            assert context_report['messages'] > 0 and context_report['tool_results'] > 0
            assert context_report['runtime_coverage']['capture']['status'] == 'partial'
            assert context_report['runtime_coverage']['capture']['run_dropped_events'] is None
            results = json.loads(get('/api/context/entries?' + query + '&kind=tool_result&limit=1'))
            result = results['entries'][0]
            assert result['content']['state'] == 'stored' and result['raw_content']['state'] == 'stored'
            body_query = urllib.parse.urlencode({'run': context_run, 'ref': result['content']['ref'], 'limit': 1024})
            body = json.loads(get('/api/context/content?' + body_query))
            assert body['content'] and body['total_bytes'] > 0
            assert len(body['content'].encode('utf-8')) <= 1024
            assert '"locale":"zh-CN"' in get('/assets/i18n.js?lang=zh-CN')
            assert '--bg:#f5f5f7' in get('/assets/theme.css')
            guide_ids = ('start', 'quickstart', 'capabilities', 'agent-session', 'capture', 'deployment', 'durable-capture', 'graph', 'security', 'compliance', 'supply-chain', 'ai-tools', 'ai-access', 'python', 'telemetry', 'comparisons', 'falco', 'upgrade-v0.10.1', 'release-notes', 'changelog')
            for guide_id in guide_ids:
                for language in ('en', 'zh-CN'):
                    guide = get('/demos/guide/' + guide_id + '?lang=' + language)
                    assert '<article class="document">' in guide and '<h1' in guide
                    assert '<html lang="' + language + '">' in guide
                    assert '/demos/guide/start' in guide
            assert 'code-toolbar' in get('/demos/guide.js')
            assert '.document' in get('/demos/demo.css')
            with http.open(base + '/demos/assets/jev-judge/review.png', timeout=30) as response:
                assert response.read(8) == b'\x89PNG\r\n\x1a\n', 'embedded guide image missing'
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=15) == 0
            assert not list(scratch.iterdir()), 'temporary demo state not removed'
            assert not (root / '.agentprov').exists(), 'demo wrote into current directory'
            assert not list(home.iterdir()), 'demo modified user home'
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        print(json.dumps({'archive': archive.name, 'platform': meta['os'] + '/' + meta['arch'], 'signed_replays': len(replay), 'guides': len(catalog), 'user_guides': len(guide_ids), 'guide_languages': ['en', 'zh-CN'], 'recorded_context': 'passed', 'standalone_verifier': 'passed', 'verifier_unknown_key_exit': 2, 'no_go_required': True, 'cleanup': 'passed'}))


if __name__ == '__main__':
    main()

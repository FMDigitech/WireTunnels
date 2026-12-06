#!/usr/bin/env python3
"""Server/deploy/wtctl against hostile arguments, with a fake docker. Nothing runs as root."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
IMAGE = 'ghcr.io/fmdigitech/wtd'
DIGEST = 'sha256:' + 'a' * 64
PINNED = IMAGE + '@' + DIGEST

# Logs every call, keeps what it reads on stdin, and notes any staged file or directory that
# someone other than its owner could read while the call runs.
DOCKER = r'''#!/bin/sh
echo "$*" >> "$STUB/calls"
find "$STUB/tmp" -mindepth 1 \( -perm -040 -o -perm -004 -o -perm -010 -o -perm -001 \) >> "$STUB/exposed"
case "$1" in
pull) echo "Digest: sha256:''' + DIGEST[7:] + r'''" ;;
run) [ -f "$STUB/unsigned" ] && { echo "no matching signatures" >&2; exit 1; } ;;
esac
case "$*" in
*"backup -config"*) echo /var/lib/wtd/backups/pre-update-1.db ;;
*"wtd import-kit "*) cat > "$STUB/stdin.kit"; [ -f "$STUB/refused" ] && exit 1; echo restore=ok ;;
esac
exit 0
'''


class WtctlTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='wtctl-test-')
        self.addCleanup(temporary.cleanup)
        self.stub = Path(temporary.name)
        for name in ('bin', 'lib', 'dir', 'tmp'):
            (self.stub / name).mkdir(mode=0o700)
        docker = self.stub / 'bin' / 'docker'
        docker.write_text(DOCKER)
        docker.chmod(0o755)
        # mktemp -d on macOS ignores TMPDIR: stage under the directory the fake docker watches.
        mktemp = self.stub / 'bin' / 'mktemp'
        mktemp.write_text('#!/bin/sh\nexec /usr/bin/mktemp "$@" "$STUB/tmp/XXXXXX"\n')
        mktemp.chmod(0o755)
        self.wtctl = self.stub / 'wtctl'
        self.wtctl.write_text(self.redirected('wtctl'))
        self.verify = self.stub / 'lib' / 'wtd-verify.sh'
        self.verify.write_text(self.redirected('wtd-verify.sh'))
        (self.stub / 'lib' / 'wtd-update.sh').write_text((ROOT / 'Server/deploy/wtd-update.sh').read_text())
        (self.stub / 'lib' / 'wtd-update.sh').chmod(0o755)
        self.env_file = self.stub / 'dir' / '.env'

    def redirected(self, name):
        """The script with its fixed paths moved under the temporary directory."""
        script = (ROOT / 'Server/deploy' / name).read_text()
        for line, value in (('PATH=', f'PATH={self.stub}/bin:/usr/bin:/bin'),
                            ('LIB=', f'LIB={self.stub}/lib'), ('DIR=', f'DIR={self.stub}/dir')):
            if '\n' + line in script:
                start = script.index('\n' + line) + 1
                script = script[:start] + value + script[script.index('\n', start):]
        return script

    def run_verify(self, image):
        return subprocess.run(['sh', str(self.verify), image], capture_output=True, text=True,
                              env={**os.environ, 'STUB': str(self.stub), 'HOME': str(self.stub),
                                   'PATH': f'{self.stub}/bin:/usr/bin:/bin'})

    def run_wtctl(self, *args, stdin=''):
        return subprocess.run(['sh', str(self.wtctl), *args], input=stdin, capture_output=True, text=True,
                              env={**os.environ, 'STUB': str(self.stub)})

    def calls(self):
        log = self.stub / 'calls'
        return log.read_text() if log.exists() else ''

    def test_write_env_accepts_a_plain_image(self):
        result = self.run_wtctl('write-env', IMAGE + ':0.1.0', '51820')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'WTD_IMAGE={PINNED}\n', self.env_file.read_text())

    def test_write_env_refuses_a_second_line(self):
        self.env_file.write_text('untouched\n')
        for image in (IMAGE + '\nCOMPOSE_FILE=/tmp/other.yaml', IMAGE + '\nWTD_IMAGE=dummy.invalid/x:1',
                      'dummy.invalid/x:1\n' + IMAGE, IMAGE + '\n', IMAGE + '\r', IMAGE + ' x', ''):
            result = self.run_wtctl('write-env', image, '51820')
            self.assertEqual(result.returncode, 64, repr(image))
            self.assertEqual(self.env_file.read_text(), 'untouched\n', repr(image))

    def test_write_env_refuses_a_second_line_even_with_extra_allowed_images(self):
        (self.stub / 'lib' / 'allowed-images').write_text('wtd:local\n')
        result = self.run_wtctl('write-env', 'wtd:local\nCOMPOSE_FILE=/tmp/other.yaml', '51820')
        self.assertEqual(result.returncode, 64)
        self.assertFalse(self.env_file.exists())

    def test_update_refuses_a_second_line(self):
        result = self.run_wtctl('update', IMAGE + '\ndummy.invalid/x:1')
        self.assertEqual(result.returncode, 64)
        self.assertEqual(self.calls(), '')

    def test_api_refuses_a_second_line(self):
        for path in ('/v1/networks\n--help', '--help\n/v1/networks', '/v1/networks '):
            result = self.run_wtctl('api', 'GET', path)
            self.assertEqual(result.returncode, 64, repr(path))
        self.assertEqual(self.calls(), '')
        self.assertEqual(self.run_wtctl('api', 'GET', '/v1/audit?limit=5&network_id=a-b').returncode, 0)

    def test_import_kit_passes_the_kit_to_wtd_and_stages_nothing(self):
        kit = 'key=RFVNTVlLRVk=\nbackup=RFVNTVlCQUNLVVA=\nnetkey=n1:RFVNTVlORVQ=\nend=ok\n'
        result = self.run_wtctl('import-kit', stdin=kit)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('restore=ok', result.stdout)
        self.assertEqual((self.stub / 'stdin.kit').read_text(), kit)
        self.assertNotIn('RFVNTVlLRVk=', self.calls())
        self.assertEqual(list((self.stub / 'tmp').iterdir()), [])
        self.assertTrue(self.calls().endswith('compose up -d wtd\n'), self.calls())

    def test_a_refused_kit_fails_and_wtd_is_started_again(self):
        (self.stub / 'refused').touch()
        result = self.run_wtctl('import-kit', stdin='key=x\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('restore=ok', result.stdout)
        self.assertTrue(self.calls().endswith('compose up -d wtd\n'), self.calls())

    def test_verify_pins_a_tag_and_checks_the_release_identity(self):
        result = self.run_verify(IMAGE + ':0.1.0')
        self.assertEqual((result.returncode, result.stdout), (0, PINNED + '\n'), result.stderr)
        run = [line for line in self.calls().splitlines() if line.startswith('run ')]
        self.assertEqual(len(run), 1)
        self.assertRegex(run[0], r' ghcr\.io/sigstore/cosign/cosign@sha256:[0-9a-f]{64} verify ' + PINNED.replace('.', r'\.'))
        self.assertIn(r'^https://github\.com/FMDigitech/WireTunnels/\.github/workflows/wtd-image\.yml@refs/tags/server/v', run[0])
        self.assertIn('https://token.actions.githubusercontent.com', run[0])

    def test_verify_does_not_pull_an_image_already_pinned(self):
        result = self.run_verify(f'{IMAGE}:0.1.0@{DIGEST}')
        self.assertEqual(result.stdout, PINNED + '\n', result.stderr)
        self.assertNotIn('pull ' + IMAGE, self.calls())

    def test_an_unsigned_image_is_not_written(self):
        (self.stub / 'unsigned').touch()
        self.env_file.write_text('untouched\n')
        result = self.run_wtctl('write-env', IMAGE + ':0.1.0', '51820')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('wtd-verify: ', result.stderr)
        self.assertEqual(self.env_file.read_text(), 'untouched\n')

    def test_test_images_need_root_to_allow_them(self):
        dev = IMAGE + '-dev@' + DIGEST
        refused = self.run_verify(dev)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn('allow-dev-images', refused.stderr)
        self.assertEqual(self.calls(), '')
        (self.stub / 'lib' / 'allow-dev-images').touch()
        allowed = self.run_verify(dev)
        self.assertEqual(allowed.stdout, dev + '\n', allowed.stderr)
        self.assertIn(r'FMDigitech/WireTunnels-dev/\.github', self.calls())

    def test_a_docker_login_reaches_cosign_only_for_test_images(self):
        config = self.stub / '.docker' / 'config.json'
        config.parent.mkdir()
        (self.stub / 'lib' / 'allow-dev-images').touch()
        config.write_text('{"auths": {"ghcr.io": {}}, "credsStore": "desktop"}')
        self.run_verify(IMAGE + '-dev@' + DIGEST)
        self.assertNotIn('config.json', self.calls())  # the host's helper would not run there
        config.write_text('{"auths": {"ghcr.io": {"auth": "dXNlcjpwYXNz"}}}')
        self.run_verify(PINNED)
        self.assertNotIn('config.json', self.calls())  # the release package is public
        self.run_verify(IMAGE + '-dev@' + DIGEST)
        self.assertIn(f'-v {config}:/tmp/docker/config.json:ro', self.calls())

    def test_only_roots_list_lets_an_unsigned_image_through(self):
        self.assertNotEqual(self.run_verify('wtd:local').returncode, 0)
        (self.stub / 'lib' / 'allowed-images').write_text('wtd:local\n' + IMAGE + '.*\n')
        self.assertEqual(self.run_verify('wtd:local').stdout, 'wtd:local\n')
        self.assertEqual(self.calls(), '')
        # The list never exempts wtd's own images.
        (self.stub / 'unsigned').touch()
        self.assertNotEqual(self.run_verify(PINNED).returncode, 0)

    def test_moving_the_ports_keeps_the_image_without_checking_it_again(self):
        self.env_file.write_text(f'WTD_IMAGE={PINNED}\nWTD_UDP_PORTS=51820-51829\n')
        (self.stub / 'unsigned').touch()  # as with Sigstore out of reach
        result = self.run_wtctl('write-env', PINNED, '40000')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('WTD_UDP_PORTS=40000-40009\n', self.env_file.read_text())
        self.assertEqual(self.calls(), '')

    def installed(self):
        (self.stub / 'dir' / 'compose.yaml').write_text('services: {}\n')
        self.env_file.write_text('WTD_IMAGE=old:1\n')

    def test_update_runs_only_a_verified_image(self):
        self.installed()
        (self.stub / 'unsigned').touch()
        result = self.run_wtctl('update', IMAGE + ':0.2.0')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.env_file.read_text(), 'WTD_IMAGE=old:1\n')
        self.assertNotIn('compose stop', self.calls())

    def test_update_writes_the_pinned_image(self):
        self.installed()
        result = self.run_wtctl('update', IMAGE + ':0.2.0')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f'WTD_IMAGE={PINNED}\n', self.env_file.read_text())


if __name__ == '__main__':
    unittest.main()

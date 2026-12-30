#!/usr/bin/env python3
"""Issue #51: a tunnel process that no longer answers must not outlive `down` and keep its routes."""
from pathlib import Path
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time

from wg_quick_fixture import load_source

ROOT = Path(__file__).resolve().parent.parent
PATCHES = ['bash3', 'dns-cleanup', 'cleanup', 'active-dns', 'dns-recovery', 'loop-guard', 'interface-claim', 'event-burst']

# Like wireguard-go: listens on its socket and exits when that is removed.
DAEMON = r'''
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    strncpy(a.sun_path, argv[1], sizeof a.sun_path - 1);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 1)) return 1;
    while (!access(argv[1], F_OK)) usleep(50000);
    return 0;
}
'''

OVERRIDES = r'''
auto_su() { :; }
detect_launchd() { unset LAUNCHED_BY_LAUNCHD; }
cmd() { [[ $* != *.sock ]] || rm -f "$TEST_RUNTIME/utun99.sock"; }
RUNTIME_DIR="$TEST_RUNTIME"
cmd_up() { REAL_INTERFACE=utun99; del_if; }
'''


def ends(root, source, name, hung):
    """Whether the process is gone after `down`, and what was logged."""
    binary, sock = root / name, root / 'utun99.sock'
    daemon = subprocess.Popen([str(binary), str(sock)])
    try:
        # Reaped as launchd would, or an exited process would still look alive.
        threading.Thread(target=daemon.wait, daemon=True).start()
        while not sock.exists():
            time.sleep(0.02)
        if hung:
            daemon.send_signal(signal.SIGSTOP)
        fixture = root / 'fixture-script'
        fixture.write_text(source.replace('# ~~ function override insertion point ~~', OVERRIDES))
        conf = root / 'fixture.conf'
        conf.write_text('[Interface]\nPrivateKey = synthetic\n')
        conf.chmod(0o600)
        result = subprocess.run(['/bin/bash', str(fixture), 'up', str(conf)], capture_output=True, text=True,
                                timeout=20, env={'TEST_RUNTIME': str(root), 'PATH': os.environ['PATH']})
        assert result.returncode == 0, result.stderr
        try:
            daemon.wait(timeout=1)
            return True, 'does not answer' in result.stderr
        except subprocess.TimeoutExpired:
            return False, 'does not answer' in result.stderr
    finally:
        daemon.kill()
        daemon.wait()
        sock.unlink(missing_ok=True)


def main():
    patches = PATCHES + ([] if '--baseline' in sys.argv else ['hung-daemon'])
    with tempfile.TemporaryDirectory(prefix='wt-hung-') as directory:
        root = Path(directory)
        script = root / 'wg-quick'
        script.write_text(load_source())
        for patch in patches:
            subprocess.run(['/usr/bin/patch', '--quiet', str(script), str(ROOT / f'Scripts/wg-quick-{patch}.patch')], check=True)
        (root / 'daemon.c').write_text(DAEMON)
        for name in ('wireguard-go', 'amneziawg-go', 'other'):
            subprocess.run(['cc', '-o', str(root / name), str(root / 'daemon.c')], check=True)
        source = script.read_text()
        assert ends(root, source, 'wireguard-go', hung=True) == (True, True), 'A hung wireguard-go outlived down'
        assert ends(root, source, 'amneziawg-go', hung=True) == (True, True), 'A hung amneziawg-go outlived down'
        assert ends(root, source, 'wireguard-go', hung=False) == (True, False), 'A healthy tunnel must exit by itself'
        assert ends(root, source, 'other', hung=True) == (False, False), 'Only tunnel processes may be ended'
    print('PASS: down ends a tunnel process that no longer answers, and no other')


if __name__ == '__main__':
    main()

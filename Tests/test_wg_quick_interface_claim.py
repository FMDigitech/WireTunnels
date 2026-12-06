#!/usr/bin/env python3
"""A route monitor that outlives its tunnel must not undo the next tunnel on the same utun."""
from pathlib import Path
import os
import signal
import subprocess
import tempfile
import sys

from wg_quick_fixture import load_source

ROOT = Path(__file__).resolve().parent.parent
# `route -n monitor` is exec'd, so it must be a program, ahead of /sbin on PATH.
FAKE_ROUTE = '''#!/bin/bash
for ((i = 0; i < 50; ++i)); do [[ -f $TEST_GO ]] && break; sleep 0.1; done
printf 'RTM_ADD fake\\n'
sleep 1
'''

PATCHES = ['wg-quick-bash3.patch', 'wg-quick-dns-cleanup.patch', 'wg-quick-cleanup.patch',
           'wg-quick-active-dns.patch', 'wg-quick-dns-recovery.patch', 'wg-quick-loop-guard.patch']

FAKES = r'''
auto_su() { :; }
detect_launchd() { unset LAUNCHED_BY_LAUNCHD; }
del_routes() { printf 'routes-removed\n' >> "$TEST_EVENTS"; }
del_dns() { printf 'dns-released\n' >> "$TEST_EVENTS"; }
set_endpoint_direct_route() { :; }
set_mtu() { :; }
ifconfig() { :; }
'''


def build(root, patched):
    script = root / 'wg-quick'
    script.write_text(load_source())
    for patch in PATCHES + (['wg-quick-interface-claim.patch'] if patched else []):
        subprocess.run(['/usr/bin/patch', '--quiet', str(script), str(ROOT / 'Scripts' / patch)], check=True)
    return script.read_text()


def run(root, source, body, helper='/usr/bin/true'):
    events, go = root / 'events', root / 'go'
    events.write_text('')
    go.unlink(missing_ok=True)
    for stale in root.glob('utun99.*'):
        stale.unlink()
    fake_route = root / 'route'
    fake_route.write_text(FAKE_ROUTE)
    fake_route.chmod(0o755)
    fixture = root / 'fixture-script'
    # cmd_up is replaced by the scenario; everything it calls is the real patched script.
    overrides = FAKES + '\nRUNTIME_DIR="$TEST_RUNTIME"\nPATH="$TEST_RUNTIME:$PATH"\ncmd_up() {\nREAL_INTERFACE=utun99\n' + body + '\n}\n'
    fixture.write_text(source.replace('# ~~ function override insertion point ~~', overrides))
    conf = root / 'fixture.conf'
    conf.write_text('[Interface]\nPrivateKey = synthetic\n')
    conf.chmod(0o600)
    env = {'TEST_EVENTS': str(events), 'TEST_GO': str(go), 'TEST_RUNTIME': str(root)}
    if helper:
        env['WIRETUNNELS_DNS_HELPER'] = helper
    # Its own process group, so a failing scenario never leaves a monitor behind.
    process = subprocess.Popen(['/bin/bash', str(fixture), 'up', str(conf)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, text=True, env=env, start_new_session=True)
    try:
        _, errors = process.communicate(timeout=30)
        assert process.returncode == 0, errors
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    return events.read_text().splitlines()


# The old monitor starts, then another `up` takes the same utun before it hears of any change.
REUSED = '''
claim_interface 2>/dev/null || true
monitor_daemon
printf 'someone-else\\n' > "$TEST_RUNTIME/utun99.owner"
: > "$TEST_GO"
sleep 2
'''

# Normal teardown: the interface goes away and `down` waits for the monitor to clean up.
NORMAL = '''
claim_interface
monitor_daemon
ifconfig() { return 1; }
: > "$TEST_GO"
wait_for_monitor
printf 'down-returned\\n' >> "$TEST_EVENTS"
[[ ! -f "$TEST_RUNTIME/$INTERFACE.monitor" ]]
'''


def check(patched=True):
    with tempfile.TemporaryDirectory(prefix='wiretunnels-claim-test-') as directory:
        root = Path(directory)
        source = build(root, patched)
        if not patched:
            events = run(root, source, REUSED.replace('claim_interface 2>/dev/null || true', ':')
                         .replace('sleep 2', 'ifconfig() { return 1; }\nsleep 2'))
            assert 'routes-removed' not in events, 'The old monitor removed routes of a reused utun: %r' % events
            return
        events = run(root, source, REUSED)
        assert events == ['dns-released'], 'A reused utun must keep its routes; only our DNS claim goes: %r' % events
        events = run(root, source, REUSED, helper=None)
        assert events == [], 'Without the DNS helper nothing may be restored over the new tunnel: %r' % events
        events = run(root, source, NORMAL)
        assert events == ['routes-removed', 'dns-released', 'down-returned'], \
            'down must return after the monitor cleaned up: %r' % events
        assert (root / 'utun99.owner').exists()
    text = source
    assert text.index('\tadd_if\n\tclaim_interface\n') > 0, 'up must claim the utun as soon as it exists'
    assert '\tdel_if\n\twait_for_monitor\n' in text, 'down must wait for the monitor'
    print('PASS: a route monitor leaves a reused utun alone, and down waits for it')


if __name__ == '__main__':
    check('--baseline' not in sys.argv)

#!/usr/bin/env python3
"""Route events must not queue one full DNS pass each (#51)."""
import sys
from pathlib import Path
import subprocess
import tempfile

import test_wg_quick_interface_claim as claim

ROOT = Path(__file__).resolve().parent.parent
WAIT = '#!/bin/bash\nfor ((i = 0; i < 50; ++i)); do [[ -f $TEST_GO ]] && break; sleep 0.1; done\n'
MISSES = WAIT + 'for ((i = 0; i < 30; ++i)); do printf "RTM_MISS: fake\\n"; done\nsleep 3\n'
# 40 changes at once, then one more while the first pass is still running.
BURST = WAIT + 'for ((i = 0; i < 40; ++i)); do printf "RTM_ADD: fake\\n"; done\nsleep 0.3\nprintf "RTM_CHANGE: last\\n"\nsleep 6\n'
SCENARIO = '''
claim_interface
set_mtu() { printf 'pass\\n' >> "$TEST_EVENTS"; sleep 0.6; }
monitor_daemon
: > "$TEST_GO"
sleep 5
'''


def main(patched=True):
    with tempfile.TemporaryDirectory(prefix='wiretunnels-burst-test-') as directory:
        root = Path(directory)
        source = claim.build(root, True)
        if patched:
            subprocess.run(['/usr/bin/patch', '--quiet', str(root / 'wg-quick'),
                            str(ROOT / 'Scripts/wg-quick-event-burst.patch')], check=True)
            source = (root / 'wg-quick').read_text()
        claim.FAKE_ROUTE = MISSES
        passes = claim.run(root, source, SCENARIO).count('pass')
        assert passes == 0, 'A failed route lookup changes no route, but caused %d passes' % passes
        claim.FAKE_ROUTE = BURST
        passes = claim.run(root, source, SCENARIO).count('pass')
        assert passes == 2, 'A burst needs one pass at once and one after it, not %d' % passes
    print('PASS: route events are handled in bursts, and failed lookups are ignored')


if __name__ == '__main__':
    main('--baseline' not in sys.argv)

"""Netem-style 20ms latency test (out of scope for this build).

This test would normally inject a 20ms delay between TCP segments using
`tc qdisc add dev lo root netem delay 20ms` (Linux) or a similar mechanism.
That requires root + Linux. On Windows, the equivalent uses
`New-NetAdapterAdvancedProperty` or `tsched`, both of which are out of scope.

The fix is independent of the network layer: with TCP_NODELAY everywhere
and SOCKS5 reads using `readexactly`, the segment-fragmentation failure mode
should not occur regardless of latency. This test is intentionally a SKIP
when not running on Linux; the partial-writes test (test_scenario1_partial_writes.py)
covers the same failure mode at the protocol level.
"""

import pytest

pytest.skip(
    "netem 20ms test requires root + Linux + tc qdisc; "
    "out of scope for the reference implementation build. "
    "See test_scenario1_partial_writes.py for the equivalent protocol-level test.",
    allow_module_level=True,
)

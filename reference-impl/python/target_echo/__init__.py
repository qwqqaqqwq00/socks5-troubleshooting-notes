"""target_echo — minimal echo server for end-to-end probe validation.

Speaks a tiny framed-echo protocol:
    Request:  [0xEC, 0x00, len_hi, len_lo] + len(payload)
    Response: same bytes back, verbatim.

Combined with the SOCKS5 handshake, this lets the client prove both that
the SOCKS5 tunnel is up (strict reply check) AND that an actual
application-layer round-trip completed (Scenario-2 fix).
"""

from .server import TargetEchoServer, run_echo_server

__all__ = ["TargetEchoServer", "run_echo_server"]
"""SOCKS5 framing round-trip tests.

These tests run without the Rust binary or a real network; they verify that
the encoder/decoder pairs are mutually consistent and that the strict success
predicate (`is_success_reply`) only accepts exactly `[0x05, 0x00, ...]`.
"""

from __future__ import annotations

import struct

import pytest

from python.niosocks_client.framing import (
    ADDR_DOMAIN,
    ADDR_IPV4,
    ADDR_IPV6,
    decode_auth_response,
    decode_connect_reply,
    decode_echo_probe,
    decode_method_response,
    encode_auth_request,
    encode_connect_request,
    encode_echo_probe,
    encode_greeting,
    is_success_reply,
)


class TestGreeting:
    def test_no_auth_only(self):
        data = encode_greeting((0x00,))
        assert data == bytes([0x05, 0x01, 0x00])

    def test_user_pass_only(self):
        data = encode_greeting((0x02,))
        assert data == bytes([0x05, 0x01, 0x02])

    def test_both_methods(self):
        data = encode_greeting((0x00, 0x02))
        assert data == bytes([0x05, 0x02, 0x00, 0x02])

    def test_strips_nonstandard_bytes(self):
        # 0x23 is the non-standard byte that triggered the bug. It must be dropped.
        data = encode_greeting((0x23, 0x00, 0x99))
        assert data == bytes([0x05, 0x01, 0x00])
        assert 0x23 not in data

    def test_empty_methods_raises(self):
        with pytest.raises(ValueError):
            encode_greeting(())

    def test_all_nonstandard_raises(self):
        with pytest.raises(ValueError):
            encode_greeting((0x23, 0x99))


class TestMethodResponse:
    def test_no_auth(self):
        assert decode_method_response(bytes([0x05, 0x00])) == 0x00

    def test_user_pass(self):
        assert decode_method_response(bytes([0x05, 0x02])) == 0x02

    def test_no_acceptable(self):
        assert decode_method_response(bytes([0x05, 0xFF])) == 0xFF

    def test_wrong_version(self):
        with pytest.raises(ValueError):
            decode_method_response(bytes([0x04, 0x00]))

    def test_short_response(self):
        with pytest.raises(ValueError):
            decode_method_response(bytes([0x05]))


class TestAuthFraming:
    def test_roundtrip_success(self):
        req = encode_auth_request("alice", "secret")
        assert req[0] == 0x01
        assert req[1] == 5
        assert req[2:7] == b"alice"
        assert req[7] == 6
        assert req[8:14] == b"secret"
        assert decode_auth_response(bytes([0x01, 0x00])) == 0x00

    def test_roundtrip_failure(self):
        assert decode_auth_response(bytes([0x01, 0x01])) == 0x01


class TestConnectRequest:
    def test_ipv4(self):
        req = encode_connect_request("192.0.2.7", 9050)
        assert req[0] == 0x05
        assert req[1] == 0x01
        assert req[2] == 0x00
        assert req[3] == ADDR_IPV4
        assert req[4:8] == bytes([192, 0, 2, 7])
        assert req[8:10] == struct.pack("!H", 9050)

    def test_domain(self):
        req = encode_connect_request("example.com", 80)
        assert req[3] == ADDR_DOMAIN
        assert req[4] == 11
        assert req[5:16] == b"example.com"
        assert req[16:18] == struct.pack("!H", 80)

    def test_ipv6(self):
        req = encode_connect_request("2001:db8::1", 443)
        assert req[3] == ADDR_IPV6
        assert len(req) == 4 + 16 + 2

    def test_port_out_of_range(self):
        with pytest.raises(ValueError):
            encode_connect_request("127.0.0.1", 70000)


class TestConnectReply:
    def test_ipv4_success(self):
        body = bytes([0x05, 0x00, 0x00, ADDR_IPV4, 10, 0, 0, 1]) + struct.pack("!H", 8080)
        rep, atyp, host, port = decode_connect_reply(body)
        assert rep == 0x00
        assert atyp == ADDR_IPV4
        assert host == "10.0.0.1"
        assert port == 8080

    def test_domain_success(self):
        body = bytes([0x05, 0x00, 0x00, ADDR_DOMAIN, 7]) + b"foo.bar" + struct.pack("!H", 443)
        rep, atyp, host, port = decode_connect_reply(body)
        assert rep == 0x00
        assert host == "foo.bar"
        assert port == 443

    def test_ipv6_success(self):
        body = bytes([0x05, 0x00, 0x00, ADDR_IPV6]) + bytes(16) + struct.pack("!H", 1234)
        rep, atyp, host, port = decode_connect_reply(body)
        assert rep == 0x00
        assert atyp == ADDR_IPV6
        assert port == 1234

    def test_truncated(self):
        with pytest.raises(ValueError):
            decode_connect_reply(bytes([0x05, 0x00, 0x00]))

    def test_wrong_ver(self):
        with pytest.raises(ValueError):
            decode_connect_reply(bytes([0x04, 0x00, 0x00, ADDR_IPV4]) + bytes(4) + struct.pack("!H", 0))

    def test_bad_atyp(self):
        body = bytes([0x05, 0x00, 0x00, 0x99]) + bytes(2)
        with pytest.raises(ValueError):
            decode_connect_reply(body)


class TestIsSuccessReply:
    """Strict success predicate — Scenario-2 fix at the protocol layer."""

    def test_exact_success(self):
        body = bytes([0x05, 0x00, 0x00, 0x01, 1, 2, 3, 4]) + struct.pack("!H", 1)
        assert is_success_reply(body) is True

    def test_success_domain(self):
        body = bytes([0x05, 0x00, 0x00, 0x03, 3]) + b"foo" + struct.pack("!H", 0)
        assert is_success_reply(body) is True

    def test_general_failure_rejected(self):
        body = bytes([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0]) + struct.pack("!H", 0)
        assert is_success_reply(body) is False

    def test_refused_rejected(self):
        body = bytes([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0]) + struct.pack("!H", 0)
        assert is_success_reply(body) is False

    def test_no_acceptable_rejected(self):
        assert is_success_reply(bytes([0x05, 0xFF])) is False

    def test_truncated_rejected(self):
        assert is_success_reply(bytes([0x05])) is False
        assert is_success_reply(bytes()) is False

    def test_wrong_ver_rejected(self):
        assert is_success_reply(bytes([0x04, 0x00, 0x00, 0x01])) is False

    def test_23_byte_rejected(self):
        # The 0x23 byte must never appear as a success reply prefix.
        assert is_success_reply(bytes([0x05, 0x23])) is False


class TestEchoProbe:
    def test_roundtrip(self):
        probe = b"hello world"
        framed = encode_echo_probe(probe)
        assert framed[:2] == bytes([0xEC, 0x00])
        assert struct.unpack("!H", framed[2:4])[0] == len(probe)
        assert framed[4:] == probe

        magic, length, payload = decode_echo_probe(framed)
        assert magic == 0xEC
        assert length == len(probe)
        assert payload == probe

    def test_empty_rejected(self):
        with pytest.raises(ValueError):
            encode_echo_probe(b"")

    def test_truncated_decode(self):
        with pytest.raises(ValueError):
            decode_echo_probe(bytes([0xEC, 0x00, 0x00, 0x10]))

    def test_bad_header(self):
        with pytest.raises(ValueError):
            decode_echo_probe(bytes([0x05, 0x00, 0x00, 0x10]) + b"x" * 16)


class TestNoNonStandardMethodInGreeting:
    """Regression test for Scenario 1: the client must never emit 0x23 as a method byte."""

    @pytest.mark.parametrize("m", [0x00, 0x02])
    def test_greeting_only_contains_standard_methods(self, m):
        data = encode_greeting((m,))
        for byte in data[2:]:
            assert byte in (0x00, 0x02), f"non-standard method byte 0x{byte:02x} in greeting"

    def test_mixed_methods_strip_nonstandard(self):
        for nonstandard in range(0x03, 0x100):
            if nonstandard in (0x02,):
                continue
            data = encode_greeting((0x00, 0x02, nonstandard))
            for byte in data[2:]:
                assert byte in (0x00, 0x02)
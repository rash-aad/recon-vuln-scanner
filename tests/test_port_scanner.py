import socket
import threading
import time

from scanner.port_scanner import is_private_or_loopback, parse_port_spec, scan_host


def test_parse_port_spec_ranges_and_lists():
    assert parse_port_spec("22,80,443") == [22, 80, 443]
    assert parse_port_spec("1-5") == [1, 2, 3, 4, 5]
    assert parse_port_spec("1-3,80") == [1, 2, 3, 80]


def test_parse_port_spec_dedupes_and_sorts():
    assert parse_port_spec("80,22,80") == [22, 80]


def test_is_private_or_loopback_localhost():
    assert is_private_or_loopback("127.0.0.1") is True


def test_is_private_or_loopback_public_dns():
    assert is_private_or_loopback("8.8.8.8") is False


def _run_echo_server(port: int, stop_event: threading.Event) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(1)
    server.settimeout(0.5)
    while not stop_event.is_set():
        try:
            conn, _ = server.accept()
        except socket.timeout:
            continue
        conn.sendall(b"TEST-BANNER/1.0\r\n")
        conn.close()
    server.close()


def test_scan_host_detects_open_port_and_banner():
    port = 54321
    stop_event = threading.Event()
    thread = threading.Thread(target=_run_echo_server, args=(port, stop_event), daemon=True)
    thread.start()
    time.sleep(0.2)

    try:
        result = scan_host("127.0.0.1", ports=[port, port + 1], timeout=1.0)
    finally:
        stop_event.set()
        thread.join(timeout=2)

    assert len(result.open_ports) == 1
    assert result.open_ports[0].port == port
    assert "TEST-BANNER" in result.open_ports[0].banner

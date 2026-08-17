from scanner.vuln_lookup import lookup


def test_lookup_matches_known_vulnerable_banner():
    matches = lookup(banner="220 (vsFTPd 2.3.4)", service_guess="ftp")
    ids = {m.cve_id for m in matches}
    assert "CVE-2011-2523" in ids


def test_lookup_matches_apache_path_traversal():
    matches = lookup(banner="Apache/2.4.49 (Unix)", service_guess="http")
    ids = {m.cve_id for m in matches}
    assert "CVE-2021-41773" in ids


def test_lookup_no_match_for_clean_banner():
    matches = lookup(banner="OpenSSH_9.6p1 Ubuntu", service_guess="ssh")
    assert matches == []


def test_lookup_generic_redis_no_auth_advisory():
    matches = lookup(banner="", service_guess="redis")
    ids = {m.cve_id for m in matches}
    assert "ADVISORY-REDIS-NOAUTH" in ids

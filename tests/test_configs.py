import pytest

from pqscan.scanner import scan

NO_PQ_SSH = ("SSH key exchange (no PQ)", "high")
NO_PQ_TLS = ("TLS key exchange (no PQ)", "high")
OLD_TLS = ("TLS 1.0/1.1", "critical")
STATIC_RSA = ("RSA key exchange (no forward secrecy)", "high")


@pytest.mark.parametrize(
    ("filename", "line", "expected"),
    [
        # OpenSSH
        ("sshd_config", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256", [NO_PQ_SSH]),
        ("sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", []),
        ("ssh_config", "KexAlgorithms sntrup761x25519-sha512@openssh.com", []),
        ("sshd_config", "KexAlgorithms -diffie-hellman-group14-sha256", []),  # edits the default
        # nginx
        ("nginx.conf", "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", [OLD_TLS]),
        ("nginx.conf", "    ssl_protocols TLSv1.2 TLSv1.3;", []),
        ("nginx.conf", "    # ssl_protocols TLSv1;", []),
        ("nginx.conf", "    ssl_ecdh_curve X25519:prime256v1;", [NO_PQ_TLS]),
        ("nginx.conf", "    ssl_ecdh_curve X25519MLKEM768:X25519;", []),
        ("nginx.conf", "    ssl_ecdh_curve auto;", []),
        # Cipher lists: a name without ECDHE or DHE in front sends the session key under the RSA key
        ("nginx.conf", "    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256;", [STATIC_RSA]),
        ("nginx.conf", "    ssl_ciphers 'AES256-SHA:DES-CBC3-SHA:RC4-SHA';", [STATIC_RSA]),  # once per list
        ("nginx.conf", "    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:\n        AES256-SHA256;", [STATIC_RSA]),
        ("nginx.conf", "    ssl_ciphers EECDH+AESGCM:RSA+AESGCM;", [STATIC_RSA]),
        ("nginx.conf", "    ssl_ciphers ECDHE+AESGCM:kRSA;", [STATIC_RSA]),
        ("nginx.conf", "    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384;", []),
        ("nginx.conf", "    ssl_ciphers HIGH:!aNULL:!kRSA:!AES128-SHA:-AES256-SHA;", []),  # taken out
        ("nginx.conf", "    ssl_ciphers EECDH+AESGCM:EDH+AESGCM:aRSA+EECDH;", []),
        ("nginx.conf", "    ssl_ciphers TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256;", []),
        ("nginx.conf", "    ssl_ciphers ECDHE+AESGCM;\n    # AES128-SHA was removed", []),
        ("ssl.conf", "SSLCipherSuite ECDHE-RSA-AES128-SHA:AES128-SHA", [STATIC_RSA]),
        ("ssl.conf", "SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384", []),
        ("haproxy.cfg", "    ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA", [STATIC_RSA]),
        ("haproxy.cfg", "    ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256", []),
        # Apache
        ("ssl.conf", "SSLProtocol -all +TLSv1.1 +TLSv1.2", [OLD_TLS]),
        ("ssl.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", []),
        ("ssl.conf", "SSLProtocol all -SSLv3", [OLD_TLS]),  # "all" includes TLS 1.0 and 1.1
        ("ssl.conf", "SSLProtocol +ALL -SSLv3 -TLSv1", [OLD_TLS]),
        ("ssl.conf", "SSLProtocol all -TLSv1.1", [OLD_TLS]),
        ("ssl.conf", "SSLProtocol -all +TLSv1.2 +TLSv1.3", []),
        ("ssl.conf", "SSLOpenSSLConfCmd Groups X25519:secp256r1", [NO_PQ_TLS]),
        ("ssl.conf", "SSLOpenSSLConfCmd ECDHParameters X25519", [NO_PQ_TLS]),
        ("ssl.conf", "SSLOpenSSLConfCmd ECDHParameters Automatic", []),
    ],
)
def test_config_directives(make_tree, filename, line, expected):
    found = [(f.algorithm, f.risk) for f in scan(make_tree({filename: line + "\n"}))]

    assert found == expected

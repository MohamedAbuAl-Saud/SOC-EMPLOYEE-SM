# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from conftest import BROWSER, build_parts, hits


def test_sqlmap_user_agent(detector):
    assert "scanner-sqlmap" in hits(detector, build_parts(user_agent="sqlmap/1.8.2#stable (https://sqlmap.org)"))


def test_nikto_user_agent(detector):
    assert "scanner-nikto" in hits(detector, build_parts(user_agent="Mozilla/5.00 (Nikto/2.5.0)"))


def test_nmap_user_agent(detector):
    assert "scanner-network-mapper" in hits(detector, build_parts(user_agent="Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"))


def test_nuclei_user_agent(detector):
    assert "scanner-nuclei" in hits(detector, build_parts(user_agent="Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"))


def test_brute_force_tool(detector):
    assert "scanner-brute-tool" in hits(detector, build_parts(user_agent="gobuster/3.6"))


def test_wordpress_scanner(detector):
    assert "scanner-wordpress" in hits(detector, build_parts(user_agent="WPScan v3.8.25 (https://wpscan.com/wordpress-security-scanner)"))


def test_commercial_scanner(detector):
    assert "scanner-commercial" in hits(detector, build_parts(user_agent="Mozilla/5.0 (compatible; Acunetix)"))


def test_exploit_framework(detector):
    assert "scanner-exploit-kit" in hits(detector, build_parts(user_agent="Mozilla/4.0 (compatible; Metasploit)"))


def test_web_fingerprinting_tool(detector):
    assert "scanner-web-fingerprint" in hits(detector, build_parts(user_agent="whatweb/0.5.5"))


def test_port_scanner_probe(detector):
    assert "scanner-port-scan-probe" in hits(detector, build_parts(user_agent="nmap"))


def test_normal_browser_is_not_a_scanner(detector):
    assert hits(detector, build_parts(user_agent=BROWSER)) == set()

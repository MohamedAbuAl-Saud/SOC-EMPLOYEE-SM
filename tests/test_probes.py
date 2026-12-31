# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from conftest import build_parts, hits


def test_env_file(detector):
    assert "probe-env-file" in hits(detector, build_parts(path="/.env"))


def test_env_file_with_suffix(detector):
    assert "probe-env-file" in hits(detector, build_parts(path="/.env.production"))


def test_git_config(detector):
    assert "probe-git-directory" in hits(detector, build_parts(path="/.git/config"))


def test_wordpress_login(detector):
    assert "probe-wordpress-login" in hits(detector, build_parts(path="/wp-login.php"))


def test_phpmyadmin(detector):
    assert "probe-database-panel" in hits(detector, build_parts(path="/phpmyadmin/index.php"))


def test_admin_panel(detector):
    assert "probe-admin-panel" in hits(detector, build_parts(path="/actuator/env"))


def test_backup_file(detector):
    assert "probe-backup-file" in hits(detector, build_parts(path="/site-backup.zip"))


def test_config_file(detector):
    assert "probe-config-file" in hits(detector, build_parts(path="/config.php.bak"))


def test_credentials(detector):
    assert "probe-credentials" in hits(detector, build_parts(path="/.aws/credentials"))


def test_version_control_remnant(detector):
    assert "probe-vcs-remnants" in hits(detector, build_parts(path="/.svn/entries"))


def test_server_info(detector):
    assert "probe-server-info" in hits(detector, build_parts(path="/server-status"))


def test_cms_enumeration(detector):
    assert "probe-cms-enumeration" in hits(detector, build_parts(path="/wp-json/wp/v2/users"))


def test_phpunit_vendor(detector):
    assert "probe-phpunit" in hits(detector, build_parts(path="/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"))


def test_normal_page_is_not_a_probe(detector):
    assert hits(detector, build_parts(path="/products/blue-shirt")) == set()


def test_admin_word_in_normal_path(detector):
    assert hits(detector, build_parts(path="/blog/how-to-be-a-good-administrator")) == set()


def test_cgi_bin(detector):
    assert "probe-cgi-bin" in hits(detector, build_parts(path="/cgi-bin/test.cgi"))


def test_tomcat_manager(detector):
    assert "probe-tomcat-manager" in hits(detector, build_parts(path="/manager/html"))


def test_jenkins(detector):
    assert "probe-jenkins" in hits(detector, build_parts(path="/jenkins/script"))


def test_kubernetes_api(detector):
    assert "probe-kubernetes" in hits(detector, build_parts(path="/api/v1/namespaces/default/pods"))


def test_docker_api(detector):
    assert "probe-docker-api" in hits(detector, build_parts(path="/containers/json"))


def test_search_console(detector):
    assert "probe-search-engine" in hits(detector, build_parts(path="/_cat/indices"))


def test_actuator_endpoints(detector):
    assert "probe-actuator-endpoints" in hits(detector, build_parts(path="/actuator/heapdump"))


def test_benign_cgi_word(detector):
    assert hits(detector, build_parts(path="/blog/why-cgi-matters")) == set()

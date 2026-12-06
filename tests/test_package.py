from importlib.metadata import version

import pysilentpayments


def test_version_is_the_installed_one() -> None:
    assert pysilentpayments.__version__ == version("pysilentpayments")


def test_k_max_is_the_bip_352_group_limit() -> None:
    assert pysilentpayments.K_MAX == 2323


def test_every_public_name_exists() -> None:
    for name in pysilentpayments.__all__:
        assert hasattr(pysilentpayments, name)

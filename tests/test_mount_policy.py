"""Test the declared mount boundary without starting a subprocess."""

from verifaudit import runner


def test_system_mounts_are_exact():
    # Check the declaration, including entries not present on this host.
    expected = (
        "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/alternatives",
    )
    assert runner.SYSTEM_MOUNTS == expected
    assert runner._SYSTEM_MOUNT_ALLOWLIST == expected

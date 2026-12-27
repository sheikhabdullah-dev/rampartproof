"""Prove what an nftables ruleset allows."""

__version__ = "0.1.0"


class RampartError(Exception):
    """A problem the user can act on: bad input, unsupported ruleset, missing tool."""

"""Shared parameters of interop scenarios."""

import os

from netlab import check


def rounds(variable, default):
    count = int(os.environ.get(variable, default))
    check(count > 0, f"{variable} must be positive")
    return count


def seeded_rounds(protocol, default):
    return rounds(f"{protocol}_ROUNDS", default), int(os.environ.get(f"{protocol}_SEED", 1))

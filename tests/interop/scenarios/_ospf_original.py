"""Configurations of OSPF in which this implementation behaves as the original where it follows
RFCs otherwise. They are for comparisons of both."""

import re


def as_original(config):
    """Add options for the old behaviour. What is given explicitly has the same meaning in both."""
    parts = re.split(r"(?=\bprotocol ospf\b)", config)
    return parts[0] + "".join(map(protocol, parts[1:]))


def protocol(text):
    head, body = text.split("{", 1)
    options = " count inactive areas; discard routes no;"
    # It is the default value in OSPFv3.
    if "rfc1583compat" not in body and "v3" not in head:
        options += " rfc1583compat no;"
    return head + "{" + options + re.sub(r"(\barea [\d.]+ \{)([^{}]*(?:\{[^{}]*\}[^{}]*)*)", area, body)


def area(m):
    head, body = m.groups()
    # Options of the area precede those of interfaces.
    own = re.sub(r"\{[^{}]*\}", "", body)
    if not re.search(r"\bnssa;", own):
        return m[0]
    options = " import external no; aggregate equal networks;"
    # The last one is valid.
    summary = re.findall(r"(?<!default )\bsummary( \w+)?;", own)[-1:]
    if not summary:
        options += " summary no;"
    elif summary[0] not in (" no", " off") and "default nssa" not in own:
        options += " default nssa no;"
    return head + options + body

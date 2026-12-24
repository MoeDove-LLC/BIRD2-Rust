"""Damaged configurations: the original and we refuse them or not together, and nothing
crashes. The seed is in BIRD_SEED, their number in BIRD_PROGRAMS."""

import glob
import os
import random
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor

from netlab import check

CASES = os.path.join(os.path.dirname(__file__), "../../../crates/bird/tests/config/*.txt")
TOKEN = re.compile(r'"[^"\n]*"|/\*.*?\*/|#[^\n]*|[\w.:]+|\s+|\.\.|&&|\|\||[<>!=]=|!~|->|\+\+|\[=|=\]|.', re.S)
CHARACTERS = ["\r", "\n", "\0", "\xff", "é", "\t", " ", '"', "'", ";", "{", "}", "#", "/*", "*/", "\\", "%", "@", ":", ".", "0"]
# Refused by us on purpose, see `REFUSED` in crates/bird/tests/config.rs
REFUSED = "Channel not specified|Merge by clause not specified|VLAN tag \\d+ collision|This static attribute is read-only"


def recorded_cases():
    """Configurations of the tests of messages which the original accepts and which
    include no files."""
    cases = []
    for name in sorted(glob.glob(CASES)):
        with open(name) as f:
            for case in f.read().split("\n== ")[1:]:
                text = case.partition("\n")[2]
                # Positions of warnings end by a colon.
                if not re.search(r"^-- |^<< \S+:\d+:\d+ ", text, re.M):
                    cases.append(re.sub(r"^(<<|>>).*\n?", "", text, flags=re.M))
    return [c for c in cases if c.strip()]


def damaged(rnd, text, words):
    if rnd.random() < 0.15:
        i = rnd.randrange(len(text))
        return text[:i] + rnd.choice([*CHARACTERS, ""]) + text[i + rnd.randrange(2) :]
    tokens = TOKEN.findall(text)
    for _ in range(rnd.choice([1, 1, 1, 2, 3])):
        i, j = (rnd.randrange(len(tokens)) for _ in range(2))
        change = rnd.randrange(6)
        if change == 0:
            tokens[i] = ""
        elif change == 1:
            tokens[i] += " " + tokens[i]
        elif change == 2:
            tokens[i] = rnd.choice(words)
        elif change == 3:
            tokens[i] += " " + rnd.choice(words)
        elif change == 4:
            tokens[i], tokens[j] = tokens[j], tokens[i]
        else:
            tokens[j:j] = tokens[i : i + rnd.randrange(1, 12)]
    return "".join(tokens)


def parse(lab, impl, path):
    """Exit code and messages. Crashes of the original are not interesting."""
    env = dict(os.environ, LD_LIBRARY_PATH=lab.ref_libs or "") if impl == "ref" else None
    cmd = [lab.binaries[impl], "-p", "-c", path]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=60, cwd=os.path.dirname(path))
    check(impl == "ref" or r.returncode in (0, 1), f"{impl} ended with {r.returncode}: {r.stdout[-1000:]}\n{open(path, 'rb').read()}")
    return r.returncode, r.stdout.decode(errors="replace")


def test_damaged(lab, a, b):
    node = lab.node("n1")
    rnd = random.Random(int(os.environ.get("BIRD_SEED", 1)))
    cases = recorded_cases()
    words = [t for c in cases for t in TOKEN.findall(c) if t.strip()]
    texts = [damaged(rnd, rnd.choice(cases), words) for _ in range(int(os.environ.get("BIRD_PROGRAMS", 3000)))]

    def compare(i):
        path = node.path(f"{i}.conf")
        with open(path, "w", encoding="latin1", errors="replace") as f:
            f.write(texts[i])
        results = {impl: parse(lab, impl, path) for impl in (a, b)}
        os.unlink(path)
        (ref, _), (new, message) = results.get("ref", (1, "")), results.get("new", (0, ""))
        # New options and allowed omissions are errors of the original.
        if ref == 0 and new == 1 and not re.search(REFUSED, message):
            return f"accepted by the original, but here: {message}\n{texts[i]}"
        return ref

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(compare, range(len(texts))))
    failed = [r for r in results if isinstance(r, str)]
    check(not failed, f"{len(failed)} of {len(texts)}, the shortest one is\n{min(failed, key=len, default='')}")
    return f"{results.count(0)} of {len(texts)} accepted"

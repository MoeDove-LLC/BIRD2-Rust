"""Damaged configurations: the original and we refuse them or not together, and nothing
crashes. The seed is in BIRD_SEED, their number in BIRD_PROGRAMS."""

import glob
import os
import random
import re
from concurrent.futures import ThreadPoolExecutor

from netlab import check
from scenarios import rounds

CASES = os.path.join(os.path.dirname(__file__), "../../../crates/bird/tests/config/*.txt")
TOKEN = re.compile(r'"[^"\n]*"|/\*.*?\*/|#[^\n]*|[\w.:]+|\s+|\.\.|&&|\|\||[<>!=]=|!~|->|\+\+|\[=|=\]|.', re.S)
CHARACTERS = ["\r", "\n", "\0", "\xff", "é", "\t", " ", '"', "'", ";", "{", "}", "#", "/*", "*/", "\\", "%", "@", ":", ".", "0"]


def recorded_cases():
    """Start from common, self-contained inputs. config.rs checks intentional differences."""
    cases = []
    for name in sorted(glob.glob(CASES)):
        with open(name) as f:
            for case in re.split(r"^== ", f.read(), flags=re.M)[1:]:
                text = case.partition("\n")[2]
                # Positions of warnings end by a colon.
                if not re.search(r"^-- |^(?:<<|>>) \S+:\d+:\d+ ", text, re.M):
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


def programs(default):
    count = rounds("BIRD_PROGRAMS", default)
    return count, random.Random(int(os.environ.get("BIRD_SEED", 1)))


def test_damaged(lab, a, b):
    count, rnd = programs(3000)
    cases = recorded_cases()
    check(cases, "no configuration fixtures")
    words = [t for c in cases for t in TOKEN.findall(c) if t.strip()]
    parsers = {impl: lab.config_parser(impl) for impl in (a, b)}

    def compare(text):
        new, message = parsers["new"](text)
        if parsers["ref"](text)[0]:
            return False
        if new:
            return f"accepted by the original, but here: {message}\n{text}"
        return True

    texts = (damaged(rnd, rnd.choice(cases), words) for _ in range(count))
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(compare, texts))
    failed = [r for r in results if isinstance(r, str)]
    check(not failed, f"{len(failed)} of {count} differ, the shortest one is\n{min(failed, key=len, default='')}")
    accepted = results.count(True)
    check(accepted, "the original accepted no inputs")
    return f"{accepted} of {count} accepted by the original"


test_damaged.differential = True

#!/usr/bin/env python3
"""Print an RE2 regex for strings over a character set that do NOT end in any given suffix.

RE2 has no lookahead, so the heuristic and libsodium packs build "not ending in free/init/size..."
into the pattern with this generator.

Usage (no host install, run in a container):
  docker run --rm -v "$PWD":/src -w /src python:3-alpine python3 scripts/gen-suffix-complement.py 'a-z0-9_' _free _init _size
"""
import sys


def esc(c):
    return "\\" + c if c in "-]\\^" else c


def expand(alpha):
    out, i = [], 0
    while i < len(alpha):
        if i + 2 < len(alpha) and alpha[i + 1] == "-":
            out += [chr(x) for x in range(ord(alpha[i]), ord(alpha[i + 2]) + 1)]
            i += 3
        else:
            out.append(alpha[i])
            i += 1
    return out


def compact(chars):
    out, i = [], 0
    while i < len(chars):
        j = i
        while j + 1 < len(chars) and ord(chars[j + 1]) == ord(chars[j]) + 1:
            j += 1
        if j - i >= 2:
            out.append(esc(chars[i]) + "-" + esc(chars[j]))
        else:
            out.append("".join(esc(c) for c in chars[i:j + 1]))
        i = j + 1
    return "".join(out)


def build(suffixes, alpha):
    chars = expand(alpha)
    trie = {}
    for s in suffixes:
        n = trie
        for c in reversed(s):
            n = n.setdefault(c, {})
        n["$"] = True

    def F(node):
        kids = [c for c in node if c != "$"]
        rest = [c for c in chars if c not in kids]
        alts = ["", "[" + alpha + "]*[" + compact(rest) + "]"]
        for c in kids:
            if "$" not in node[c]:
                alts.append("(?:" + F(node[c]) + ")" + esc(c))
        return "(?:" + "|".join(alts) + ")"

    return F(trie)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    print(build(sys.argv[2:], sys.argv[1]))

#!/usr/bin/env python3
"""Print an RE2 fragment for text that does NOT start with any given word (the prefix twin of
gen-suffix-complement.py). RE2 has no lookahead, so packs encode "not a type-only line" or
"not a lifecycle-first identifier" into the pattern itself.

The fragment matches the text between the start (after the caller's own leading whitespace, if any)
and the point where the caller's consumer pattern begins. It matches exactly the strings that do not
start with a word W followed by a separator character (or equal W when the consumer follows at once).

Usage (no host install, run in a container):
  docker run --rm -v "$PWD":/src -w /src python:3-alpine python3 scripts/gen-prefix-guard.py \
      --universe 'a-z0-9_' --root 'a-z' --sep '_' free init destroy
  # lines that do not start with type/interface (the consumer then reaches a literal later on the line):
  ... python3 scripts/gen-prefix-guard.py --universe '^\\n' --root '^\\n \\t' --sep '^A-Za-z0-9_' 'type' 'interface'

Options: --nonempty        the text must have at least one character
         --universe CLASS  characters allowed in the text ('a-z0-9_', or '^\\n' for any char but a newline)
         --root CLASS      characters allowed as its first character (default: --universe)
         --sep CLASS       characters that, right after a full word, make the text forbidden
Words may be written word@CLASS to give one word its own separator class.
A word that is a prefix of another word is an error (exit 1).
--sep '' means the word alone is forbidden (exact-word exclusion).
Words may contain spaces and literal characters; a word is matched case-sensitively.
"""
import sys


def parse(body):
    """CLASS body -> (negated, frozenset of chars). Supports ranges and \\n \\t escapes."""
    neg = body.startswith("^")
    if neg:
        body = body[1:]
    chars, i = set(), 0
    toks = []
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            toks.append({"n": "\n", "t": "\t"}.get(body[i + 1], body[i + 1]))
            i += 2
        else:
            toks.append(body[i])
            i += 1
    j = 0
    while j < len(toks):
        if j + 2 < len(toks) and toks[j + 1] == "-":
            chars |= {chr(c) for c in range(ord(toks[j]), ord(toks[j + 2]) + 1)}
            j += 3
        else:
            chars.add(toks[j])
            j += 1
    return neg, frozenset(chars)


def minus(a, excl):
    """Class a minus a plain set of chars."""
    neg, s = a
    return (True, s | excl) if neg else (False, s - excl)


def intersect(a, b):
    (na, sa), (nb, sb) = a, b
    if na and nb:
        return True, sa | sb
    if na:
        return False, sb - sa
    if nb:
        return False, sa - sb
    return False, sa & sb


def complement(a):
    return not a[0], a[1]


def esc(c):
    if c == "\n":
        return "\\n"
    if c == "\t":
        return "\\t"
    return "\\" + c if c in "-]\\^[" else c


def emit(cls):
    neg, s = cls
    if not s and neg:
        return "."
    chars = sorted(s)
    out, i = [], 0
    while i < len(chars):
        j = i
        while j + 1 < len(chars) and ord(chars[j + 1]) == ord(chars[j]) + 1:
            j += 1
        out.append(esc(chars[i]) + "-" + esc(chars[j]) if j - i >= 2 else "".join(esc(c) for c in chars[i:j + 1]))
        i = j + 1
    return "[" + ("^" if neg else "") + "".join(out) + "]"


def lit(c):
    return "\\" + c if c in "\\.+*?()|[]{}^$" else ("\\t" if c == "\t" else c)


def build(words, universe, root, sep, nonempty=False):
    """words may be 'word@CLASS': CLASS overrides --sep for that word."""
    trie = {}
    seps = {}
    for w in words:
        w, at, own = w.partition("@")
        if at:
            seps[w] = parse(own)
        n = trie
        for c in w:
            n = n.setdefault(c, {})
        n["$"] = True
    # a word that is a prefix of another makes the guard ambiguous: refuse it
    def check(n, path):
        kids = [c for c in n if c != "$"]
        if "$" in n and kids:
            sys.exit("gen-prefix-guard: %r is a prefix of another word" % path)
        for c in kids:
            check(n[c], path + c)
    check(trie, "")
    run = emit(universe) + "*?"

    def node(n, first, path=""):
        cls = root if first else universe
        if "$" in n:
            return "(?:" + emit(intersect(cls, complement(seps.get(path, sep)))) + run + ")"
        kids = sorted(c for c in n if c != "$")  # sorted: output does not depend on argument order
        alts = [] if first and nonempty else [""]
        alts.append(emit(minus(cls, frozenset(kids))) + run)
        for c in kids:
            alts.append(lit(c) + node(n[c], False, path + c))
        return "(?:" + "|".join(alts) + ")"

    return node(trie, True)


if __name__ == "__main__":
    args, words, opts = sys.argv[1:], [], {}
    i = 0
    while i < len(args):
        if args[i] == "--nonempty":
            opts["nonempty"] = True
            i += 1
        elif args[i] in ("--universe", "--root", "--sep") and i + 1 < len(args):
            opts[args[i][2:]] = args[i + 1]
            i += 2
        else:
            words.append(args[i])
            i += 1
    if not words or "universe" not in opts or "sep" not in opts:
        sys.exit(__doc__)
    uni = parse(opts["universe"])
    print(build(words, uni, parse(opts.get("root", opts["universe"])), parse(opts["sep"]), "nonempty" in opts))

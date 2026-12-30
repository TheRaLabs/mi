"""Where many texts are in a long one, in time that grows with its length and theirs, never with the
one times the other.

Whoever wrote the long text may have chosen it, and many of the others too (a cookie, a page of
tokens), to make this slow: thousands that begin alike, or one letter at every length and place.
"""

from __future__ import annotations

import secrets
from bisect import bisect_right, insort
from collections.abc import Callable, Iterable, Iterator
from itertools import accumulate

SHORTEST = 4  # the shortest text an Index takes: it finds each by its first letters
_HEAD = 16  # and longer ones by more of them: many tokens of one site begin alike
LONG_FORM = 256  # texts this long are few, so whether one was cut off is asked of each by itself
_CHUNK = 4096  # places between two looks at the clock

# A piece of a text as one number that costs the same at any length (Karp and Rabin). The base is
# chosen when mi starts, so nobody can write two pieces that share a number.
_MOD = (1 << 61) - 1
_BASE = secrets.randbelow(_MOD - (1 << 32)) + (1 << 32)


def _sums(text: str) -> list[int]:
    """For each place, the number of all that comes before it."""
    return list(accumulate(map(ord, text), lambda so_far, letter: (so_far * _BASE + letter) % _MOD, initial=0))  # fmt: skip


class Index:
    """Texts to look for, by how they begin and how long they are."""

    def __init__(self):
        self._starts: set[str] = set()
        self._by_head: dict[str, dict[int, set[str]]] = {}
        self._sizes: dict[str, list[int]] = {}  # the lengths of each of those, in order
        self._ladders: dict[tuple[str, bool], _Ladder] = {}  # until a text with that head is added
        self._in_order: list[str] | None = None  # those shorter than LONG_FORM
        self._long: list[str] = []

    def add(self, form: str) -> None:
        """Once each. Also to say that what `wanted` answers for it is now another."""
        self._starts.add(form[:SHORTEST])
        head, size = _head(form), len(form)
        if size not in self._by_head.setdefault(head, {}):
            insort(self._sizes.setdefault(head, []), size)
        forms = self._by_head[head].setdefault(size, set())
        if form not in forms:
            forms.add(form)
            self._in_order = None
            if size >= LONG_FORM:
                self._long.append(form)
        for which in (True, False):
            self._ladders.pop((head, which), None)

    def look(
        self, text: str, wanted: Callable[[str], bool] | None, tick: Callable[[], None]
    ) -> list[tuple[int, str]]:
        """Each place where one of them is, in order, and the longest one there. `wanted`: only
        those. `tick` is called as this goes on, and may raise."""
        heads = self._by_head
        if len(heads) < 128 and len(text) > 512:  # few of them, and most texts have none
            heads = {head: forms for head, forms in heads.items() if head in text}
            if not heads:
                return []
        starts, n = self._starts, SHORTEST
        at: dict[str, list[int]] = {}
        for i in [i for i in range(len(text) - n + 1) if text[i : i + n] in starts]:
            for head in (text[i : i + n], text[i : i + _HEAD]):
                if head in heads:
                    at.setdefault(head, []).append(i)
        longest: dict[int, str] = {}  # a place has one head, or a short one and a long one
        sums = None
        # letters that may be compared one by one, for all heads together
        cheap = 300 * len(text) + 10_000
        for head, places in at.items():
            sizes = self._sizes[head]
            sizes = sizes[: bisect_right(sizes, len(text) - places[0])]
            # to compare each place with each length: about so many. If that is much, by halves
            cost = len(places) * (100 * len(sizes) + sum(sizes))
            tick()
            if cost <= cheap:
                cheap -= cost
                forms = heads[head]
                for i in places:
                    for size in reversed(sizes):
                        piece = text[i : i + size]
                        if piece in forms[size] and (wanted is None or wanted(piece)):
                            longest[i] = max(piece, longest.get(i, ""), key=len)
                            break
                continue
            sums = sums or _sums(text)
            ladder = self._ladder(head, wanted, tick)
            for i in ticking(places, tick):
                if form := ladder.climb(sums, i):
                    longest[i] = max(form, longest.get(i, ""), key=len)
        return sorted(longest.items())

    def _ladder(self, head: str, wanted, tick: Callable[[], None]) -> _Ladder:
        key = head, wanted is None
        if key not in self._ladders:
            forms = [form for some in self._by_head[head].values() for form in some]
            self._ladders[key] = _Ladder([f for f in forms if wanted is None or wanted(f)], tick)
        return self._ladders[key]

    def begun(self, text: str, tick: Callable[[], None]) -> int:
        """How many of the first letters of one of them, but never all, `text` ends in: the most."""
        if self._in_order is None:
            self._in_order = sorted(f for some in self._by_head.values() for size, forms in some.items()
                                    if size < LONG_FORM for f in forms)  # fmt: skip
        forms, most = self._in_order, 0
        for form in self._long:
            tick()
            most = max(most, begun(text, form))
        end = text[-LONG_FORM:]
        for i in range(max(0, len(end) - max(most, _HEAD - 1))):  # longer than that, longest first
            if end[i : i + _HEAD] in self._by_head and _goes_on(forms, end[i:]):
                return len(end) - i
        for size in range(min(_HEAD - 1, len(end)), most, -1):
            if _goes_on(forms, end[-size:]):
                return size
        return most


def ticking(items: Iterable, tick: Callable[[], None]) -> Iterator:
    """The same, with a look at the clock now and then."""
    for n, item in enumerate(items):
        if n % _CHUNK == 0:
            tick()
        yield item


def _head(form: str) -> str:
    return form[:_HEAD] if len(form) >= _HEAD else form[:SHORTEST]


def _goes_on(in_order: list[str], start: str) -> bool:
    """Whether one of them begins with `start` and has more: those come right after it."""
    after = bisect_right(in_order, start)
    return after < len(in_order) and in_order[after].startswith(start)


class _Ladder:
    """The longest of some texts that a place of another begins with, in as many steps as it takes to
    find a length among theirs by halves (Waldvogel's search on prefix lengths). A step looks up the
    piece of one length: if a text begins with it, go on with the longer lengths, else the shorter."""

    def __init__(self, forms: list[str], tick: Callable[[], None]):
        self._sizes = sorted({len(form) for form in forms})
        self._powers = [pow(_BASE, size, _MOD) for size in self._sizes]
        # for each length, the pieces that a text begins with -> the longest text that is in that one
        self._rungs: list[dict[int, str]] = [{} for _ in self._sizes]
        inside: list[int] = []  # the lengths of those that the present one begins with, in order
        begins: list[str] = []  # and they
        before = ""
        for form in sorted(forms):  # each comes after all that it begins with
            tick()
            while inside and form[: inside[-1]] != before[: inside[-1]]:
                inside.pop()
                begins.pop()
            inside.append(len(form))
            begins.append(form)
            before, sums = form, _sums(form)
            low, high = 0, len(self._sizes)
            while low < high:
                step = (low + high) // 2
                size = self._sizes[step]
                if size > len(form):
                    high = step
                    continue
                there = bisect_right(inside, size)
                self._rungs[step][sums[size]] = begins[there - 1] if there else ""
                if size == len(form):
                    break
                low = step + 1

    def climb(self, sums: list[int], place: int) -> str:
        """The longest that is at `place` of the text with these sums, or ""."""
        found, low, high = "", 0, len(self._sizes)
        room, here = len(sums) - 1 - place, sums[place]
        while low < high:
            step = (low + high) // 2
            size = self._sizes[step]
            if size > room:
                high = step
                continue
            inside = self._rungs[step].get((sums[place + size] - here * self._powers[step]) % _MOD)
            if inside is None:
                high = step
            else:
                found, low = inside or found, step + 1
        return found


def borders(text: str) -> list[int]:
    """For each start of `text`, the longest piece, but not all of it, that it both begins and ends
    with (Knuth, Morris and Pratt)."""
    out, size = [0], 0
    for letter in text[1:]:
        while size and letter != text[size]:
            size = out[size - 1]
        size += letter == text[size]
        out.append(size)
    return out


def begun(text: str, form: str) -> int:
    """How many of the first letters of `form`, but never all, `text` ends in."""
    most = min(len(form) - 1, len(text))
    if most <= 0:
        return 0
    end, size = text[-most:], most
    mark = end[-8:]
    for _ in range(16):  # mostly there is no place, or one, that it can have been cut at
        if (at := form.rfind(mark, 0, size)) < 0:
            break
        if end.endswith(form[: at + len(mark)]):
            return at + len(mark)
        size = at + len(mark) - 1
    else:  # repeated letters: each is one, so read it once and keep count
        steps, size = borders(form), 0
        for letter in end:
            while size and letter != form[size]:
                size = steps[size - 1]
            size += letter == form[size]
        return size
    return next((n for n in range(min(most, 7), 0, -1) if end.endswith(form[:n])), 0)


def joined(spans: Iterable[tuple[int, int]], touching: bool) -> list[tuple[int, int]]:
    """The spans in order, those that overlap as one, and with `touching` those that meet too."""
    out: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if out and start < out[-1][1] + touching:
            out[-1] = out[-1][0], max(end, out[-1][1])
        else:
            out.append((start, end))
    return out

"""Where many texts are in a long one, in time that grows with its length and not with what is in it.

Whoever wrote the long text may have chosen it, and some of the others (a cookie's value, a token),
to make this slow: a page of one letter, repeated, has a value of that letter at every place.
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Iterable, Iterator

SHORTEST = 4  # the shortest text an Index takes: it finds each by its first letters
_HEAD = 16  # and longer ones by more of them: many tokens of one site begin alike
LONG_FORM = 256  # texts this long are compared at a few places only, and searched for from then on


class Index:
    """Texts to look for, by how they begin and how long they are."""

    def __init__(self):
        self._starts: set[str] = set()
        self._by_head: dict[str, dict[int, set[str]]] = {}

    def add(self, form: str) -> None:
        self._starts.add(form[:SHORTEST])
        head = form[:_HEAD] if len(form) >= _HEAD else form[:SHORTEST]
        self._by_head.setdefault(head, {}).setdefault(len(form), set()).add(form)

    def look(
        self, text: str, wanted: Callable[[str], bool], tick: Callable[[], None]
    ) -> tuple[list[tuple[int, str]], list[Often]]:
        """Each place one of them is at, as (start, form), and apart from those the ones that are at
        very many. `tick` is called as this goes on, and may raise."""
        heads = self._by_head
        if len(heads) < 128 and len(text) > 512:  # few of them, and most texts have none
            heads = {head: forms for head, forms in heads.items() if head in text}
            if not heads:
                return [], []
        starts, n = self._starts, SHORTEST
        at: dict[str, list[int]] = {}
        for i in [i for i in range(len(text) - n + 1) if text[i : i + n] in starts]:
            for head in (text[i : i + n], text[i : i + _HEAD]):
                if head in heads:
                    at.setdefault(head, []).append(i)
        found: list[tuple[int, str]] = []
        often: list[Often] = []
        for head, places in at.items():
            for size, forms in heads[head].items():
                tick()
                most = 256 + len(text) // 64 if size < LONG_FORM else 16
                if len(places) > most and len(forms) < 1000:
                    often += [Often(text, form) for form in forms if wanted(form)]
                    continue
                # not one by one: a page can have thousands of tokens with one beginning
                pieces = ((i, text[i : i + size]) for i in places)
                found += [(i, piece) for i, piece in pieces if piece in forms and wanted(piece)]
        return found, often


class Often:
    """Where a form comes next that may be at very many places. On repeated letters it is at each
    one, and to search from each would take its whole length every time. But there it comes back by
    the same step, so those places are counted: `_first` to `_last`, by `_step`."""

    def __init__(self, text: str, form: str):
        self.form, self._text = form, text
        self._first = self._last = self._end = -1

    @functools.cached_property
    def _step(self) -> int:
        """The shortest step at which it can overlap itself. Its length, if it can't."""
        return len(self.form) - borders(self.form)[-1]

    def _search(self, start: int) -> bool:
        text, first = self._text, self._text.find(self.form, start)
        if first < 0:
            return False
        end, step, size = first + len(self.form), self._step, 64
        while size:  # how far the text goes on in this step
            if end + size <= len(text) and text[end : end + size] == text[end - step : end - step + size]:  # fmt: skip
                end, size = end + size, size * 2
            else:
                size //= 2
        self._first, self._end = first, end
        self._last = end - len(self.form) - (end - len(self.form) - first) % step
        return True

    def after(self, place: int) -> int | None:
        """The first place at `place` or later, None if there is none. Ask in rising order."""
        if self._last < place and not self._search(max(place, self._end - len(self.form) + 1)):
            return None
        return max(self._first, place + (self._first - place) % self._step)

    def spans(self) -> Iterator[tuple[int, int]]:
        """All of it that the form covers. Where it overlaps itself, that is one span."""
        size, place = len(self.form), 0
        while (place := self.after(place)) is not None:
            if self._step < size:
                yield place, self._last + size
                place = self._last + 1
            else:
                yield place, place + size
                place += size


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

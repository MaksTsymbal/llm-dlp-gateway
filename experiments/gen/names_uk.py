"""Відмінювання українських імен і прізвищ (спрощені правила) та транслітерація (постанова КМУ № 55 від 2010 р.)."""

from __future__ import annotations

import re

VOWELS = "аеєиіїоуюяь"


def _decline_first(name: str, case: str, female: bool) -> str:
    if case == "nom":
        return name
    low = name.lower()
    if female:
        if low.endswith("я"):
            if low.endswith("ія"):
                return name[:-1] + {"gen": "ї", "dat": "ї", "ins": "єю"}[case]
            return name[:-1] + {"gen": "і", "dat": "і", "ins": "ею"}[case]
        if low.endswith("а"):
            stem = name[:-1]
            soft = stem[-1:].lower() in "гкх"
            gen = "и" if not stem[-1:].lower() in "жчшщ" else "і"
            dat = "і"
            if soft:  # Ольга -> Ользі, Солоха -> Солосі (спрощено: лише г->з)
                dat_stem = stem[:-1] + {"г": "з", "к": "ц", "х": "с"}[stem[-1].lower()]
                return {"gen": stem + gen, "dat": dat_stem + dat, "ins": stem + "ою"}[case]
            return {"gen": stem + gen, "dat": stem + dat, "ins": stem + "ою"}[case]
        return name
    if low.endswith("й"):
        stem = name[:-1]
        return {"gen": stem + "я", "dat": stem + "ю", "ins": stem + "єм"}[case]
    if low.endswith("о"):
        stem = name[:-1]
        return {"gen": stem + "а", "dat": stem + "ові", "ins": stem + "ом"}[case]
    if low.endswith("а"):  # Микита, Сава
        stem = name[:-1]
        return {"gen": stem + "и", "dat": stem + "і", "ins": stem + "ою"}[case]
    if low.endswith("ь"):  # Ігор? (Ігор -> Ігоря) – особливий; Василь -> Василя
        stem = name[:-1]
        return {"gen": stem + "я", "dat": stem + "ю", "ins": stem + "ем"}[case]
    if low == "ігор":
        return {"gen": "Ігоря", "dat": "Ігорю", "ins": "Ігорем"}[case]
    if low.endswith("ій"):
        stem = name[:-2]
        return {"gen": stem + "ія", "dat": stem + "ію", "ins": stem + "ієм"}[case]
    return {"gen": name + "а", "dat": name + "у", "ins": name + "ом"}[case]


def _decline_last(name: str, case: str, female: bool) -> str:
    if case == "nom":
        return name
    low = name.lower()
    if low.endswith(("ський", "цький", "зький")):
        stem = name[:-2]
        return {"gen": stem + "ого", "dat": stem + "ому", "ins": stem + "им"}[case]
    if low.endswith(("ська", "цька", "зька")):
        stem = name[:-1]
        return {"gen": stem + "ої", "dat": stem + "ій", "ins": stem + "ою"}[case]
    if low.endswith(("ова", "єва", "ева", "іна", "їна")) and female:
        stem = name[:-1]
        return {"gen": stem + "ої", "dat": stem + "ій", "ins": stem + "ою"}[case]
    if female:
        if low.endswith("а") and not low.endswith("ова"):
            stem = name[:-1]
            return {"gen": stem + "и", "dat": stem + "і", "ins": stem + "ою"}[case]
        return name  # жіночі прізвища на -енко, -ук, приголосний не відмінюються
    if low.endswith("ко"):
        stem = name[:-1]
        return {"gen": stem + "а", "dat": stem + "у", "ins": stem + "ом"}[case]
    if low.endswith("ий"):
        stem = name[:-2]
        return {"gen": stem + "ого", "dat": stem + "ому", "ins": stem + "им"}[case]
    if low.endswith("ій"):
        stem = name[:-2]
        return {"gen": stem + "ія", "dat": stem + "ію", "ins": stem + "ієм"}[case]
    if low.endswith("а"):
        stem = name[:-1]
        return {"gen": stem + "и", "dat": stem + "і", "ins": stem + "ою"}[case]
    if low.endswith("о"):
        stem = name[:-1]
        return {"gen": stem + "а", "dat": stem + "у", "ins": stem + "ом"}[case]
    if low.endswith("ь"):
        stem = name[:-1]
        return {"gen": stem + "я", "dat": stem + "ю", "ins": stem + "ем"}[case]
    if low[-1:] not in VOWELS:
        return {"gen": name + "а", "dat": name + "у", "ins": name + "ом"}[case]
    return name


def decline(first: str, last: str, case: str, female: bool) -> tuple[str, str]:
    return _decline_first(first, case, female), _decline_last(last, case, female)


_TR = {
    "а": "a", "б": "b", "в": "v", "г": "h", "ґ": "g", "д": "d", "е": "e", "є": "ie", "ж": "zh", "з": "z",
    "и": "y", "і": "i", "ї": "i", "й": "i", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p",
    "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh",
    "щ": "shch", "ь": "", "ю": "iu", "я": "ia", "'": "", "’": "",
}
_TR_START = {"є": "ye", "ї": "yi", "й": "y", "ю": "yu", "я": "ya"}


def translit(text: str) -> str:
    out = []
    for word in re.split(r"(\W+)", text):
        res = []
        for i, ch in enumerate(word):
            low = ch.lower()
            if low == "г" and i > 0 and word[i - 1].lower() == "з":
                t = "gh"
            elif i == 0 and low in _TR_START:
                t = _TR_START[low]
            else:
                t = _TR.get(low, ch)
            res.append(t.capitalize() if ch.isupper() and t else t)
        out.append("".join(res))
    return "".join(out)


# Латинські символи, візуально подібні до кириличних (і навпаки)
CYR2LAT = str.maketrans("АВСЕНІКМОРТХаеіорсух", "ABCEHIKMOPTXaeiopcyx")
LAT2CYR = str.maketrans("ABCEHIKMOPTXaeiopcyx", "АВСЕНІКМОРТХаеіорсух")

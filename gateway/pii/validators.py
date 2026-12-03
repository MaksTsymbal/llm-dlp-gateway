"""Перевірка контрольних сум українських ідентифікаторів і платіжних реквізитів."""

from __future__ import annotations

import re
from datetime import date, timedelta

_NON_DIGITS = re.compile(r"\D")
_NON_ALNUM = re.compile(r"[^0-9A-Za-z]")
# кириличні літери, візуально подібні до латинських (обфускація IBAN, серій документів)
HOMOGLYPHS = str.maketrans("АВСЕНІКМОРТХаеіорсух", "ABCEHIKMOPTXaeiopcyx")

RNOKPP_WEIGHTS = (-1, 5, 7, 9, 4, 6, 10, 5, 7)


def digits(value: str) -> str:
    return _NON_DIGITS.sub("", value)


def rnokpp_is_valid(value: str) -> bool:
    """РНОКПП: 10 цифр, контрольна цифра = (Σ d_i·w_i mod 11) mod 10."""
    d = digits(value)
    if len(d) != 10 or len(set(d)) == 1:
        return False
    total = sum(int(d[i]) * RNOKPP_WEIGHTS[i] for i in range(9))
    return (total % 11) % 10 == int(d[9])


def rnokpp_birth_date(value: str) -> date | None:
    """Перші 5 цифр РНОКПП – кількість днів від 31.12.1899."""
    d = digits(value)
    if len(d) != 10:
        return None
    try:
        return date(1899, 12, 31) + timedelta(days=int(d[:5]))
    except OverflowError:
        return None


def edrpou_is_valid(value: str) -> bool:
    """Код ЄДРПОУ: 8 цифр, контрольна сума з двома наборами ваг."""
    d = digits(value)
    if len(d) != 8 or len(set(d)) == 1:
        return False
    code = int(d)
    if code < 30_000_000 or code > 60_000_000:
        weights = [1, 2, 3, 4, 5, 6, 7]
    else:
        weights = [7, 1, 2, 3, 4, 5, 6]
    check = sum(int(d[i]) * weights[i] for i in range(7)) % 11
    if check == 10:
        weights = [w + 2 for w in weights]
        check = sum(int(d[i]) * weights[i] for i in range(7)) % 11
        if check == 10:
            check = 0
    return check == int(d[7])


IBAN_LENGTHS = {"UA": 29, "PL": 28, "DE": 22, "GB": 22, "FR": 27, "LT": 20, "LV": 21, "EE": 20, "CZ": 24, "SK": 24}


def iban_is_valid(value: str) -> bool:
    """IBAN: перевірка довжини для країни та контрольного числа mod 97."""
    iban = _NON_ALNUM.sub("", value.translate(HOMOGLYPHS)).upper()
    if len(iban) < 15 or len(iban) > 34 or not iban[:2].isalpha() or not iban[2:4].isdigit():
        return False
    expected = IBAN_LENGTHS.get(iban[:2])
    if expected and len(iban) != expected:
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1


def luhn_is_valid(value: str) -> bool:
    d = digits(value)
    if not 13 <= len(d) <= 19 or len(set(d)) == 1:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def ua_phone_is_valid(value: str) -> bool:
    d = digits(value)
    if d.startswith("380"):
        d = d[2:]
    elif d.startswith("80") and len(d) == 11:
        d = d[1:]
    if len(d) != 10 or not d.startswith("0"):
        return False
    # 0 800 ... – безкоштовні номери гарячих ліній, персональними даними не є
    return not d.startswith("0800")


# ---- генерація коректних значень (для тестів і синтетичних наборів даних) ----

def make_rnokpp(prefix9: str) -> str:
    assert len(prefix9) == 9 and prefix9.isdigit()
    total = sum(int(prefix9[i]) * RNOKPP_WEIGHTS[i] for i in range(9))
    return prefix9 + str((total % 11) % 10)


def make_luhn(prefix: str, length: int = 16) -> str:
    body = prefix
    while len(body) < length - 1:
        body += "0"
    for check in range(10):
        if luhn_is_valid(body + str(check)):
            return body + str(check)
    raise ValueError("cannot build Luhn number")


def make_iban(country: str, bban: str) -> str:
    numeric = "".join(str(int(ch, 36)) for ch in bban + country + "00")
    check = 98 - int(numeric) % 97
    return f"{country}{check:02d}{bban}"


def make_ua_iban(mfo: str, account: str) -> str:
    assert len(mfo) == 6 and len(account) == 19
    return make_iban("UA", mfo + account)


def make_edrpou(prefix7: str) -> str:
    for c in range(10):
        if edrpou_is_valid(prefix7 + str(c)):
            return prefix7 + str(c)
    raise ValueError("cannot build EDRPOU")

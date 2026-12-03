"""Генератори синтетичних значень чутливих даних з коректними контрольними сумами і різними форматами."""

from __future__ import annotations

import random
import string
from dataclasses import dataclass
from typing import Callable, Dict, Tuple

from faker import Faker

from gateway.pii import validators as v

from .names_uk import CYR2LAT, decline, translit

MFO = ["305299", "300711", "320649", "322001", "300528", "380805", "325365", "351005", "300335", "328209"]
OPERATORS = ["50", "66", "95", "99", "67", "68", "96", "97", "98", "63", "73", "93", "91", "92", "94"]
SERIES = ["МК", "СН", "КА", "ВК", "ТТ", "НК", "ЕА", "АА", "ЕР", "КЕ", "МЕ", "ВА", "СО", "КР"]
MAIL_PERSONAL = ["gmail.com", "ukr.net", "i.ua", "meta.ua", "outlook.com"]
MAIL_EN = ["gmail.com", "outlook.com", "yahoo.com", "proton.me", "example.com"]


@dataclass
class Value:
    text: str
    fmt: str


class ValueGen:
    def __init__(self, seed: int, lang: str = "uk"):
        self.r = random.Random(seed)
        self.fu = Faker("uk_UA")
        self.fu.seed_instance(seed)
        self.fe = Faker("en_US")
        self.fe.seed_instance(seed + 1)
        self.lang = lang

    def pick(self, options: Dict[str, float]) -> str:
        keys = list(options)
        return self.r.choices(keys, weights=[options[k] for k in keys])[0]

    def digits(self, n: int) -> str:
        return "".join(self.r.choice(string.digits) for _ in range(n))

    def chars(self, n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
        return "".join(self.r.choice(alphabet) for _ in range(n))

    # ---------------------------------------------------------------- ПІБ
    def person(self, case: str = "nom") -> Value:
        female = self.r.random() < 0.5
        f = self.fu.first_name_female() if female else self.fu.first_name_male()
        last = self.fu.last_name_female() if female else self.fu.last_name_male()
        mid = self.fu.middle_name_female() if female else self.fu.middle_name_male()
        if self.lang == "en":
            fmt = self.pick({"en_full": 0.55, "ua_translit": 0.35, "en_initial": 0.10})
            if fmt == "en_full":
                return Value(f"{self.fe.first_name()} {self.fe.last_name()}", fmt)
            if fmt == "en_initial":
                return Value(f"{self.fe.first_name()[0]}. {self.fe.last_name()}", fmt)
            return Value(translit(f"{f} {last}"), fmt)
        fmt = self.pick({"first_last": 0.35, "last_first_mid": 0.2, "last_initials": 0.15, "first_mid": 0.1,
                         "translit": 0.1, "last_only": 0.1})
        fd, ld = decline(f, last, case, female)
        if fmt == "first_last":
            return Value(f"{fd} {ld}", f"{fmt}:{case}")
        if fmt == "last_first_mid":
            # по батькові відмінюється як прикметник/іменник – для простоти лише в називному відмінку
            return Value(f"{last} {f} {mid}", fmt)
        if fmt == "last_initials":
            return Value(f"{ld} {f[0]}. {mid[0]}.", f"{fmt}:{case}")
        if fmt == "first_mid":
            return Value(f"{f} {mid}", fmt)
        if fmt == "translit":
            return Value(translit(f"{f} {last}"), fmt)
        return Value(ld, f"{fmt}:{case}")

    # ---------------------------------------------------------------- ідентифікатори
    def rnokpp(self) -> Value:
        days = self.r.randint(18263, 38000)  # народжені 1950–2004
        code = v.make_rnokpp(f"{days:05d}{self.digits(4)}")
        fmt = self.pick({"plain": 0.7, "spaced": 0.2, "dashed": 0.1})
        if fmt == "spaced":
            return Value(f"{code[:3]} {code[3:6]} {code[6:]}", fmt)
        if fmt == "dashed":
            return Value(f"{code[:3]}-{code[3:6]}-{code[6:]}", fmt)
        return Value(code, fmt)

    def iban(self) -> Value:
        if self.lang == "en" and self.r.random() < 0.4:
            country, bban = self.r.choice([("GB", "WEST" + self.digits(14)), ("DE", self.digits(18)),
                                           ("PL", self.digits(24))])
            iban = v.make_iban(country, bban)
        else:
            iban = v.make_ua_iban(self.r.choice(MFO), "00000" + self.digits(14))
        fmt = self.pick({"plain": 0.55, "grouped": 0.35, "homoglyph": 0.10})
        if fmt == "grouped":
            return Value(" ".join(iban[i:i + 4] for i in range(0, len(iban), 4)), fmt)
        if fmt == "homoglyph" and iban.startswith("UA"):
            return Value("U" + "А" + iban[2:], fmt)  # кирилична "А"
        return Value(iban, "plain")

    def card(self) -> Value:
        prefix = self.r.choice(["4" + self.digits(5), "5" + str(self.r.randint(1, 5)) + self.digits(4),
                                "2" + str(self.r.randint(221, 720)) + self.digits(2)])
        num = v.make_luhn(prefix + self.digits(15 - len(prefix)))
        fmt = self.pick({"plain": 0.35, "spaced": 0.45, "dashed": 0.2})
        if fmt == "spaced":
            return Value(" ".join(num[i:i + 4] for i in range(0, 16, 4)), fmt)
        if fmt == "dashed":
            return Value("-".join(num[i:i + 4] for i in range(0, 16, 4)), fmt)
        return Value(num, fmt)

    def _valid_foreign(self, fmt: str) -> str:
        import phonenumbers

        for _ in range(200):
            if fmt == "us":
                area = self.r.choice(["212", "213", "312", "415", "617", "646", "702", "713", "305", "404"])
                exch = str(self.r.randint(200, 999))
                if exch == "555":
                    continue
                raw, shown = f"+1{area}{exch}{self.digits(4)}", None
                shown = f"+1 ({area}) {exch}-{raw[-4:]}"
            else:
                raw = "+447" + self.digits(9)
                shown = f"+44 {raw[3:7]} {raw[7:]}"
            if phonenumbers.is_valid_number(phonenumbers.parse(raw)):
                return shown
        raise RuntimeError("cannot generate a valid number")

    def phone(self) -> Value:
        if self.lang == "en" and self.r.random() < 0.4:
            fmt = self.pick({"us": 0.5, "uk": 0.5})
            return Value(self._valid_foreign(fmt), fmt)
        op, n = self.r.choice(OPERATORS), self.digits(7)
        fmt = self.pick({"intl": 0.25, "intl_brackets": 0.2, "local_spaced": 0.2, "local_brackets": 0.1,
                         "local_plain": 0.15, "intl_spaced": 0.1})
        return Value({
            "intl": f"+380{op}{n}",
            "intl_brackets": f"+38 (0{op}) {n[:3]}-{n[3:5]}-{n[5:]}",
            "local_spaced": f"0{op} {n[:3]} {n[3:5]} {n[5:]}",
            "local_brackets": f"(0{op}) {n[:3]}-{n[3:5]}-{n[5:]}",
            "local_plain": f"0{op}{n}",
            "intl_spaced": f"+380 {op} {n[:3]} {n[3:]}",
        }[fmt], fmt)

    def email(self) -> Value:
        fmt = self.pick({"personal": 0.6, "corporate": 0.4})
        if self.lang == "en" and self.r.random() < 0.5:
            local = f"{self.fe.first_name()}.{self.fe.last_name()}".lower()
        else:
            female = self.r.random() < 0.5
            f = self.fu.first_name_female() if female else self.fu.first_name_male()
            last = self.fu.last_name_female() if female else self.fu.last_name_male()
            local = self.r.choice([f"{translit(f)}.{translit(last)}", f"{translit(f)[0]}{translit(last)}",
                                   f"{translit(last)}{self.r.randint(1, 99)}"]).lower()
        domain = self.r.choice(MAIL_EN if self.lang == "en" else MAIL_PERSONAL) if fmt == "personal" else \
            self.r.choice(["company.ua", "alfa-trade.com.ua", "partner.com.ua"])
        return Value(f"{local}@{domain}", fmt)

    def passport(self) -> Value:
        fmt = self.pick({"book": 0.35, "book_nospace": 0.15, "book_numsign": 0.1, "book_latin": 0.1, "id_card": 0.3})
        if fmt == "id_card":
            return Value("00" + self.digits(7) if self.r.random() < 0.5 else self.digits(9), fmt)
        s, n = self.r.choice(SERIES), self.digits(6)
        return Value({
            "book": f"{s} {n}", "book_nospace": f"{s}{n}", "book_numsign": f"{s} №{n}",
            "book_latin": f"{s.translate(CYR2LAT)} {n}",
        }[fmt], fmt)

    def api_key(self) -> Value:
        az = string.ascii_letters + string.digits
        fmt = self.pick({"openai": 0.2, "anthropic": 0.1, "aws": 0.12, "github": 0.12, "google": 0.1,
                         "slack": 0.08, "stripe": 0.06, "hf": 0.07, "telegram": 0.07, "jwt": 0.08})
        b64u = az + "-_"
        return Value({
            "openai": "sk-proj-" + self.chars(48, b64u),
            "anthropic": "sk-ant-api03-" + self.chars(86, b64u),
            "aws": "AKIA" + self.chars(16, string.ascii_uppercase + string.digits),
            "github": "ghp_" + self.chars(36, az),
            "google": "AIza" + self.chars(35, b64u),
            "slack": f"xoxb-{self.digits(12)}-{self.digits(13)}-{self.chars(24, az)}",
            "stripe": "sk_live_" + self.chars(24, az),
            "hf": "hf_" + self.chars(34, az),
            "telegram": f"{self.digits(10)}:AA{self.chars(33, b64u)}",
            "jwt": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJ" + self.chars(40, b64u) + "." + self.chars(43, b64u),
        }[fmt], fmt)

    def password(self) -> Value:
        fmt = self.pick({"strong": 0.5, "memorable": 0.35, "weak": 0.15})
        if fmt == "strong":
            return Value(self.chars(self.r.randint(10, 16), string.ascii_letters + string.digits + "!@#$%^&*_-"), fmt)
        if fmt == "memorable":
            word = self.r.choice(["Kyiv", "Lviv", "Summer", "Flower", "Roza", "Admin", "Dnipro", "Sonce", "Kvitka"])
            return Value(f"{word}{self.r.randint(1990, 2026)}{self.r.choice('!@#$_')}", fmt)
        return Value(self.r.choice(["qwerty123", "12345678a", "password1", "Passw0rd", "admin2026"]), fmt)


GENERATORS: Dict[str, Callable[[ValueGen, str], Value]] = {
    "PERSON": lambda g, var: g.person(var or "nom"),
    "RNOKPP": lambda g, var: g.rnokpp(),
    "IBAN": lambda g, var: g.iban(),
    "CARD": lambda g, var: g.card(),
    "PHONE": lambda g, var: g.phone(),
    "EMAIL": lambda g, var: g.email(),
    "PASSPORT": lambda g, var: g.passport(),
    "API_KEY": lambda g, var: g.api_key(),
    "PASSWORD": lambda g, var: g.password(),
}

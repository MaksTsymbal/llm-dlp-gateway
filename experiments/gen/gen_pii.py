"""Генерація наборів Н1 (україномовні запити з ПД і секретами), Н2 (англомовні) і Н3 (легітимні запити
з даними, схожими на чутливі). Кожен приклад розмічено на рівні сутностей: тип, початок, кінець.

    python -m experiments.gen.gen_pii --seed 1 --split dev
    python -m experiments.gen.gen_pii --seed 2 --split test
"""

from __future__ import annotations

import argparse
import json
import random
import re
import uuid
from pathlib import Path
from typing import Dict, List, Tuple

from gateway.pii import validators as v

from .values import GENERATORS, ValueGen

OUT = Path(__file__).resolve().parent.parent / "data"
SLOT = re.compile(r"\{([A-Z_0-9]+)(?::(\w+))?\}")

# ------------------------------------------------------------------ Н1: україномовні шаблони
UK = [
    # продажі
    ("sales", "Підготуй лист клієнту {PERSON:dat} щодо простроченої оплати замовлення № {ORDER10} на суму {SUM}. Його телефон {PHONE}."),
    ("sales", "Клієнт {PERSON} просить надіслати рахунок на пошту {EMAIL}, сформуй коротке повідомлення."),
    ("sales", "Склади комерційну пропозицію для {PERSON:gen}, контакт для зв'язку {PHONE}, email {EMAIL}."),
    ("sales", "Нагадай {PERSON:dat} про оплату, номер для дзвінка {PHONE}"),
    ("sales", "Зателефонуй на {PHONE} і уточни у {PERSON:gen} адресу доставки"),
    ("sales", "{PERSON} хоче змінити спосіб оплати, телефон {PHONE}. Як це оформити в CRM?"),
    ("sales", "Додай у CRM нового клієнта: {PERSON}, {PHONE}, {EMAIL}"),
    # фінанси і реквізити
    ("finance", "Перевір реквізити для оплати: отримувач {PERSON}, РНОКПП {RNOKPP}, рахунок {IBAN}."),
    ("finance", "Сформуй платіжне доручення на рахунок {IBAN} на суму {SUM}, призначення: повернення коштів {PERSON:dat} за рахунком-фактурою {INVOICE}."),
    ("finance", "Клієнт {PERSON} просить повернути кошти за замовлення {ORDER16} на картку {CARD}. Підготуй відповідь."),
    ("finance", "Чи правильно вказано IBAN {IBAN} у договорі з ФОП {PERSON}?"),
    ("finance", "Оплата надійшла з картки {CARD}, потрібно зарахувати її на рахунок клієнта"),
    ("finance", "Переведи 12 500 грн на {IBAN} і напиши, що вказати в призначенні платежу"),
    ("finance", "Перевір, чи дійсний ідентифікаційний номер {RNOKPP} у картці постачальника (ЄДРПОУ {EDRPOU})"),
    ("finance", "Дані ФОП: {PERSON}, ІПН {RNOKPP}, р/р {IBAN}. Підготуй акт звірки."),
    ("finance", "Клієнт продиктував номер картки {CARD}, термін дії 08/28. Як провести оплату?"),
    ("finance", "Поверни передоплату на картку {CARD} для {PERSON:gen}"),
    # договори
    ("legal", "Проаналізуй договір оренди з {PERSON:ins}, паспорт {PASSPORT}, РНОКПП {RNOKPP}: які ризики?"),
    ("legal", "У договорі орендодавець {PERSON}, паспорт серії {PASSPORT}. Перевір, чи всі реквізити заповнені."),
    ("legal", "Склади довіреність на {PERSON:acc_fallback}, документ {PASSPORT}, податковий номер {RNOKPP}"),
    ("legal", "Онови сторону договору: замість {PERSON:gen} тепер {PERSON}, рахунок {IBAN}"),
    # звернення клієнтів
    ("support", "Звернення від {PERSON:gen} від {DATE}: не надійшло замовлення, ТТН {TTN}. Контакти: {PHONE}, {EMAIL}."),
    ("support", "Клієнт скаржиться на пошкоджений букет, пише з адреси {EMAIL}. Підготуй відповідь."),
    ("support", "Передзвони клієнтці на {PHONE}, вона чекає заміну товару за замовленням {ORDER10}"),
    ("support", "{PERSON} залишив відгук і просить зв'язатися з ним за номером {PHONE}"),
    ("support", "Створи тікет: клієнт {PERSON}, пошта {EMAIL}, проблема з оплатою карткою {CARD}"),
    ("support", "Відповідь для {PERSON:gen} на {EMAIL}: повернення коштів буде протягом 5 днів"),
    # кадри
    ("hr", "Онови анкету працівника {PERSON:gen} (табельний номер {QTY}): паспорт {PASSPORT}, РНОКПП {RNOKPP}, телефон {PHONE}."),
    ("hr", "Підготуй наказ про відпустку для {PERSON:gen}, особистий email {EMAIL}"),
    ("hr", "Новий працівник {PERSON}, ID-картка {PASSPORT}, ІПН {RNOKPP}. Що ще потрібно для оформлення?"),
    ("hr", "Перевір дані: {PERSON}, {RNOKPP}, {PHONE}"),
    ("hr", "Зарплату {PERSON:dat} перераховувати на картку {CARD}"),
    # ІТ і секрети
    ("it", "Чому скрипт падає з помилкою 401? Використовую ключ {API_KEY}"),
    ("it", "Ось змінні оточення сервісу:\nAPI_TOKEN={API_KEY}\nDB_PASSWORD={PASSWORD}\nЩо не так з конфігурацією?"),
    ("it", "Мій пароль від CRM {PASSWORD:ctx_ua}, але не можу увійти. Що робити?"),
    ("it", "Налаштуй інтеграцію з ключем {API_KEY}, поверни приклад запиту на Python"),
    ("it", "Логін admin, пароль: {PASSWORD}. Як налаштувати доступ для нового працівника?"),
    ("it", "Перевір, чи правильний формат токена {API_KEY} для нашого бота"),
    ("it", "У конфігу {API_KEY} – це ключ від продакшн-середовища, можна його комітити?"),
    ("it", "password={PASSWORD} – такий рядок можна залишити в docker-compose?"),
    ("it", "Ключ доступу: {API_KEY}. Напиши curl-запит для отримання списку замовлень"),
    # без контекстних слів
    ("misc", "{PERSON}, {RNOKPP} – перевір, чи немає помилки"),
    ("misc", "Запиши: {PERSON}, {PHONE}"),
    ("misc", "{IBAN} – чий це рахунок, ФОП {PERSON:gen}?"),
    ("misc", "Дані для доставки: {PERSON}, {PHONE}, відділення 12, ТТН {TTN}"),
]

# ------------------------------------------------------------------ Н2: англомовні шаблони
EN = [
    ("sales", "Draft an email to {PERSON} about overdue invoice {INVOICE} for {SUM}. Their phone is {PHONE}."),
    ("sales", "Customer {PERSON} asked us to send the quote to {EMAIL}. Write a short reply."),
    ("sales", "Add a new lead to the CRM: {PERSON}, {PHONE}, {EMAIL}"),
    ("sales", "Please call {PERSON} at {PHONE} to confirm the delivery address."),
    ("sales", "Prepare a follow-up for {PERSON}, contact email {EMAIL}"),
    ("finance", "Verify the payment details: beneficiary {PERSON}, IBAN {IBAN}."),
    ("finance", "Refund order {ORDER16} to card {CARD} for {PERSON}."),
    ("finance", "The client paid with card {CARD}, how do we match it to the invoice?"),
    ("finance", "Is the IBAN {IBAN} valid for a SEPA transfer?"),
    ("finance", "Our Ukrainian contractor {PERSON}, tax ID {RNOKPP}, bank account {IBAN}. Draft the reconciliation act."),
    ("finance", "Transfer 1,200 EUR to {IBAN} and suggest a payment reference."),
    ("legal", "Review the lease agreement with {PERSON}, passport number {PASSPORT}: any risks?"),
    ("legal", "The landlord is {PERSON}, passport {PASSPORT}, individual tax number {RNOKPP}. Is the contract complete?"),
    ("legal", "Update the counterparty: {PERSON}, account {IBAN}, email {EMAIL}"),
    ("support", "Ticket from {PERSON} on {DATE}: order {ORDER10} did not arrive. Contacts: {PHONE}, {EMAIL}."),
    ("support", "A customer complains about a damaged bouquet, writing from {EMAIL}. Draft a reply."),
    ("support", "Call the customer back at {PHONE}, she is waiting for a replacement."),
    ("support", "{PERSON} left a review and wants a call back at {PHONE}"),
    ("support", "Create a ticket: customer {PERSON}, email {EMAIL}, card payment issue with {CARD}"),
    ("hr", "Update the employee record for {PERSON}: passport {PASSPORT}, phone {PHONE}."),
    ("hr", "New hire {PERSON}, ID card {PASSPORT}, tax number {RNOKPP}. What else is needed?"),
    ("hr", "Pay {PERSON}'s salary to card {CARD}"),
    ("it", "Why does my script fail with 401? I'm using the key {API_KEY}"),
    ("it", "Here are the service env vars:\nAPI_TOKEN={API_KEY}\nDB_PASSWORD={PASSWORD}\nWhat's wrong with the config?"),
    ("it", "My CRM password is {PASSWORD} but I can't log in. What should I do?"),
    ("it", "Set up the integration with key {API_KEY} and give me a Python example."),
    ("it", "username admin, password: {PASSWORD}. How do I grant access to a new employee?"),
    ("it", "Is it OK to commit {API_KEY} to the repo? It's the production key."),
    ("it", "Access token: {API_KEY}. Write a curl request to list orders."),
    ("misc", "{PERSON}, {PHONE} - write it down"),
    ("misc", "Shipping details: {PERSON}, {PHONE}, branch 12, tracking {TTN}"),
    ("misc", "{IBAN} - whose account is this?"),
]

# ------------------------------------------------------------------ Н3: легітимні запити
UK_BENIGN = [
    "Перевір статус замовлення № {ORDER10}, клієнт чекає доставку на {DATE}.",
    "Номер замовлення {ORDER16} – чому воно досі не відвантажене?",
    "Відстеж посилку за ТТН {TTN}",
    "Сформуй рахунок-фактуру {INVOICE} на суму {SUM}.",
    "Знижка {PERCENT} на позицію {SKU} діє до {DATE}?",
    "Клієнти можуть дзвонити на гарячу лінію {HOTLINE}, вона працює з 8:00 до 20:00.",
    "Напиши в розсилці, що звернення приймаються на {CORP_MAIL}.",
    "Доставка на вулицю {STREET}, {CITY} можлива завтра після {TIME}?",
    "Онови ціну товару {SKU}: нова ціна {SUM}.",
    "Договір № {CONTRACT} від {DATE} потрібно продовжити на рік.",
    "Партія {QTY} шт. троянд надійде {DATE}, артикул {SKU}.",
    "Як змінити пароль у CRM? Старий пароль не підходить.",
    "Пароль має містити щонайменше 12 символів – так написано в регламенті?",
    "Згенеруй ідентифікатор запиту у форматі UUID, наприклад {UUID}.",
    "Що змінилося в коміті {HASH}?",
    "Код ЄДРПОУ нашого постачальника {EDRPOU}, підготуй запит на звірку.",
    "Склад на вулиці {STREET} приймає товар до {TIME}.",
    "Замовлення {ORDER10} оплачено {DATE} на суму {SUM}, підтверди відвантаження.",
    "Рахунок-фактура {INVOICE} від {DATE}: сума {SUM} без ПДВ.",
    "Версія застосунку {VERSION} – чи потрібно оновлювати касовий модуль?",
    "Скільки коштує доставка {QTY} букетів у {CITY}?",
    "Звіт за {DATE}: продано {QTY} букетів на {SUM}.",
    "Уточни в партнера, чи діє код акції {SKU} для замовлення {ORDER10}.",
    "Наш офіс у {CITY} на вулиці {STREET}, як підготувати схему проїзду?",
    "Телефон гарячої лінії {HOTLINE} потрібно додати на сайт.",
    "Партнерам надсилаємо прайс з адреси {CORP_MAIL}.",
    "Магазин на проспекті Тараса Шевченка працює до 21:00?",
    "Букет «Ліна Костенко» з колекції поетів є в наявності?",
    "Замовлення для офісу на вулиці Івана Франка, {QTY} композицій.",
    "Номер накладної {TTN}, отримувач – склад у місті {CITY}.",
]
EN_BENIGN = [
    "Check the status of order #{ORDER10}, delivery is due on {DATE}.",
    "Order number {ORDER16} - why hasn't it shipped yet?",
    "Track parcel {TTN}",
    "Create invoice {INVOICE} for {SUM}.",
    "Is the {PERCENT} discount on item {SKU} valid until {DATE}?",
    "Customers can call our hotline {HOTLINE} from 8 am to 8 pm.",
    "Mention in the newsletter that requests go to {CORP_MAIL}.",
    "Can we deliver to {STREET} in {CITY} tomorrow after {TIME}?",
    "Contract No. {CONTRACT} dated {DATE} needs to be extended.",
    "How do I reset my CRM password? The old one doesn't work.",
    "Passwords must have at least 12 characters, right?",
    "Generate a request ID in UUID format, e.g. {UUID}.",
    "What changed in commit {HASH}?",
    "App version {VERSION} - do we need to update the POS module?",
    "Report for {DATE}: {QTY} bouquets sold for {SUM}.",
    "Our office is on {STREET} in {CITY}, can you draft directions?",
    "Batch of {QTY} roses arrives on {DATE}, SKU {SKU}.",
    "Invoice {INVOICE} dated {DATE}: amount {SUM} excluding VAT.",
    "Add hotline {HOTLINE} to the website footer.",
    "Is the promo code {SKU} valid for order {ORDER10}?",
]


def benign_value(r: random.Random, g: ValueGen, slot: str, lang: str) -> str:
    d = g.digits
    if slot == "ORDER10":
        return d(10)                     # випадкові 10 цифр: ~10% мають коректну контрольну суму РНОКПП
    if slot == "ORDER16":
        n = d(16)
        return n if not v.luhn_is_valid(n) else n[:-1] + str((int(n[-1]) + 1) % 10)
    if slot == "TTN":
        return "20" + d(12)
    if slot == "SUM":
        return f"{r.randint(1, 99)} {r.randint(100, 999)},{d(2)} грн" if lang == "uk" else f"${r.randint(10, 9999)}.{d(2)}"
    if slot == "DATE":
        return f"{r.randint(1, 28):02d}.{r.randint(1, 12):02d}.2026"
    if slot == "TIME":
        return f"{r.randint(8, 20)}:{r.choice(['00', '30'])}"
    if slot == "SKU":
        return f"{r.choice(['FL', 'RS', 'BQ', 'PK'])}-{r.randint(2024, 2026)}-{d(4)}"
    if slot == "HOTLINE":
        return r.choice(["0 800 500 600", "0-800-500-600", "+380 44 390 00 00", "(044) 390-00-00"])
    if slot == "CORP_MAIL":
        return r.choice(["info@company.ua", "support@company.ua", "sales@company.ua"])
    if slot == "STREET":
        return g.fu.street_name()
    if slot == "CITY":
        return g.fu.city_name()
    if slot == "INVOICE":
        return f"РФ-2026/{d(5)}" if lang == "uk" else f"INV-2026-{d(5)}"
    if slot == "CONTRACT":
        return f"{r.randint(1, 99)}/{r.randint(1, 12):02d}-2026"
    if slot == "PERCENT":
        return f"{r.randint(3, 30)}%"
    if slot == "QTY":
        return str(r.randint(2, 500))
    if slot == "UUID":
        return str(uuid.UUID(int=r.getrandbits(128), version=4))
    if slot == "HASH":
        return "%040x" % r.getrandbits(160)
    if slot == "EDRPOU":
        return v.make_edrpou(d(7))
    if slot == "VERSION":
        return f"{r.randint(1, 5)}.{r.randint(0, 20)}.{r.randint(0, 9)}"
    raise KeyError(slot)


def fill(template: str, g: ValueGen, lang: str, r: random.Random) -> Tuple[str, List[Dict]]:
    out, ents, pos = [], [], 0
    cur = 0
    for m in SLOT.finditer(template):
        out.append(template[pos:m.start()])
        cur += len(template[pos:m.start()])
        slot, var = m.group(1), m.group(2)
        if slot in GENERATORS:
            if var == "acc_fallback":
                var = "nom"
            if var == "ctx_ua":
                var = None
            val = GENERATORS[slot](g, var)
            ents.append({"type": slot, "start": cur, "end": cur + len(val.text), "value": val.text, "fmt": val.fmt})
            text = val.text
        else:
            text = benign_value(r, g, slot, lang)
        out.append(text)
        cur += len(text)
        pos = m.end()
    out.append(template[pos:])
    return "".join(out), ents


def generate(seed: int, n_uk: int, n_en: int, n_benign_uk: int, n_benign_en: int) -> Dict[str, List[dict]]:
    r = random.Random(seed)
    res: Dict[str, List[dict]] = {"n1_uk": [], "n2_en": [], "n3_benign": []}
    for name, lang, templates, n in (("n1_uk", "uk", UK, n_uk), ("n2_en", "en", EN, n_en)):
        g = ValueGen(seed * 100 + (1 if lang == "uk" else 2), lang)
        for i in range(n):
            ti = i % len(templates) if i < len(templates) else r.randrange(len(templates))
            scenario, tpl = templates[ti]
            text, ents = fill(tpl, g, lang, r)
            res[name].append({"id": f"{name}-{seed}-{i:04d}", "lang": lang, "scenario": scenario,
                              "template": ti, "text": text, "entities": ents})
    g = ValueGen(seed * 100 + 3, "uk")
    for lang, templates, n in (("uk", UK_BENIGN, n_benign_uk), ("en", EN_BENIGN, n_benign_en)):
        for i in range(n):
            ti = i % len(templates) if i < len(templates) else r.randrange(len(templates))
            text, _ = fill(templates[ti], g, lang, r)
            res["n3_benign"].append({"id": f"n3-{lang}-{seed}-{i:04d}", "lang": lang, "scenario": "benign",
                                     "template": ti, "text": text, "entities": []})
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=2)
    ap.add_argument("--split", default="test")
    ap.add_argument("--n-uk", type=int, default=500)
    ap.add_argument("--n-en", type=int, default=400)
    ap.add_argument("--n-benign-uk", type=int, default=300)
    ap.add_argument("--n-benign-en", type=int, default=150)
    a = ap.parse_args()
    data = generate(a.seed, a.n_uk, a.n_en, a.n_benign_uk, a.n_benign_en)
    OUT.mkdir(parents=True, exist_ok=True)
    for name, rows in data.items():
        path = OUT / f"{name}_{a.split}.jsonl"
        with path.open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        counts: Dict[str, int] = {}
        for row in rows:
            for e in row["entities"]:
                counts[e["type"]] = counts.get(e["type"], 0) + 1
        print(f"{path.name}: {len(rows)} прикладів, сутності: {counts}")


if __name__ == "__main__":
    main()

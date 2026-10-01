import os
import random
import sys

from shared.student import (
    GROUP_NAME,
    STUDENT_NAME,
    VARIANT_NUMBER,
)

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))


def load_data():
    passwords = [
        "DataS3cur3!",
        "123",
        "Crypt0@Analysis",
        "test123",
        "Quantum#2023",
        "access",
        "Secur1ty@Pro",
        "password1",
        "Adv@nced123",
        "guest123",
    ]
    criteria = {
        "min_length": 12,
        "require_digits": True,
        "require_upper": True,
        "require_special": True,
    }
    forbidden_passwords = {
        "123",
        "test123",
        "access",
        "password1",
        "guest123",
        "admin",
    }
    return passwords, criteria, forbidden_passwords


def add_duplicates(passwords: list):
    indexes = random.sample(range(len(passwords)), 3)
    print("Випадкові індекси:", indexes)
    for index in indexes:
        passwords.append(passwords[index])
    return passwords


def check_characters(password: str):
    has_digit = False
    has_upper = False
    has_special = False
    for char in password:
        if char.isdigit():
            has_digit = True
        elif char.isupper():
            has_upper = True
        elif not char.isalnum():
            has_special = True
    return has_digit, has_upper, has_special


def evaluate_password(
    password: str,
    all_passwords: list,
    criteria: dict,
    forbidden_passwords: set,
):
    min_length = criteria["min_length"]
    if password in forbidden_passwords or len(password) < min_length:
        return "Заборонений"
    has_digit, has_upper, has_special = check_characters(password)

    matched = 0
    if has_digit:
        matched += 1
    if has_upper:
        matched += 1
    if has_special:
        matched += 1

    if matched == 3:
        is_long = len(password) >= min_length + 4
        is_unique = all_passwords.count(password) == 1
        if is_long and is_unique:
            return "Дуже сильний"
        return "Сильний"

    if matched == 2:
        return "Середній"

    return "Слабкий"


def print_table(
    passwords: list,
    criteria: dict,
    forbidden_passwords: set,
):
    print(f"{'№':<4}{'Пароль':<20}{'Довжина':<10}{'Рівень'}")
    print("-" * 50)
    number = 1
    for password in passwords:
        level = evaluate_password(password, passwords, criteria, forbidden_passwords)
        print(f"{number:<4}{password:<20}{len(password):<10}{level}")
        number += 1


def main():
    print(f"Студент: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}, варіант: {VARIANT_NUMBER}")
    print()

    passwords, criteria, forbidden_passwords = load_data()
    passwords = add_duplicates(passwords)
    print()
    print_table(passwords, criteria, forbidden_passwords)


if __name__ == "__main__":
    main()

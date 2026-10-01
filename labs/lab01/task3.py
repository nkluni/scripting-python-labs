import csv
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

from shared.student import VARIANT_NUMBER

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))


MIN_PASSWORD_LENGTH = 16
SALT = str(VARIANT_NUMBER).zfill(5)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
USERS_FILE = os.path.join(DATA_DIR, "users.csv")
LOG_FILE = os.path.join(DATA_DIR, "log.json")

users_db = []


class ValidationError(Exception):
    ""


def generate_hash(password: str, salt: str = "00000"):
    if not password or not salt:
        raise ValueError("Пароль або сіль порожні")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(f"Пароль коротший за {MIN_PASSWORD_LENGTH} символів")
    text = password + salt
    return hashlib.sha3_256(text.encode("utf-8")).hexdigest()


def get_users_to_register():
    return (
        ("alice", "Alice#Secure2024!x"),
        ("bob", "Bob$Strong_Pass_77"),
        ("carol", "Carol@Network#2024"),
        ("dave", "Dave!Firewall_Key9"),
        ("eve", "Eve*Crypto_Vault42"),
        ("frank", "Frank%Secret_Data1"),
        ("grace", "Grace&Access_Pass8"),
        ("heidi", "Heidi+Secure_Login3"),
        ("ivan", "Ivan=Hidden_Token55"),
        ("judy", "Judy~Safe_Server_01"),
    )


def create_user(username: str, password: str):
    hash_value = generate_hash(password, SALT)
    return username, hash_value


def create_users(users_list: tuple):
    try:
        rows = []
        for username, password in users_list:
            rows.append(create_user(username, password))

        os.makedirs(DATA_DIR, exist_ok=True)
        with open(USERS_FILE, "w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            for row in rows:
                writer.writerow(row)
        print(f"Файл створено: {USERS_FILE}")
    except ValidationError as error:
        print(f"Помилка перевірки пароля: {error}")
    except ValueError as error:
        print(f"Некоректні дані: {error}")
    except FileNotFoundError:
        print("Шлях до файлу users.csv не знайдено")
    except PermissionError:
        print("Немає прав для запису в users.csv")
    except OSError:
        print("Помилка запису в users.csv")


def read_users_db():
    users_db.clear()
    try:
        with open(USERS_FILE, newline="", encoding="utf-8") as file:
            reader = csv.reader(file)
            for row in reader:
                if row:
                    users_db.append((row[0], row[1]))
    except FileNotFoundError:
        print("Файл users.csv не знайдено")
    except PermissionError:
        print("Немає прав для читання users.csv")
    except OSError:
        print("Помилка читання users.csv")


def print_users_db():
    print(f"{'№':<4}{'Логін':<12}{'Хеш пароля'}")
    print("-" * 80)
    number = 1
    for username, hash_value in users_db:
        print(f"{number:<4}{username:<12}{hash_value}")
        number += 1


def read_log():
    try:
        with open(LOG_FILE, encoding="utf-8") as file:
            return json.load(file)
    except FileNotFoundError:
        return []


def write_log(user: str, result: str):
    entry = {
        "event": "login",
        "user": user,
        "result": result,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "args": [],
        "kwargs": {},
    }
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        events = read_log()
        events.append(entry)
        with open(LOG_FILE, "w", encoding="utf-8") as file:
            json.dump(events, file, ensure_ascii=False, indent=4)
    except PermissionError:
        print("Немає прав для запису в log.json")
    except ValueError:
        print("Файл log.json пошкоджений (невірний JSON)")
    except OSError:
        print("Помилка запису в log.json")


def log_event(func):
    def wrapper(*args, **kwargs):
        if args:
            user = args[0]
        else:
            user = kwargs.get("username", "")

        result = "failure"
        try:
            success = func(*args, **kwargs)
            if success:
                result = "success"
            return success
        finally:
            write_log(user, result)

    return wrapper


@log_event
def login(username: str, password: str):
    if not username or not password:
        raise ValueError("Логін або пароль порожні")

    hash_value = generate_hash(password, SALT)
    for saved_name, saved_hash in users_db:
        if saved_name == username and saved_hash == hash_value:
            return True
    return False


def try_login(username: str, password: str):
    try:
        if login(username, password):
            print(f"Вхід '{username}': успішно")
        else:
            print(f"Вхід '{username}': невдало")
    except ValidationError as error:
        print(f"Вхід '{username}': ValidationError ({error})")
    except ValueError as error:
        print(f"Вхід '{username}': ValueError ({error})")


def main():
    print(f"Алгоритм: sha3_256, сіль: {SALT}")
    print(f"Мінімальна довжина пароля: {MIN_PASSWORD_LENGTH}")
    print()

    users_to_register = get_users_to_register()
    create_users(users_to_register)
    print()

    read_users_db()
    print_users_db()
    print()

    try_login("alice", "Alice#Secure2024!x")
    try_login("alice", "WrongPassword12345!")
    try_login("unknown_user", "Some#Password123456")
    try_login("", "x")
    try_login("alice", "short")


if __name__ == "__main__":
    main()

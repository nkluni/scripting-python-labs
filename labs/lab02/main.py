from __future__ import annotations

import argparse
import sys
from datetime import timedelta

from labs.lab02 import task2
from labs.lab02.task1 import SESSION_TIMEOUT_SEC, Admin, User, UserAccount


def run_demo() -> None:
    print("1. Створення користувачів ")
    user = User("alina_k", "alina_k@lpnu.ua", "student", "S3cret!pass")
    print(user)
    account = UserAccount(user)

    print("\n 2. Невдалий та успішний вхід ")
    print("Неправильний пароль:", account.login("alina_k", "wrong", "192.0.2.10"))
    print("Автентифіковано:", account.is_authenticated())
    print("Правильний пароль:", account.login("alina_k", "S3cret!pass", "192.0.2.10"))
    print("Автентифіковано:", account.is_authenticated())

    print("\n 3. Зміна email із валідацією ")
    user.email = "alina_new@lpnu.ua"
    print("Новий email:", user.email)
    for bad in ("1abc@lpnu.ua", "ab@lpnu.ua", "alina@nodot"):
        try:
            user.email = bad
        except ValueError as exc:
            print("ValueError:", exc)

    print("\n 4. Права адміністратора ")
    admin = Admin("root_admin", "root_admin@lpnu.ua", "Adm1n!pass")
    admin.grant_permission("read_logs")
    admin.grant_permission("manage_users")
    print(admin)
    print("has read_logs:", admin.has_permission("read_logs"))
    admin.revoke_permission("read_logs")
    print("has read_logs після revoke:", admin.has_permission("read_logs"))
    print(admin)

    print("\n 5. Доступ через __getitem__ / __setitem__ ")
    print("account['user']:", account["user"])
    try:
        account["password_hash"]
    except KeyError as exc:
        print("KeyError:", exc)
    try:
        account["user"] = "не User"
    except TypeError as exc:
        print("TypeError:", exc)

    print("\n6. Завершення сеансу за таймаутом ")
    session = account["session"]
    session.last_activity -= timedelta(seconds=SESSION_TIMEOUT_SEC + 1)
    print("Автентифіковано після простою:", account.is_authenticated())

    print("\n 7. Повторний вхід і вихід ")
    account.login("alina_k", "S3cret!pass", "192.0.2.10")
    print("Автентифіковано:", account.is_authenticated())
    account.logout()
    print("Автентифіковано після logout:", account.is_authenticated())

    print("\n8. Записи AuditLog ")
    account["audit_log"].show_all()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="labs.lab02.main", description="ЛР №2")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="демонстрація Завдання 1 (ООП)")
    analyze = sub.add_parser(
        "analyze", help="Завдання 2: сканер доступності сервісів (варіант 5)"
    )
    task2.add_arguments(analyze)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "demo":
        run_demo()
        return 0
    return task2.run(args)


if __name__ == "__main__":
    sys.exit(main())

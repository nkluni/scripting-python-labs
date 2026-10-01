def load_data():
    users = {
        "forensic_lead": {
            "role": "forensic_analyst",
            "clearance": 4,
            "department": "Forensics",
            "active": True,
        },
        "compliance_off": {
            "role": "compliance_officer",
            "clearance": 3,
            "department": "Compliance",
            "active": True,
        },
        "trainee_sec": {
            "role": "trainee",
            "clearance": 1,
            "department": "Training",
            "active": True,
        },
        "vendor_tech": {
            "role": "vendor_support",
            "clearance": 2,
            "department": "Vendor",
            "active": True,
        },
        "archived_usr": {
            "role": "archived",
            "clearance": 1,
            "department": "Archive",
            "active": False,
        },
    }
    resources = [
        ("forensic_images", 4),
        ("compliance_reports", 3),
        ("training_videos", 1),
        ("vendor_tools", 2),
        ("evidence_locker", 4),
        ("certification_docs", 1),
        ("audit_findings", 3),
        ("chain_of_custody", 4),
        ("support_tickets", 2),
        ("learning_modules", 1),
    ]
    security_levels = ("Basic", "Standard", "Protected", "Maximum")
    blocked_users = {"archived_usr", "terminated_vendor", "security_breach"}
    return users, resources, security_levels, blocked_users


def print_resources(resources: list, security_levels: tuple):
    print(f"{'Ресурс':<22}{'Рівень'}")
    print("-" * 40)
    for resource_name, level in resources:
        level_name = security_levels[level - 1]
        print(f"{resource_name:<22}{level_name}")


def check_access(
    username: str,
    resource_level: int,
    users: dict,
    blocked_users: set,
):
    if username not in users:
        return False, "User not found"

    if username in blocked_users:
        return False, "User is blocked"

    user = users[username]

    if user["active"] is False:
        return False, "Account inactive"

    if user["clearance"] >= resource_level:
        return True, ""

    return False, "Insufficient clearance"


def get_usernames(users: dict, blocked_users: set):
    usernames = list(users)
    for name in sorted(blocked_users):
        if name not in usernames:
            usernames.append(name)
    return usernames


def check_all(
    users: dict,
    resources: list,
    blocked_users: set,
):
    allow_count = 0
    deny_count = 0
    usernames = get_usernames(users, blocked_users)

    for username in usernames:
        for resource_name, level in resources:
            allowed, reason = check_access(username, level, users, blocked_users)
            if allowed:
                print(f"user={username} resource={resource_name} -> ALLOW")
                allow_count += 1
            else:
                print(f"user={username} resource={resource_name} -> DENY ({reason})")
                deny_count += 1

    print()
    print(f"Усього ALLOW: {allow_count}, DENY: {deny_count}")


def main():
    users, resources, security_levels, blocked_users = load_data()
    print_resources(resources, security_levels)
    print()
    check_all(users, resources, blocked_users)


if __name__ == "__main__":
    main()


import argparse
from core.database import initialize_database

def main():
    parser = argparse.ArgumentParser(
        description="AttackSurface Mapper CLI"
    )

    parser.add_argument(
        "--version",
        action="version",
        version="AttackSurface Mapper 1.0.0"
    )

    parser.add_argument(
        "--status",
        action="store_true",
        help="Check application status"
    )

    args = parser.parse_args()

    initialize_database()

    print("=" * 45)
    print("       ATTACKSURFACE MAPPER")
    print("=" * 45)

    if args.status:
        print("[+] Application : ONLINE")
        print("[+] Database    : INITIALIZED")
        print("[+] Version     : 1.0.0")
    else:
        print("Welcome to AttackSurface Mapper!")
        print("Use --help to see available commands.")

if __name__ == "__main__":
    main()

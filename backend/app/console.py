"""Account recovery from the server console, for when no administrator can sign in.

    docker exec -it certledger-backend python -m app.console reset-2fa <username>
    docker exec -it certledger-backend python -m app.console reset-password <username>

Only someone with shell access to the Docker host can run these. Each run is
recorded in the activity log.
"""
import sys

from . import audit
from .auth import generate_password, hash_password
from .database import SessionLocal
from .models import User

USAGE = "usage: python -m app.console {reset-2fa|reset-password} <username>"


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] not in ("reset-2fa", "reset-password"):
        print(USAGE, file=sys.stderr)
        return 2
    command, username = argv[0], argv[1].strip().lower()
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == username).first()
        if not user:
            print(f"No account named {username!r}.", file=sys.stderr)
            return 1
        if command == "reset-2fa":
            if not user.has_2fa and not user.totp_secret:
                print(f"{username} doesn't use two-factor sign-in.")
                return 0
            user.totp_secret = user.totp_enabled_at = user.totp_last_step = user.recovery_codes = None
            user.session_epoch += 1
            db.commit()
            audit.record(db, "console.2fa_reset", f"Turned off two-factor sign-in for {username} from the server console",
                         actor_name="server console", target=username, target_url=f"/admin/users/{user.id}/edit")
            print(f"Two-factor sign-in is off for {username}. They sign in with their password and can set it up again.")
        else:
            password = generate_password()
            user.password_hash = hash_password(password)
            user.must_change_password = True
            user.is_active = True
            user.session_epoch += 1
            db.commit()
            audit.record(db, "console.password_reset", f"Reset the password of {username} from the server console",
                         actor_name="server console", target=username, target_url=f"/admin/users/{user.id}/edit")
            print(f"Temporary password for {username}: {password}")
            print("They must choose a new password when they sign in. Two-factor sign-in, if on, is still required.")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

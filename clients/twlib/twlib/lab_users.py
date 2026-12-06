"""Lab-only test identities. Must match deploy/keycloak/realm-trustwatch.json."""
from dataclasses import dataclass


@dataclass(frozen=True)
class LabUser:
    username: str
    password: str
    totp_secret: str          # raw secret as stored by Keycloak
    roles: tuple[str, ...]


ALICE = LabUser("alice", "Passw0rd!alice", "tw-lab-totp-alice-0001", ("employee",))
BOB = LabUser("bob", "Passw0rd!bob", "tw-lab-totp-bob-00002", ("employee", "manager"))
CAROL = LabUser("carol", "Passw0rd!carol", "tw-lab-totp-carol-003", ("employee", "admin"))

USERS = {u.username: u for u in (ALICE, BOB, CAROL)}

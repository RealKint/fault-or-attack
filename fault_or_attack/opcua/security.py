"""Secure mode for the lab DCS: the defence that the lab attack runs into.

    python "FAULT OR ATTACK.py" --dcs --secure --opcua-password CONSOLE_PW [--engineer-password ENGINEER_PW]
    python "FAULT OR ATTACK.py" --admin --opcua --opcua-password CONSOLE_PW        (the console logs in to read)

What changes, compared with the open DCS:
    1. Encryption. Only Basic256Sha256 Sign-and-Encrypt connections are accepted, so nobody on the Wi-Fi can read or
       change the traffic. The DCS makes its own certificate the first time (kept in opcua_certs/, not committed).
    2. No anonymous login. Every session needs a username and password.
    3. Least privilege. Two accounts:
           console   read only: what the detector needs. A stolen console password cannot change the plant.
           engineer  read and write: for planned changes, under a work order. No engineer password = nobody can write.

Lab-grade, honestly: passwords are given on the command line, and the DCS accepts any client certificate. A real site
would keep accounts in its directory and trust only certificates it has approved (a trust list).
"""

from __future__ import annotations

import hmac
import socket
from pathlib import Path

from ..config import PROJECT_DIR

CERT_DIR = PROJECT_DIR / "opcua_certs"
SERVER_URI = "urn:fault-or-attack:dcs:server"
CLIENT_URI = "urn:fault-or-attack:client"
CONSOLE, ENGINEER = "console", "engineer"


def explain(e: BaseException, writing: bool = False) -> str:
    """asyncua's errors, in plain words."""
    text = str(e) or type(e).__name__
    if "No matching endpoints" in text and "SecurityPolicy#None" in text:
        return ("REFUSED: this DCS only accepts encrypted connections with a login (secure mode). "
                "Without the password there is no way in.")
    if "BadUserAccessDenied" in text or "BadIdentityTokenRejected" in text or "BadIdentityTokenInvalid" in text:
        if writing:
            return "write REFUSED: this account may only read (least privilege)"
        return "login REFUSED: wrong username or password"
    if "No matching endpoints" in text:
        return "this DCS does not offer encrypted connections: leave out --opcua-password"
    if "BadSecurityChecksFailed" in text or "BadCertificate" in text:
        return f"the encrypted connection failed ({text})"
    return text


class LabUsers:
    """The DCS's two accounts. Anyone else, or a wrong password, is refused."""

    def __init__(self, console_password: str, engineer_password: str | None = None, on_refused=None):
        if not console_password:
            raise ValueError("secure mode needs a password for the console account (--opcua-password)")
        self.passwords = {CONSOLE: console_password}
        if engineer_password:
            self.passwords[ENGINEER] = engineer_password
        self.on_refused = on_refused

    def get_user(self, iserver, username=None, password=None, certificate=None):
        from asyncua.crypto.permission_rules import User, UserRole
        expected = self.passwords.get(username or "")
        if expected is not None and password is not None and hmac.compare_digest(str(password), expected):
            return User(role=UserRole.Admin if username == ENGINEER else UserRole.User, name=username)
        if self.on_refused:
            self.on_refused(username)
        return None


def _write_targets(body) -> list[str]:
    """Name the tags a refused write was aimed at. The permission check gets the request still in binary, so decode
    a copy (only for refused writes, which go no further)."""
    try:
        from asyncua import ua
        from asyncua.ua.ua_binary import struct_from_binary
        params = struct_from_binary(ua.WriteParameters, body.copy() if hasattr(body, "copy") else body)
        return [f"{wv.NodeId.Identifier} = {wv.Value.Value.Value}" for wv in params.NodesToWrite]
    except Exception:
        return ["a tag"]


def read_only_ruleset(on_refused_write=None):
    """console (role User) may connect, browse and read but not write or call methods; engineer (role Admin) may also
    write; anonymous may do nothing. Nobody may change the address space. on_refused_write(user, tags) is told about
    every write that is turned away."""
    from asyncua import ua
    from asyncua.crypto.permission_rules import USER_TYPES, PermissionRuleset, UserRole

    write = ua.NodeId(ua.ObjectIds.WriteRequest_Encoding_DefaultBinary)
    everything = set(map(ua.NodeId, USER_TYPES))
    no_changes = everything - {write, ua.NodeId(ua.ObjectIds.CallRequest_Encoding_DefaultBinary)}

    class ReadOnlyForConsole(PermissionRuleset):
        def check_validity(self, user, action_type_id, body):
            allowed = {UserRole.Admin: everything, UserRole.User: no_changes}.get(user.role, set())
            ok = action_type_id in allowed
            if not ok and action_type_id == write and on_refused_write:
                on_refused_write(user.name or user.role.name, _write_targets(body))
            return ok

    return ReadOnlyForConsole()


async def secure_server(server, cert_dir: Path, console_password: str, engineer_password: str | None,
                        on_refused=None, on_refused_write=None) -> None:
    """Turn an asyncua Server (after init(), before start()) into the secure lab DCS."""
    from asyncua import ua
    from asyncua.crypto.cert_gen import setup_self_signed_certificate
    from cryptography.x509.oid import ExtendedKeyUsageOID

    cert_dir.mkdir(parents=True, exist_ok=True)
    key, cert = cert_dir / "dcs-key.pem", cert_dir / "dcs-cert.der"
    await setup_self_signed_certificate(key, cert, SERVER_URI, socket.gethostname(),
                                        [ExtendedKeyUsageOID.SERVER_AUTH],
                                        {"commonName": "Fault or Attack lab DCS", "organizationName": "Fault or Attack"})
    await server.set_application_uri(SERVER_URI)
    await server.load_certificate(cert)
    await server.load_private_key(key)
    server.set_security_policy([ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt],
                               permission_ruleset=read_only_ruleset(on_refused_write))
    server.set_identity_tokens([ua.UserNameIdentityToken])
    server.iserver.user_manager = LabUsers(console_password, engineer_password, on_refused)


async def secure_client(client, user: str, password: str, cert_dir: Path = CERT_DIR) -> None:
    """Set up an asyncua Client (before connect()) to log in over an encrypted connection."""
    from asyncua import ua
    from asyncua.crypto.security_policies import SecurityPolicyBasic256Sha256
    from cryptography.x509.oid import ExtendedKeyUsageOID

    cert_dir.mkdir(parents=True, exist_ok=True)
    client.application_uri = CLIENT_URI
    cert, key = await client.setup_self_signed_certificate(
        cert_dir / "client-key.pem", cert_dir / "client-cert.der",
        {"commonName": "Fault or Attack client", "organizationName": "Fault or Attack"},
        [ExtendedKeyUsageOID.CLIENT_AUTH], socket.gethostname())
    await client.set_security(SecurityPolicyBasic256Sha256, cert, key, mode=ua.MessageSecurityMode.SignAndEncrypt)
    client.set_user(user)
    client.set_password(password)

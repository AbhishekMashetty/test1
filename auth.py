"""JWT creation, validation, and PKCE helpers."""
import hashlib
import base64
import secrets
import time
import uuid
from typing import Optional

from jose import JWTError, jwt

from config import settings
from database import store
from models import StoredToken


def _now() -> int:
    return int(time.time())


# --- JWT ---

def create_access_token(
    sub: str,
    client_id: str,
    scope: str,
    extra_claims: Optional[dict] = None,
) -> tuple[str, str]:
    """Return (encoded_jwt, jti)."""
    jti = str(uuid.uuid4())
    exp = _now() + settings.access_token_expire_minutes * 60
    payload = {
        "iss": "oauth-microservice",
        "sub": sub,
        "aud": client_id,
        "client_id": client_id,
        "scope": scope,
        "jti": jti,
        "iat": _now(),
        "exp": exp,
        "token_type": "access_token",
    }
    if extra_claims:
        payload.update(extra_claims)
    token = jwt.encode(payload, settings.secret_key, algorithm=settings.algorithm)
    store.save_access_token(StoredToken(jti=jti, client_id=client_id, user_id=sub, scope=scope))
    return token, jti


def create_refresh_token(sub: str, client_id: str, scope: str) -> tuple[str, str]:
    """Return (encoded_jwt, jti)."""
    jti = str(uuid.uuid4())
    exp = _now() + settings.refresh_token_expire_days * 86400
    payload = {
        "iss": "oauth-microservice",
        "sub": sub,
        "client_id": client_id,
        "scope": scope,
        "jti": jti,
        "iat": _now(),
        "exp": exp,
        "token_type": "refresh_token",
    }
    token = jwt.encode(payload, settings.secret_key, algorithm=settings.algorithm)
    store.save_refresh_token(StoredToken(jti=jti, client_id=client_id, user_id=sub, scope=scope))
    return token, jti


def create_id_token(user_id: str, username: str, email: str, client_id: str, scope: str) -> str:
    payload = {
        "iss": "oauth-microservice",
        "sub": user_id,
        "aud": client_id,
        "email": email if "email" in scope else None,
        "name": username if "profile" in scope else None,
        "iat": _now(),
        "exp": _now() + 3600,
    }
    return jwt.encode(payload, settings.secret_key, algorithm=settings.algorithm)


def decode_token(token: str) -> Optional[dict]:
    try:
        return jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.algorithm],
            options={"verify_aud": False},
        )
    except JWTError:
        return None


def introspect_token(token: str) -> dict:
    payload = decode_token(token)
    if payload is None:
        return {"active": False}

    jti = payload.get("jti")
    token_type = payload.get("token_type")

    if token_type == "access_token":
        stored = store.get_access_token(jti)
    elif token_type == "refresh_token":
        stored = store.refresh_tokens.get(jti)
    else:
        return {"active": False}

    if stored is None or stored.revoked:
        return {"active": False}

    if payload.get("exp", 0) < _now():
        return {"active": False}

    return {
        "active": True,
        "client_id": payload.get("client_id"),
        "username": store.users.get(payload.get("sub", ""), None) and payload.get("sub"),
        "scope": payload.get("scope"),
        "exp": payload.get("exp"),
        "iat": payload.get("iat"),
        "sub": payload.get("sub"),
        "token_type": token_type,
    }


# --- PKCE ---

def generate_code_verifier() -> str:
    return secrets.token_urlsafe(48)


def compute_code_challenge(verifier: str, method: str = "S256") -> str:
    if method == "S256":
        digest = hashlib.sha256(verifier.encode()).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return verifier  # plain


def verify_code_challenge(verifier: str, challenge: str, method: str) -> bool:
    return compute_code_challenge(verifier, method) == challenge


# --- Scope helpers ---

def intersect_scopes(requested: str, allowed: str) -> str:
    req = set(requested.split())
    allowed_set = set(allowed.split())
    return " ".join(req & allowed_set)

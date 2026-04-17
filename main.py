"""OAuth 2.0 microservice — supports Authorization Code (+ PKCE), Client Credentials,
Resource Owner Password, and Refresh Token grant types."""
import secrets
import time
import uuid
from typing import Optional

from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from passlib.context import CryptContext

import auth
from config import settings
from database import store
from models import (
    AuthorizationCode,
    ClientRegistrationRequest,
    ClientRegistrationResponse,
    ErrorResponse,
    OAuthClient,
    TokenIntrospectionResponse,
    TokenResponse,
)

app = FastAPI(title="OAuth 2.0 Microservice", version="1.0.0")
bearer_scheme = HTTPBearer(auto_error=False)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _oauth_error(error: str, description: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "error_description": description},
    )


def _require_client(client_id: str, client_secret: str) -> OAuthClient:
    client = store.get_client(client_id)
    if not client or not store.verify_client_secret(client, client_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "invalid_client", "error_description": "Invalid client credentials"},
        )
    return client


def _get_current_token(credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme)) -> dict:
    if not credentials:
        raise HTTPException(status_code=401, detail="Missing bearer token")
    payload = auth.decode_token(credentials.credentials)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    jti = payload.get("jti")
    stored = store.get_access_token(jti)
    if not stored or stored.revoked:
        raise HTTPException(status_code=401, detail="Token has been revoked")
    return payload


# ---------------------------------------------------------------------------
# Client registration  (RFC 7591 — dynamic client registration)
# ---------------------------------------------------------------------------

@app.post("/oauth/register", response_model=ClientRegistrationResponse, status_code=201)
def register_client(body: ClientRegistrationRequest):
    raw_secret = secrets.token_urlsafe(32)
    client = OAuthClient(
        client_id=str(uuid.uuid4()),
        client_secret=pwd_context.hash(raw_secret),
        client_name=body.client_name,
        redirect_uris=body.redirect_uris,
        grant_types=body.grant_types,
        scope=body.scope,
    )
    store.save_client(client)
    return ClientRegistrationResponse(
        client_id=client.client_id,
        client_secret=raw_secret,       # returned once; store it!
        client_name=client.client_name,
        redirect_uris=client.redirect_uris,
        grant_types=client.grant_types,
        scope=client.scope,
    )


# ---------------------------------------------------------------------------
# Authorization endpoint  (Authorization Code flow)
# ---------------------------------------------------------------------------

@app.get("/oauth/authorize")
def authorize(
    response_type: str = Query(...),
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    scope: str = Query("openid"),
    state: Optional[str] = Query(None),
    code_challenge: Optional[str] = Query(None),
    code_challenge_method: Optional[str] = Query("S256"),
):
    if response_type != "code":
        return _oauth_error("unsupported_response_type", "Only 'code' is supported")

    client = store.get_client(client_id)
    if not client:
        return _oauth_error("invalid_client", "Unknown client_id", 401)

    if redirect_uri not in client.redirect_uris:
        return _oauth_error("invalid_request", "redirect_uri not registered")

    if "authorization_code" not in client.grant_types:
        return _oauth_error("unauthorized_client", "Client not allowed to use authorization_code grant")

    granted_scope = auth.intersect_scopes(scope, client.scope)
    if not granted_scope:
        return _oauth_error("invalid_scope", "No requested scopes are allowed for this client")

    # In a real service this redirects to a login page; here we auto-approve for demo user.
    demo_user = store.get_user("alice")
    if not demo_user:
        return _oauth_error("server_error", "No demo user found")

    code_value = secrets.token_urlsafe(32)
    code = AuthorizationCode(
        code=code_value,
        client_id=client_id,
        user_id=demo_user.user_id,
        redirect_uri=redirect_uri,
        scope=granted_scope,
        expires_at=time.time() + settings.authorization_code_expire_seconds,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )
    store.save_auth_code(code)

    params = f"code={code_value}"
    if state:
        params += f"&state={state}"
    return RedirectResponse(url=f"{redirect_uri}?{params}", status_code=302)


# ---------------------------------------------------------------------------
# Token endpoint
# ---------------------------------------------------------------------------

@app.post("/oauth/token", response_model=TokenResponse)
def token(
    grant_type: str = Form(...),
    # authorization_code
    code: Optional[str] = Form(None),
    redirect_uri: Optional[str] = Form(None),
    code_verifier: Optional[str] = Form(None),
    # client_credentials / password
    scope: Optional[str] = Form(None),
    username: Optional[str] = Form(None),
    password: Optional[str] = Form(None),
    # refresh_token
    refresh_token: Optional[str] = Form(None),
    # client auth
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
):
    if not client_id or not client_secret:
        return _oauth_error("invalid_client", "client_id and client_secret are required", 401)

    client = _require_client(client_id, client_secret)

    # ---- Authorization Code ----
    if grant_type == "authorization_code":
        if "authorization_code" not in client.grant_types:
            return _oauth_error("unauthorized_client", "Grant type not allowed")
        if not code or not redirect_uri:
            return _oauth_error("invalid_request", "code and redirect_uri required")

        stored_code = store.consume_auth_code(code)
        if not stored_code:
            return _oauth_error("invalid_grant", "Authorization code not found or already used")
        if stored_code.expires_at < time.time():
            return _oauth_error("invalid_grant", "Authorization code expired")
        if stored_code.client_id != client_id:
            return _oauth_error("invalid_grant", "Code was not issued to this client")
        if stored_code.redirect_uri != redirect_uri:
            return _oauth_error("invalid_grant", "redirect_uri mismatch")

        # PKCE verification
        if stored_code.code_challenge:
            if not code_verifier:
                return _oauth_error("invalid_grant", "code_verifier required (PKCE)")
            if not auth.verify_code_challenge(
                code_verifier, stored_code.code_challenge, stored_code.code_challenge_method or "S256"
            ):
                return _oauth_error("invalid_grant", "code_verifier does not match code_challenge")

        sub = stored_code.user_id
        granted_scope = stored_code.scope
        access_token, _ = auth.create_access_token(sub, client_id, granted_scope)
        refresh_tok, _ = auth.create_refresh_token(sub, client_id, granted_scope)

        id_token = None
        if "openid" in granted_scope:
            user = next((u for u in store.users.values() if u.user_id == sub), None)
            if user:
                id_token = auth.create_id_token(user.user_id, user.username, user.email, client_id, granted_scope)

        return TokenResponse(
            access_token=access_token,
            expires_in=settings.access_token_expire_minutes * 60,
            refresh_token=refresh_tok,
            scope=granted_scope,
            id_token=id_token,
        )

    # ---- Client Credentials ----
    elif grant_type == "client_credentials":
        if "client_credentials" not in client.grant_types:
            return _oauth_error("unauthorized_client", "Grant type not allowed")

        requested_scope = scope or client.scope
        granted_scope = auth.intersect_scopes(requested_scope, client.scope)
        if not granted_scope:
            return _oauth_error("invalid_scope", "Requested scope not allowed")

        access_token, _ = auth.create_access_token(client_id, client_id, granted_scope)
        return TokenResponse(
            access_token=access_token,
            expires_in=settings.access_token_expire_minutes * 60,
            scope=granted_scope,
        )

    # ---- Resource Owner Password ----
    elif grant_type == "password":
        if "password" not in client.grant_types:
            return _oauth_error("unauthorized_client", "Grant type not allowed")
        if not username or not password:
            return _oauth_error("invalid_request", "username and password required")

        user = store.authenticate_user(username, password)
        if not user:
            return _oauth_error("invalid_grant", "Invalid username or password", 401)

        requested_scope = scope or client.scope
        granted_scope = auth.intersect_scopes(requested_scope, client.scope)
        if not granted_scope:
            return _oauth_error("invalid_scope", "Requested scope not allowed")

        access_token, _ = auth.create_access_token(user.user_id, client_id, granted_scope)
        refresh_tok, _ = auth.create_refresh_token(user.user_id, client_id, granted_scope)
        return TokenResponse(
            access_token=access_token,
            expires_in=settings.access_token_expire_minutes * 60,
            refresh_token=refresh_tok,
            scope=granted_scope,
        )

    # ---- Refresh Token ----
    elif grant_type == "refresh_token":
        if "refresh_token" not in client.grant_types:
            return _oauth_error("unauthorized_client", "Grant type not allowed")
        if not refresh_token:
            return _oauth_error("invalid_request", "refresh_token required")

        payload = auth.decode_token(refresh_token)
        if not payload or payload.get("token_type") != "refresh_token":
            return _oauth_error("invalid_grant", "Invalid refresh token")
        if payload.get("exp", 0) < time.time():
            return _oauth_error("invalid_grant", "Refresh token expired")
        if payload.get("client_id") != client_id:
            return _oauth_error("invalid_grant", "Refresh token not issued to this client")

        jti = payload["jti"]
        stored = store.consume_refresh_token(jti)
        if not stored:
            return _oauth_error("invalid_grant", "Refresh token not found or already used")

        sub = payload["sub"]
        granted_scope = payload.get("scope", client.scope)
        new_access, _ = auth.create_access_token(sub, client_id, granted_scope)
        new_refresh, _ = auth.create_refresh_token(sub, client_id, granted_scope)
        return TokenResponse(
            access_token=new_access,
            expires_in=settings.access_token_expire_minutes * 60,
            refresh_token=new_refresh,
            scope=granted_scope,
        )

    else:
        return _oauth_error("unsupported_grant_type", f"Grant type '{grant_type}' is not supported")


# ---------------------------------------------------------------------------
# Token introspection  (RFC 7662)
# ---------------------------------------------------------------------------

@app.post("/oauth/introspect")
def introspect(
    token: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(...),
):
    _require_client(client_id, client_secret)
    result = auth.introspect_token(token)
    return result


# ---------------------------------------------------------------------------
# Token revocation  (RFC 7009)
# ---------------------------------------------------------------------------

@app.post("/oauth/revoke", status_code=200)
def revoke(
    token: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(...),
):
    _require_client(client_id, client_secret)
    payload = auth.decode_token(token)
    if payload:
        store.revoke_token(payload.get("jti", ""))
    # Always return 200 per RFC 7009
    return {}


# ---------------------------------------------------------------------------
# JWKS endpoint  (public key discovery — uses symmetric key placeholder here)
# ---------------------------------------------------------------------------

@app.get("/.well-known/jwks.json")
def jwks():
    # For HS256 the key is symmetric; expose algorithm metadata only.
    return {
        "keys": [
            {
                "kty": "oct",
                "alg": settings.algorithm,
                "use": "sig",
                "k": "shared-secret-replace-with-rsa-or-ec-jwk-in-production",
            }
        ]
    }


# ---------------------------------------------------------------------------
# OpenID Connect Discovery  (RFC 8414)
# ---------------------------------------------------------------------------

@app.get("/.well-known/openid-configuration")
def openid_configuration(request: Request):
    base = str(request.base_url).rstrip("/")
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "introspection_endpoint": f"{base}/oauth/introspect",
        "revocation_endpoint": f"{base}/oauth/revoke",
        "jwks_uri": f"{base}/.well-known/jwks.json",
        "registration_endpoint": f"{base}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code",
            "client_credentials",
            "password",
            "refresh_token",
        ],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
        "scopes_supported": ["openid", "profile", "email"],
        "code_challenge_methods_supported": ["S256", "plain"],
    }


# ---------------------------------------------------------------------------
# Protected resource — verify tokens from other services
# ---------------------------------------------------------------------------

@app.get("/api/me")
def me(token_payload: dict = Depends(_get_current_token)):
    sub = token_payload.get("sub")
    user = next((u for u in store.users.values() if u.user_id == sub), None)
    if user:
        return {"sub": sub, "username": user.username, "email": user.email, "scope": token_payload.get("scope")}
    return {"sub": sub, "scope": token_payload.get("scope")}


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)

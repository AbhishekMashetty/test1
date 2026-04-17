from pydantic import BaseModel, Field
from typing import Optional
import uuid


# --- Request / Response schemas ---

class ClientRegistrationRequest(BaseModel):
    client_name: str
    redirect_uris: list[str]
    grant_types: list[str] = ["authorization_code", "refresh_token"]
    scope: str = "openid profile email"


class ClientRegistrationResponse(BaseModel):
    client_id: str
    client_secret: str
    client_name: str
    redirect_uris: list[str]
    grant_types: list[str]
    scope: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    refresh_token: Optional[str] = None
    scope: Optional[str] = None
    id_token: Optional[str] = None


class TokenIntrospectionResponse(BaseModel):
    active: bool
    client_id: Optional[str] = None
    username: Optional[str] = None
    scope: Optional[str] = None
    exp: Optional[int] = None
    iat: Optional[int] = None
    sub: Optional[str] = None
    token_type: Optional[str] = None


class ErrorResponse(BaseModel):
    error: str
    error_description: Optional[str] = None


# --- Internal storage models ---

class OAuthClient(BaseModel):
    client_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    client_secret: str
    client_name: str
    redirect_uris: list[str]
    grant_types: list[str]
    scope: str


class OAuthUser(BaseModel):
    user_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str
    hashed_password: str
    email: str
    scopes: list[str] = ["openid", "profile", "email"]


class AuthorizationCode(BaseModel):
    code: str
    client_id: str
    user_id: str
    redirect_uri: str
    scope: str
    expires_at: float
    code_challenge: Optional[str] = None
    code_challenge_method: Optional[str] = None


class StoredToken(BaseModel):
    jti: str
    client_id: str
    user_id: Optional[str]
    scope: str
    revoked: bool = False

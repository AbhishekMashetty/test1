"""In-memory store for OAuth entities. Replace with a real DB in production."""
from typing import Optional
from models import OAuthClient, OAuthUser, AuthorizationCode, StoredToken
from passlib.context import CryptContext
import uuid

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class InMemoryStore:
    def __init__(self):
        self.clients: dict[str, OAuthClient] = {}
        self.users: dict[str, OAuthUser] = {}          # keyed by username
        self.auth_codes: dict[str, AuthorizationCode] = {}
        self.refresh_tokens: dict[str, StoredToken] = {}
        self.access_tokens: dict[str, StoredToken] = {}
        self._seed()

    # --- seeding demo data ---

    def _seed(self):
        demo_client = OAuthClient(
            client_id="demo-client",
            client_secret=pwd_context.hash("demo-secret"),
            client_name="Demo Application",
            redirect_uris=["http://localhost:8080/callback"],
            grant_types=["authorization_code", "client_credentials", "refresh_token", "password"],
            scope="openid profile email",
        )
        self.clients[demo_client.client_id] = demo_client

        demo_user = OAuthUser(
            user_id=str(uuid.uuid4()),
            username="alice",
            hashed_password=pwd_context.hash("password123"),
            email="alice@example.com",
        )
        self.users[demo_user.username] = demo_user

    # --- clients ---

    def get_client(self, client_id: str) -> Optional[OAuthClient]:
        return self.clients.get(client_id)

    def save_client(self, client: OAuthClient) -> None:
        self.clients[client.client_id] = client

    def verify_client_secret(self, client: OAuthClient, secret: str) -> bool:
        return pwd_context.verify(secret, client.client_secret)

    # --- users ---

    def get_user(self, username: str) -> Optional[OAuthUser]:
        return self.users.get(username)

    def authenticate_user(self, username: str, password: str) -> Optional[OAuthUser]:
        user = self.get_user(username)
        if user and pwd_context.verify(password, user.hashed_password):
            return user
        return None

    # --- authorization codes ---

    def save_auth_code(self, code: AuthorizationCode) -> None:
        self.auth_codes[code.code] = code

    def consume_auth_code(self, code: str) -> Optional[AuthorizationCode]:
        return self.auth_codes.pop(code, None)

    # --- tokens ---

    def save_access_token(self, token: StoredToken) -> None:
        self.access_tokens[token.jti] = token

    def get_access_token(self, jti: str) -> Optional[StoredToken]:
        return self.access_tokens.get(jti)

    def save_refresh_token(self, token: StoredToken) -> None:
        self.refresh_tokens[token.jti] = token

    def consume_refresh_token(self, jti: str) -> Optional[StoredToken]:
        token = self.refresh_tokens.pop(jti, None)
        return token

    def revoke_token(self, jti: str) -> bool:
        if jti in self.access_tokens:
            self.access_tokens[jti].revoked = True
            return True
        if jti in self.refresh_tokens:
            self.refresh_tokens[jti].revoked = True
            return True
        return False


store = InMemoryStore()

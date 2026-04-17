from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    secret_key: str = "change-me-to-a-random-secret-key-at-least-32-chars"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7
    authorization_code_expire_seconds: int = 600

    class Config:
        env_file = ".env"


settings = Settings()

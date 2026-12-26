from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "sqlite+aiosqlite:///./orchestrator_dev.db"
    redis_url: str = "redis://localhost:6379/1"
    jwt_secret: str = "dev-insecure-jwt-secret-change-in-production-64-chars-minimum"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    credential_encryption_key: str = ""

    defectdojo_url: str = "http://defectdojo-nginx:8080"
    defectdojo_api_token: str = ""

    oidc_enabled: bool = False
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""

    ai_enabled: bool = False
    litellm_url: str = "http://litellm:4000"
    rate_limit_scans_per_min: int = 10
    orch_admin_user: str = "admin"
    orch_admin_password: str = ""
    worker_api_token: str = ""


settings = Settings()

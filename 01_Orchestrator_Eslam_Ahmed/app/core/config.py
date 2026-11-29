from typing import List
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    PROJECT_NAME: str = "SentinelX AI Platform"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api"
    CORS_ORIGINS: List[str] = ["http://127.0.0.1:5500", "http://localhost:5500", "http://127.0.0.1:8000", "http://localhost:3000"]

    NEO4J_URI: str = "neo4j://127.0.0.1:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "password123"

    ELASTICSEARCH_URL: str = "http://127.0.0.1:9200"
    ELASTICSEARCH_SIEM_INDEX: str = "siem-logs"

    OPENAI_API_KEY: str = ""
    OPENAI_API_BASE: str = "http://localhost:1235/v1"
    OPENAI_MODEL: str = "qwen2.5-coder-3b-instruct"
    GOOGLE_GEMINI_API_KEY: str = ""
    NVD_API_KEY: str = ""
    ELASTICSEARCH_INDEX: str = "siem-logs"

    ALLOW_ANY_TARGET: bool = True
    ALLOWED_TARGETS: str = "127.0.0.1,localhost,scanme.nmap.org,testphp.vulnweb.com,ecu.edu.eg"

    YARA_RULES_PATH: str = ""
    MEMORY_DUMP_PATH: str = ""
    MALWARE_SCAN_PATH: str = ""

    AUTO_FIX_DEFAULT: bool = False
    LIVE_HOST_MUTATION: bool = False

    @property
    def allowed_target_list(self) -> List[str]:
        return [item.strip().lower() for item in self.ALLOWED_TARGETS.split(",") if item.strip()]


settings = Settings()

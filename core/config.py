import os

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            for raw_line in f:
                cleaned = raw_line.strip()
                if cleaned and not cleaned.startswith("#") and "=" in cleaned:
                    k, v = cleaned.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

# API Key, Database & Service Auth Tokens
GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
DATABASE_URL: str = os.getenv("DATABASE_URL", "").strip()
STAFF_AUTH_TOKEN: str = os.getenv("STAFF_AUTH_TOKEN", "").strip()
DEMO_ADMIN_TOKEN: str = os.getenv("DEMO_ADMIN_TOKEN", "").strip()

# Gemini Models
GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
EMBEDDING_MODEL: str = os.getenv("EMBEDDING_MODEL", "gemini-embedding-001").strip()

# App Constants
MAX_IMAGE_BYTES: int = 4 * 1024 * 1024  # 4 MB
ALLOWED_MIME_TYPES: set[str] = {"image/jpeg", "image/png", "image/webp"}
PIN_TTL_HOURS: int = 24
CHALLENGE_TTL_MINUTES: int = 15
PICKUP_DESK: str = "Main Campus Security & Lost-Found Desk (Block A)"
AUDIT_LOGS_LIMIT: int = 25
NOTIFICATION_FETCH_LIMIT: int = 30

# Matching & Verification Thresholds / Weights
MATCH_CONFIDENCE_THRESHOLD: int = 65
MATCH_PREFILTER_MIN_SCORE: float = 0.15
MATCH_MAX_CANDIDATES: int = 3
MATCH_VECTOR_WEIGHT: float = 0.65
MATCH_LEXICAL_WEIGHT: float = 0.35
ZONE_EXACT_BOOST: float = 0.15
ZONE_ADJACENT_BOOST: float = 0.10
TEMPORAL_24H_BOOST: float = 0.10
TEMPORAL_7D_BOOST: float = 0.05
VERIFICATION_MIN_MATCHED_QUESTIONS: int = 2
VERIFICATION_PASS_SCORE: int = 67
MAX_PRIVATE_FACTS: int = 3
MIN_PRIVATE_FACTS: int = 2
MAX_FAILED_VERIFICATION_ATTEMPTS: int = 5

# Rate Limiting Defaults
RATE_LIMIT_WINDOW_SECONDS: int = 600
VERIFY_RATE_LIMIT_ATTEMPTS: int = 3
QUESTIONS_RATE_LIMIT_ATTEMPTS: int = 5
REPORT_RATE_LIMIT_ATTEMPTS: int = 10

# Security & CORS Origins (header-based auth; credentialed wildcard CORS disabled)
_raw_origins = os.getenv(
    "ALLOWED_ORIGINS",
    "https://reclaim-ai-recovery.vercel.app,https://reclaim-lost-found.vercel.app,http://localhost:8080,http://127.0.0.1:8080,http://localhost:3000",
)
ALLOWED_ORIGINS: list[str] = [o.strip() for o in _raw_origins.split(",") if o.strip()]

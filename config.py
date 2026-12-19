
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATABASE_PATH = os.path.join(
    BASE_DIR, "data", "asm.db"
)

REPORT_DIR = os.path.join(
    BASE_DIR, "reports"
)

APP_NAME = "AttackSurface Mapper"
APP_VERSION = "1.0.0"

SECRET_KEY = os.getenv("ASM_SECRET_KEY")
    "ASM_SECRET_KEY",
    "change-this-local-development-key"
)

DEBUG = False

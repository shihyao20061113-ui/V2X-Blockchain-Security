from pathlib import Path

# 專案根目錄
BASE_DIR = Path(__file__).resolve().parent.parent

# 資料庫資料夾
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# SQLite 資料庫位置
DATABASE_PATH = DATA_DIR / "v2x.db"

# V2X 訊息安全設定
MESSAGE_MAX_AGE = 10
FUTURE_TIME_TOLERANCE = 3
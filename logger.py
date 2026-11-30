import logging
from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent / "antivirus.log" #сохр в той же папке


def get_logger(name: str = "antivirus") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger #защита дубля
    logger.setLevel(logging.INFO) #INFO, WARNING, ERROR и CRITICAL буддут
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setFormatter(fmt)
    console = logging.StreamHandler()
    console.setFormatter(fmt)
    logger.addHandler(file_handler)
    logger.addHandler(console)
    return logger

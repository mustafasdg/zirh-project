import logging
import pyodbc

logger = logging.getLogger(__name__)

_CONN_STR = (
    "DRIVER={ODBC Driver 17 for SQL Server};"
    "SERVER=localhost;"
    "DATABASE=zirh_db;"
    "Trusted_Connection=yes;"
)


def _connect() -> pyodbc.Connection:
    return pyodbc.connect(_CONN_STR, timeout=5)


def init_db() -> None:
    try:
        conn = _connect()
        conn.execute("""
            IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'sifrelenmis_mesajlar')
            CREATE TABLE sifrelenmis_mesajlar (
                id          INT IDENTITY(1,1) PRIMARY KEY,
                tarih       DATETIME2     NOT NULL DEFAULT GETDATE(),
                ciphertext  NVARCHAR(MAX) NOT NULL,
                nonce       NVARCHAR(100) NOT NULL,
                tag         NVARCHAR(100) NOT NULL,
                algoritma   NVARCHAR(50)  NOT NULL DEFAULT N'AES-256-GCM'
            )
        """)
        conn.commit()
        conn.close()
        logger.info("MSSQL baglantisi basarili, tablo hazir.")
    except Exception:
        logger.warning("MSSQL init basarisiz — uygulama DB olmadan calisacak.", exc_info=True)


def save_encrypted_message(ciphertext: str, nonce: str, tag: str) -> int | None:
    try:
        conn = _connect()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO sifrelenmis_mesajlar (ciphertext, nonce, tag) OUTPUT INSERTED.id VALUES (?, ?, ?)",
            ciphertext, nonce, tag,
        )
        row = cursor.fetchone()
        conn.commit()
        conn.close()
        return row[0] if row else None
    except Exception:
        logger.debug("Mesaj kaydedilemedi.", exc_info=True)
        return None


def fetch_messages(limit: int = 50) -> list[dict]:
    try:
        conn = _connect()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT TOP (?) id, CONVERT(NVARCHAR, tarih, 120), ciphertext, nonce, tag, algoritma "
            "FROM sifrelenmis_mesajlar ORDER BY tarih DESC",
            limit,
        )
        rows = cursor.fetchall()
        conn.close()
        return [
            {
                "id": r[0],
                "tarih": r[1],
                "ciphertext": r[2],
                "nonce": r[3],
                "tag": r[4],
                "algoritma": r[5],
            }
            for r in rows
        ]
    except Exception:
        logger.warning("Mesajlar okunamadi.", exc_info=True)
        return []


def clear_messages() -> None:
    try:
        conn = _connect()
        conn.execute("DELETE FROM sifrelenmis_mesajlar")
        conn.commit()
        conn.close()
    except Exception:
        logger.warning("Temizleme basarisiz.", exc_info=True)

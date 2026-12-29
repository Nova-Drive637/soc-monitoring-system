import mysql.connector
from mysql.connector import pooling
from config import Config

_pool = None

import os

def get_pool():
    global _pool
    if _pool is None:
        kwargs = dict(
            pool_name="soc_pool",
            pool_size=5,
            host=Config.DB_HOST,
            port=Config.DB_PORT,
            user=Config.DB_USER,
            password=Config.DB_PASSWORD,
            database=Config.DB_NAME,
            autocommit=True,
        )
        if Config.DB_HOST != "localhost":
            kwargs["ssl_verify_cert"] = True
            kwargs["ssl_verify_identity"] = True
            kwargs["ssl_ca"] = os.path.join(
                os.path.dirname(__file__), "..", "ssl", "ca.pem"
            )
        _pool = pooling.MySQLConnectionPool(**kwargs)
    return _pool

def query(sql, params=None, fetch=True):
    conn = get_pool().get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(sql, params or ())
        if fetch:
            return cur.fetchall()
        conn.commit()
        return cur.lastrowid
    finally:
        cur.close()
        conn.close()
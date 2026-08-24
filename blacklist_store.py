from sqlalchemy import delete, insert, select

from database import engine
from schema import ip_blacklist


DEFAULT_BLACKLISTED_IPS = {
    "203.0.113.10",
    "198.51.100.25",
    "192.0.2.44"
}


def seed_default_blacklist():

    with engine.begin() as connection:

        for ip in DEFAULT_BLACKLISTED_IPS:

            existing = connection.execute(
                select(ip_blacklist.c.id)
                .where(ip_blacklist.c.ip == ip)
            ).fetchone()

            if not existing:

                connection.execute(
                    insert(ip_blacklist)
                    .values(ip=ip)
                )


def get_blacklist():

    with engine.connect() as connection:

        result = connection.execute(
            select(ip_blacklist.c.ip)
            .order_by(ip_blacklist.c.ip)
        )

        rows = result.fetchall()

    return {
        row.ip
        for row in rows
    }


def add_ip(ip):

    ip = ip.strip()

    with engine.begin() as connection:

        existing = connection.execute(
            select(ip_blacklist.c.id)
            .where(ip_blacklist.c.ip == ip)
        ).fetchone()

        if existing:
            return False

        connection.execute(
            insert(ip_blacklist)
            .values(ip=ip)
        )

    return True


def remove_ip(ip):

    with engine.begin() as connection:

        result = connection.execute(
            delete(ip_blacklist)
            .where(ip_blacklist.c.ip == ip)
        )

    return result.rowcount > 0


def is_blacklisted(ip):

    if not ip:
        return False

    with engine.connect() as connection:

        result = connection.execute(
            select(ip_blacklist.c.id)
            .where(ip_blacklist.c.ip == ip)
        ).fetchone()

    return result is not None

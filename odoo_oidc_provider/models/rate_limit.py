import hashlib
from datetime import timedelta

from psycopg2.extensions import TRANSACTION_STATUS_IDLE

from odoo import api, fields, models


class OAuthRateLimit(models.Model):
    _name = "auth_oidc.rate_limit"
    _description = "OIDC Rate Limit Bucket"
    _rec_name = "key"

    key = fields.Char(required=True, index=True)
    window_start = fields.Datetime(required=True, index=True)
    count = fields.Integer(default=0)

    _auth_oidc_rate_limit_key_window_unique = models.Constraint(
        "unique(key, window_start)",
        "Rate limit window already exists.",
    )

    @api.model
    def register_hit(self, key, limit, window_seconds):
        """Count one hit for ``key`` and return (allowed, retry_after_seconds).

        The hit is counted in a transaction of its own that commits at once.
        Counted in the request's transaction (REPEATABLE READ), the bucket row
        stayed locked until the request ended, and a second request for the
        same bucket at the same time failed with a serialization error, which
        the endpoints answered with HTTP 500. Here the row is locked for the
        few statements below only, and READ COMMITTED lets a waiting request
        count on top of the committed value instead of failing.
        """
        with self.env.registry.cursor() as cr:
            connection = getattr(cr, "_cnx", None)
            # Only a transaction that has not run a statement yet can change
            # its isolation level. Under tests the registry hands out a cursor
            # inside the test's transaction, which has.
            if connection is not None and connection.get_transaction_status() == TRANSACTION_STATUS_IDLE:
                cr.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            return self._count_hit(cr, key, limit, window_seconds)

    @api.model
    def _count_hit(self, cr, key, limit, window_seconds):
        now = fields.Datetime.now()
        # One bucket per key: concurrent first hits for a key wait for each
        # other here instead of each inserting a row.
        lock_id = int.from_bytes(hashlib.sha256(f"auth_oidc_rate_limit:{key}".encode()).digest()[:8], "big", signed=True)
        cr.execute("SELECT pg_advisory_xact_lock(%s)", [lock_id])
        cr.execute(
            "SELECT id, window_start FROM auth_oidc_rate_limit WHERE key = %s ORDER BY window_start DESC LIMIT 1",
            [key],
        )
        row = cr.fetchone()
        if not row:
            cr.execute(
                "INSERT INTO auth_oidc_rate_limit (key, window_start, count, create_date, write_date)"
                " VALUES (%s, %s, 1, %s, %s)",
                [key, now, now, now],
            )
            return True, 0
        bucket_id, window_start = row
        # Window elapsed -> reset in place: same row, no unique collision.
        if window_start < now - timedelta(seconds=window_seconds):
            cr.execute(
                "UPDATE auth_oidc_rate_limit SET window_start = %s, count = 1, write_date = %s WHERE id = %s",
                [now, now, bucket_id],
            )
            return True, 0
        cr.execute(
            "UPDATE auth_oidc_rate_limit SET count = count + 1, write_date = %s WHERE id = %s RETURNING count",
            [now, bucket_id],
        )
        new_count = cr.fetchone()[0]
        if new_count > limit:
            retry_after = window_seconds - (now - window_start).total_seconds()
            return False, max(1, int(retry_after))
        return True, 0

    @api.autovacuum
    def _gc_rate_limit_buckets(self):
        """Housekeeping: drop buckets whose window ended long ago."""
        cutoff = fields.Datetime.now() - timedelta(days=1)
        self.search([("window_start", "<", fields.Datetime.to_string(cutoff))]).unlink()

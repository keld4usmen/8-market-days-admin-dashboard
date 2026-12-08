import math
import threading

import rate_limiting


class AtomicFakeRedis:
    def __init__(self, now_ms=1_000_000):
        self.now_ms = now_ms
        self.failures = {}
        self.reservations = {}
        self.calls = []
        self.fail_scripts = set()
        self.response_overrides = {}
        self._lock = threading.Lock()

    async def close(self):
        return None

    def advance(self, milliseconds):
        with self._lock:
            self.now_ms += milliseconds

    async def eval(self, script, keys, args):
        with self._lock:
            self.calls.append((script, list(keys), list(args)))
            if script in self.fail_scripts:
                raise RuntimeError("simulated private Redis failure")
            if script in self.response_overrides:
                return self.response_overrides[script]
            if script == rate_limiting._RESERVE_SCRIPT:
                return self._reserve(keys, args)
            if script == rate_limiting._RECORD_FAILURE_SCRIPT:
                return self._record_failure(keys, args)
            if script == rate_limiting._FINALIZE_SUCCESS_SCRIPT:
                return self._finalize_success(keys, args)
            if script == rate_limiting._RELEASE_SCRIPT:
                return self._release(keys, args)
            raise AssertionError("Unexpected Redis script.")

    def _prune(self, fail_key, reservation_key, window_ms):
        cutoff = self.now_ms - window_ms
        self.failures.setdefault(fail_key, {})
        self.reservations.setdefault(reservation_key, {})
        self.failures[fail_key] = {
            member: score
            for member, score in self.failures[fail_key].items()
            if score >= cutoff
        }
        self.reservations[reservation_key] = {
            member: expires_at
            for member, expires_at in self.reservations[reservation_key].items()
            if expires_at > self.now_ms
        }

    def _count(self, fail_key, reservation_key):
        return (
            len(self.failures[fail_key])
            + len(self.reservations[reservation_key])
        )

    def _retry_after(self, fail_key, reservation_key, window_ms):
        expiry_times = [
            score + window_ms
            for score in self.failures[fail_key].values()
        ] + list(self.reservations[reservation_key].values())
        if not expiry_times:
            return 1
        return max(
            1,
            math.ceil((min(expiry_times) - self.now_ms) / 1000),
        )

    def _reserve(self, keys, args):
        request_id, limit, window_ms, reservation_ms = args
        limit = int(limit)
        window_ms = int(window_ms)
        reservation_ms = int(reservation_ms)
        self._prune(keys[0], keys[2], window_ms)
        self._prune(keys[1], keys[3], window_ms)
        if self._count(keys[0], keys[2]) >= limit:
            return [0, self._retry_after(keys[0], keys[2], window_ms)]
        if self._count(keys[1], keys[3]) >= limit:
            return [0, self._retry_after(keys[1], keys[3], window_ms)]
        expires_at = self.now_ms + reservation_ms
        self.reservations[keys[2]][request_id] = expires_at
        self.reservations[keys[3]][request_id] = expires_at
        return [1, 0]

    def _record_failure(self, keys, args):
        request_id, limit, window_ms, _reservation_ms = args
        limit = int(limit)
        window_ms = int(window_ms)
        self._prune(keys[0], keys[2], window_ms)
        self._prune(keys[1], keys[3], window_ms)
        self.reservations[keys[2]].pop(request_id, None)
        self.reservations[keys[3]].pop(request_id, None)
        if self._count(keys[0], keys[2]) >= limit:
            return [0, self._retry_after(keys[0], keys[2], window_ms)]
        if self._count(keys[1], keys[3]) >= limit:
            return [0, self._retry_after(keys[1], keys[3], window_ms)]
        self.failures[keys[0]][request_id] = self.now_ms
        self.failures[keys[1]][request_id] = self.now_ms
        if len(self.failures[keys[0]]) >= limit:
            return [0, self._retry_after(keys[0], keys[2], window_ms)]
        if len(self.failures[keys[1]]) >= limit:
            return [0, self._retry_after(keys[1], keys[3], window_ms)]
        return [1, 0]

    def _finalize_success(self, keys, args):
        request_id, window_ms = args
        self._prune(keys[0], keys[2], int(window_ms))
        self._prune(keys[1], keys[3], int(window_ms))
        self.reservations[keys[2]].pop(request_id, None)
        self.reservations[keys[3]].pop(request_id, None)
        self.failures[keys[0]].clear()
        return 1

    def _release(self, keys, args):
        request_id, window_ms = args
        self._prune(keys[0], keys[2], int(window_ms))
        self._prune(keys[1], keys[3], int(window_ms))
        self.reservations[keys[2]].pop(request_id, None)
        self.reservations[keys[3]].pop(request_id, None)
        return 1

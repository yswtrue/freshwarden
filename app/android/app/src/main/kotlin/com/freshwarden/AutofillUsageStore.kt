package com.freshwarden

import android.content.Context

/**
 * App-private non-secret store for Android AutoFill last-used timestamps.
 *
 * Security invariants:
 * - Never writes to `vault.db` (preserves strict read-only `AutofillService` / `fw-ffi`).
 * - Stores strictly `(accountId, cipherId) -> epochMs` with zero credentials, URLs, or logging.
 * - Pending keys are drained by the Flutter app into `fw-core`'s SQLite `cipher_usage` table
 *   while cached timestamps keep consecutive autofills sorted immediately.
 */
class AutofillUsageStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(
        PREFS_NAME,
        Context.MODE_PRIVATE,
    )

    fun recordUse(accountId: String, cipherId: String, usedAtMs: Long) {
        if (accountId.isEmpty() || cipherId.isEmpty() || usedAtMs <= 0L) return
        synchronized(storeLock) {
            val key = entryKey(accountId, cipherId)
            val existing = prefs.getLong(cachedPrefKey(key), 0L)
            val next = maxOf(existing, usedAtMs)
            val pending = HashSet(prefs.getStringSet(PENDING_KEYS, emptySet()).orEmpty())
            pending.add(key)
            prefs.edit()
                .putLong(cachedPrefKey(key), next)
                .putStringSet(PENDING_KEYS, pending)
                .apply()
        }
    }

    fun getLastUsedUtc(accountId: String, cipherId: String): Long? {
        if (accountId.isEmpty() || cipherId.isEmpty()) return null
        val key = cachedPrefKey(entryKey(accountId, cipherId))
        if (!prefs.contains(key)) return null
        return prefs.getLong(key, 0L).takeIf { it > 0L }
    }

    fun drainPending(accountId: String? = null): List<Map<String, Any>> {
        synchronized(storeLock) {
            val pending = prefs.getStringSet(PENDING_KEYS, emptySet()).orEmpty().toList()
            if (pending.isEmpty()) return emptyList()

            val filterAccountId = accountId?.takeIf { it.isNotEmpty() }
            val now = System.currentTimeMillis()
            val cutoff = now - RETENTION_MS
            val drained = ArrayList<Map<String, Any>>(pending.size)
            val remaining = HashSet<String>()

            for (rawKey in pending) {
                val sep = rawKey.indexOf('|')
                if (sep <= 0 || sep >= rawKey.length - 1) continue
                val entryAccountId = rawKey.substring(0, sep)
                val cipherId = rawKey.substring(sep + 1)
                if (filterAccountId != null && entryAccountId != filterAccountId) {
                    remaining.add(rawKey)
                    continue
                }
                val ts = prefs.getLong(cachedPrefKey(rawKey), 0L)
                if (ts > 0L) {
                    drained.add(
                        mapOf(
                            "accountId" to entryAccountId,
                            "cipherId" to cipherId,
                            "usedAtMs" to ts,
                        ),
                    )
                }
            }

            val editor = prefs.edit()
            if (remaining.isEmpty()) {
                editor.remove(PENDING_KEYS)
            } else {
                editor.putStringSet(PENDING_KEYS, remaining)
            }

            // Prune stale cached timestamps older than 90 days to bound SharedPreferences size.
            for ((prefKey, value) in prefs.all) {
                if (prefKey.startsWith(CACHE_PREFIX) && value is Long && value < cutoff) {
                    editor.remove(prefKey)
                }
            }
            editor.apply()
            return drained
        }
    }

    private fun entryKey(accountId: String, cipherId: String): String = "$accountId|$cipherId"

    private fun cachedPrefKey(entryKey: String): String = "$CACHE_PREFIX$entryKey"

    companion object {
        private val storeLock = Any()
        private const val PREFS_NAME = "freshwarden_autofill_usage"
        private const val PENDING_KEYS = "pending_keys"
        private const val CACHE_PREFIX = "used_"
        private const val RETENTION_MS = 90L * 24L * 60L * 60L * 1000L
    }
}

package org.nexus.android.bridge

import kotlinx.coroutines.CancellationException

/**
 * Executes a best-effort cleanup or notification block, swallowing non-cancellation
 * failures while preserving structured coroutine cancellation (`CancellationException`)
 * and returning `Unit` cleanly under Kotlin 2.5 return-value checking.
 */
inline fun ignoreFailure(block: () -> Unit) {
    try {
        block()
    } catch (ce: CancellationException) {
        throw ce
    } catch (_: Throwable) {
    }
}

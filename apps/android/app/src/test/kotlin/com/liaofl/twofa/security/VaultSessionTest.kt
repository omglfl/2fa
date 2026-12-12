package com.liaofl.twofa.security

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultSessionTest {
    @Test
    fun sessionBoundEffectsStopImmediatelyWhenLocked() = runBlocking {
        val session = VaultSession(coroutineContext)
        session.unlock()
        val started = CompletableDeferred<Unit>()
        val stopped = CompletableDeferred<Unit>()
        val effect = launch {
            session.run {
                started.complete(Unit)
                try { awaitCancellation() } finally { stopped.complete(Unit) }
            }
        }
        started.await()
        session.lock()
        stopped.await()
        effect.join()
        assertTrue(effect.isCancelled)
    }

    @Test
    fun disposedEffectCancelsItsSessionTaskWithoutEndingOtherSessionWork() = runBlocking {
        val session = VaultSession(coroutineContext)
        session.unlock()
        val started = CompletableDeferred<Unit>()
        val stopped = CompletableDeferred<Unit>()
        val effect = launch {
            session.run {
                started.complete(Unit)
                try { awaitCancellation() } finally { stopped.complete(Unit) }
            }
        }
        started.await()
        effect.cancelAndJoin()
        stopped.await()
        assertTrue(session.isCurrent(session.generation))
        session.lock()
    }

    @Test
    fun deviceCredentialResultWaitsForForegroundAndCanOnlyBeConsumedOnce() {
        val request = AppUnlockRequest()
        val token = request.begin()
        request.accept(token)
        assertFalse(request.consumeInForeground(false))
        assertTrue(request.consumeInForeground(true))
        assertFalse(request.consumeInForeground(true))
    }

    @Test
    fun canceledOrExpiredAuthenticationCannotUnlockAnotherSession() {
        var now = 0L
        val request = AppUnlockRequest { now }
        val oldToken = request.begin()
        request.cancel()
        request.begin()
        request.accept(oldToken)
        assertFalse(request.consumeInForeground(true))

        val newToken = request.begin()
        now += 5 * 60 * 1_000L
        request.accept(newToken)
        assertFalse(request.consumeInForeground(true))
        assertFalse(request.isPending)
    }

    @Test
    fun lockCancelsDownloadsAndRejectsCallbacksEvenAfterAnotherUnlock() = runBlocking {
        val session = VaultSession(coroutineContext)
        session.unlock()
        val token = session.generation
        val oldScope = session.scope
        val canceled = CompletableDeferred<Unit>()
        val download = oldScope.launch(start = CoroutineStart.UNDISPATCHED) {
            try { awaitCancellation() } finally { canceled.complete(Unit) }
        }
        session.lock()
        canceled.await()
        download.join()
        assertTrue(download.isCancelled)
        assertFalse(session.isCurrent(token))

        session.unlock()
        assertFalse(session.isCurrent(token))
        assertTrue(session.isCurrent(session.generation))
        assertTrue(oldScope.launch { error("旧回调不应运行") }.isCancelled)
        session.lock()
    }
}

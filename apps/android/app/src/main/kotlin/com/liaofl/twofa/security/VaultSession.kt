package com.liaofl.twofa.security

import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async

/** 锁定使旧会话的任务和认证凭据失效；解锁只创建新的任务域。 */
internal class VaultSession(private val parentContext: CoroutineContext) {
    var generation: Long = 0
        private set
    private var job = SupervisorJob(parentContext[Job]).apply { cancel() }
    val scope: CoroutineScope get() = CoroutineScope(parentContext + job)

    fun lock() {
        generation += 1
        job.cancel()
    }

    fun unlock() {
        lock()
        job = SupervisorJob(parentContext[Job])
    }

    fun isCurrent(token: Long): Boolean = job.isActive && token == generation

    // Compose effect 的生命周期和解锁会话任一结束，都必须取消实际工作的子任务。
    suspend fun run(block: suspend CoroutineScope.() -> Unit) {
        val task = scope.async(block = block)
        try { task.await() } finally { task.cancel() }
    }
}

/** 系统凭据页面可以暂时覆盖 App；认证结果只能由仍有效的请求在前台消费。 */
internal class AppUnlockRequest(private val nowMillis: () -> Long = { System.nanoTime() / 1_000_000 }) {
    private var generation = 0L
    private var startedAt = 0L
    private var active = false
    private var authenticated = false

    fun begin(): Long {
        cancel()
        active = true
        startedAt = nowMillis()
        return generation
    }

    fun cancel() {
        generation += 1
        active = false
        authenticated = false
    }

    fun isCurrent(token: Long): Boolean =
        active && token == generation && nowMillis() - startedAt < 5 * 60 * 1_000L

    val isPending: Boolean get() = isCurrent(generation)

    fun accept(token: Long) {
        if (isCurrent(token)) authenticated = true
    }

    fun consumeInForeground(isForeground: Boolean): Boolean {
        if (!isForeground || !isCurrent(generation) || !authenticated) return false
        cancel()
        return true
    }
}

package com.liaofl.twofa.security

import android.content.ClipData
import android.content.ClipboardManager
import android.os.Looper
import com.liaofl.twofa.SensitiveClipboard
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [29], manifest = Config.NONE)
class SensitiveClipboardTest {
    @Test
    fun cleanupHonorsNewerCopiesAndIdenticalTextFromOtherApps() {
        val context = RuntimeEnvironment.getApplication()
        val clipboard = requireNotNull(context.getSystemService(ClipboardManager::class.java))
        val main = shadowOf(Looper.getMainLooper())
        assertTrue(SensitiveClipboard.copy(context, "2FA", "123456"))
        assertTrue(clipboard.primaryClipDescription!!.extras!!.getBoolean("android.content.extra.IS_SENSITIVE"))
        main.idleFor(10, TimeUnit.SECONDS)
        assertTrue(SensitiveClipboard.copy(context, "2FA", "123456"))
        main.idleFor(21, TimeUnit.SECONDS)
        assertTrue(clipboard.hasPrimaryClip())
        main.idleFor(10, TimeUnit.SECONDS)
        assertFalse(clipboard.hasPrimaryClip())

        assertTrue(SensitiveClipboard.copy(context, "2FA", "123456"))
        clipboard.setPrimaryClip(ClipData.newPlainText("Other", "123456"))
        main.idleFor(31, TimeUnit.SECONDS)
        assertEquals("Other", clipboard.primaryClipDescription?.label)
    }
}

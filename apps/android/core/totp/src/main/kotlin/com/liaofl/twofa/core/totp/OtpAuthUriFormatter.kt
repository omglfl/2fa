package com.liaofl.twofa.core.totp

import java.net.URLEncoder

object OtpAuthUriFormatter {
    fun format(account: TotpAccount): String {
        val typePath = account.type.name.lowercase()
        val label = encodeUriComponent("${account.issuer.trim()}:${account.accountName.trim()}")
        val query = buildList {
            add("secret=${encodeUriComponent(Base32.encode(account.secret).trimEnd('='))}")
            add("issuer=${encodeUriComponent(account.issuer.trim())}")
            when (account.type) {
                OtpType.TOTP -> {
                    add("algorithm=${account.algorithm.name}")
                    add("digits=${account.digits}")
                    add("period=${account.periodSeconds}")
                }

                OtpType.HOTP -> {
                    add("algorithm=${account.algorithm.name}")
                    add("digits=${account.digits}")
                    add("counter=${account.counter}")
                }

                OtpType.STEAM -> Unit
            }
        }.joinToString("&")

        return "otpauth://$typePath/$label?$query"
    }

    private fun encodeUriComponent(value: String): String =
        URLEncoder.encode(value, Charsets.UTF_8.name())
            .replace("+", "%20")
            .replace("%7E", "~")
}

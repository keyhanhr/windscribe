package com.keyhan.windscribetester

data class ServerTarget(
    val name: String,
    val region: String,
    val hostname: String,
    val usaPriority: Int = 99
) {
    val isUsa: Boolean
        get() = usaPriority in 1..3
}

enum class TlsStatus {
    OK,
    TLS_RESP,
    BLOCKED,
    TIMEOUT
}

data class ProbeResult(
    val target: ServerTarget,
    val dnsIp: String? = null,
    val tcp443Ms: Long? = null,
    val tls443Ms: Long? = null,
    val tls443Status: TlsStatus = TlsStatus.TIMEOUT,
    val tcp80Ms: Long? = null,
    val tcp1194Ms: Long? = null,
    val bestMs: Long? = null,
    val recommendation: String = "Blocked / Unreachable",
    val isReachable: Boolean = false
)

val DEFAULT_SERVERS = listOf(
    ServerTarget("US East", "USA (Priority 1)", "us-east.windscribe.com", usaPriority = 1),
    ServerTarget("US Central", "USA (Priority 2)", "us-central.windscribe.com", usaPriority = 2),
    ServerTarget("US West", "USA (Priority 3)", "us-west.windscribe.com", usaPriority = 3),
    ServerTarget("Switzerland", "Europe", "ch.windscribe.com", usaPriority = 10),
    ServerTarget("Germany", "Europe", "de.windscribe.com", usaPriority = 20),
    ServerTarget("Netherlands", "Europe", "nl.windscribe.com", usaPriority = 21),
    ServerTarget("UK", "Europe", "uk.windscribe.com", usaPriority = 22),
    ServerTarget("France", "Europe", "fr.windscribe.com", usaPriority = 23),
    ServerTarget("Canada East", "North America", "ca.windscribe.com", usaPriority = 30),
    ServerTarget("Canada West", "North America", "ca-west.windscribe.com", usaPriority = 31),
    ServerTarget("Norway", "Europe", "no.windscribe.com", usaPriority = 40),
    ServerTarget("Romania", "Europe", "ro.windscribe.com", usaPriority = 41),
    ServerTarget("Hong Kong", "Asia", "hk.windscribe.com", usaPriority = 50),
    ServerTarget("Turkey", "Europe / Asia", "tr.windscribe.com", usaPriority = 51)
)

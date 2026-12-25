package com.keyhan.windscribetester

val CORE_PORTS = listOf(443, 8443, 80, 587, 1194)

val ALL_WINDSCRIBE_PORTS = listOf(
    443, 8443, 80, 587, 1194,
    8080, 21, 22, 123, 143, 3306, 54783
)

data class ServerTarget(
    val name: String,
    val region: String,
    val hostname: String,
    val usaPriority: Int = 99,
    val isMyPlan: Boolean = false
) {
    val isUsa: Boolean
        get() = usaPriority in 1..3
}

data class ExpandedTarget(
    val target: ServerTarget,
    val resolvedIp: String,
    val nodeIndex: Int,
    val nodeTotal: Int
)

enum class TlsStatus {
    OK,
    TLS_RESP,
    BLOCKED,
    TIMEOUT
}

data class ProbeResult(
    val target: ServerTarget,
    val dnsIp: String? = null,
    val nodeIndex: Int = 1,
    val nodeTotal: Int = 1,
    val openPorts: Map<Int, Long> = emptyMap(),
    val tls443Ms: Long? = null,
    val tls443Status: TlsStatus = TlsStatus.BLOCKED,
    val tls8443Ms: Long? = null,
    val tls8443Status: TlsStatus = TlsStatus.BLOCKED,
    val bestMs: Long? = null,
    val recommendation: String = "Blocked / Unreachable",
    val isReachable: Boolean = false
) {
    val hasTlsOpen: Boolean
        get() = tls443Status == TlsStatus.OK ||
            tls443Status == TlsStatus.TLS_RESP ||
            tls8443Status == TlsStatus.OK ||
            tls8443Status == TlsStatus.TLS_RESP
}

val DEFAULT_SERVERS = listOf(
    // My Plan (Free + Purchased: 14 regions)
    ServerTarget("US East", "USA (Priority 1)", "us-east.windscribe.com", usaPriority = 1, isMyPlan = true),
    ServerTarget("US Central", "USA (Priority 2)", "us-central.windscribe.com", usaPriority = 2, isMyPlan = true),
    ServerTarget("US West", "USA (Priority 3)", "us-west.windscribe.com", usaPriority = 3, isMyPlan = true),
    ServerTarget("Switzerland", "Europe", "ch.windscribe.com", usaPriority = 10, isMyPlan = true),
    ServerTarget("Germany", "Europe", "de.windscribe.com", usaPriority = 20, isMyPlan = true),
    ServerTarget("Netherlands", "Europe", "nl.windscribe.com", usaPriority = 21, isMyPlan = true),
    ServerTarget("UK", "Europe", "uk.windscribe.com", usaPriority = 22, isMyPlan = true),
    ServerTarget("France", "Europe", "fr.windscribe.com", usaPriority = 23, isMyPlan = true),
    ServerTarget("Canada East", "North America", "ca.windscribe.com", usaPriority = 30, isMyPlan = true),
    ServerTarget("Canada West", "North America", "ca-west.windscribe.com", usaPriority = 31, isMyPlan = true),
    ServerTarget("Norway", "Europe", "no.windscribe.com", usaPriority = 40, isMyPlan = true),
    ServerTarget("Romania", "Europe", "ro.windscribe.com", usaPriority = 41, isMyPlan = true),
    ServerTarget("Hong Kong", "Asia", "hk.windscribe.com", usaPriority = 50, isMyPlan = true),
    ServerTarget("Turkey", "Europe / Asia", "tr.windscribe.com", usaPriority = 51, isMyPlan = true),

    // Additional Verified Regions (52 more = 66 total)
    ServerTarget("Sweden", "Europe", "se.windscribe.com"),
    ServerTarget("Denmark", "Europe", "dk.windscribe.com"),
    ServerTarget("Finland", "Europe", "fi.windscribe.com"),
    ServerTarget("Italy", "Europe", "it.windscribe.com"),
    ServerTarget("Spain", "Europe", "es.windscribe.com"),
    ServerTarget("Portugal", "Europe", "pt.windscribe.com"),
    ServerTarget("Austria", "Europe", "at.windscribe.com"),
    ServerTarget("Belgium", "Europe", "be.windscribe.com"),
    ServerTarget("Czechia", "Europe", "cz.windscribe.com"),
    ServerTarget("Poland", "Europe", "pl.windscribe.com"),
    ServerTarget("Ireland", "Europe", "ie.windscribe.com"),
    ServerTarget("Hungary", "Europe", "hu.windscribe.com"),
    ServerTarget("Greece", "Europe", "gr.windscribe.com"),
    ServerTarget("Bulgaria", "Europe", "bg.windscribe.com"),
    ServerTarget("Ukraine", "Europe", "ua.windscribe.com"),
    ServerTarget("Albania", "Europe", "al.windscribe.com"),
    ServerTarget("Bosnia", "Europe", "ba.windscribe.com"),
    ServerTarget("Croatia", "Europe", "hr.windscribe.com"),
    ServerTarget("Estonia", "Europe", "ee.windscribe.com"),
    ServerTarget("Latvia", "Europe", "lv.windscribe.com"),
    ServerTarget("Lithuania", "Europe", "lt.windscribe.com"),
    ServerTarget("Moldova", "Europe", "md.windscribe.com"),
    ServerTarget("Serbia", "Europe", "rs.windscribe.com"),
    ServerTarget("Slovakia", "Europe", "sk.windscribe.com"),
    ServerTarget("Slovenia", "Europe", "si.windscribe.com"),
    ServerTarget("Iceland", "Europe", "is.windscribe.com"),
    ServerTarget("Luxembourg", "Europe", "lu.windscribe.com"),
    ServerTarget("Cyprus", "Europe / Middle East", "cy.windscribe.com"),
    ServerTarget("Georgia", "Europe / Caucasus", "ge.windscribe.com"),
    ServerTarget("Singapore", "Asia", "sg.windscribe.com"),
    ServerTarget("Japan", "Asia", "jp.windscribe.com"),
    ServerTarget("South Korea", "Asia", "kr.windscribe.com"),
    ServerTarget("Taiwan", "Asia", "tw.windscribe.com"),
    ServerTarget("Malaysia", "Asia", "my.windscribe.com"),
    ServerTarget("Thailand", "Asia", "th.windscribe.com"),
    ServerTarget("Vietnam", "Asia", "vn.windscribe.com"),
    ServerTarget("Philippines", "Asia", "ph.windscribe.com"),
    ServerTarget("Indonesia", "Asia", "id.windscribe.com"),
    ServerTarget("India", "Asia", "in.windscribe.com"),
    ServerTarget("UAE", "Middle East", "ae.windscribe.com"),
    ServerTarget("Israel", "Middle East", "il.windscribe.com"),
    ServerTarget("Australia", "Oceania", "au.windscribe.com"),
    ServerTarget("New Zealand", "Oceania", "nz.windscribe.com"),
    ServerTarget("South Africa", "Africa", "za.windscribe.com"),
    ServerTarget("Brazil", "South America", "br.windscribe.com"),
    ServerTarget("Mexico", "North America", "mx.windscribe.com"),
    ServerTarget("Argentina", "South America", "ar.windscribe.com"),
    ServerTarget("Chile", "South America", "cl.windscribe.com"),
    ServerTarget("Colombia", "South America", "co.windscribe.com"),
    ServerTarget("Peru", "South America", "pe.windscribe.com"),
    ServerTarget("Panama", "Central America", "pa.windscribe.com"),
    ServerTarget("Ecuador", "South America", "ec.windscribe.com")
)

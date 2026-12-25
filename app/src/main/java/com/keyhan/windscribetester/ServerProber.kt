package com.keyhan.windscribetester

import android.os.SystemClock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object ServerProber {
    private const val TCP_TIMEOUT_MS = 2200
    private const val TLS_TIMEOUT_MS = 2800

    /**
     * Resolves all IPv4 addresses for each region hostname.
     * [maxIpsPerHost] == 0 means keep ALL resolved IPs.
     */
    suspend fun expandTargets(
        targets: List<ServerTarget>,
        maxIpsPerHost: Int
    ): Pair<List<ExpandedTarget>, List<ProbeResult>> = withContext(Dispatchers.IO) {
        val semaphore = Semaphore(12)
        val expandedList = mutableListOf<ExpandedTarget>()
        val failedDns = mutableListOf<ProbeResult>()

        val resolved = coroutineScope {
            targets.map { target ->
                async {
                    semaphore.withPermit {
                        try {
                            val ips = InetAddress.getAllByName(target.hostname)
                                .filterIsInstance<Inet4Address>()
                                .mapNotNull { it.hostAddress }
                                .distinct()
                                .sorted()
                            if (ips.isEmpty()) {
                                target to emptyList<String>()
                            } else {
                                target to ips
                            }
                        } catch (_: UnknownHostException) {
                            target to null
                        } catch (_: Exception) {
                            target to null
                        }
                    }
                }
            }.awaitAll()
        }

        for ((target, ips) in resolved) {
            if (ips == null || ips.isEmpty()) {
                failedDns.add(
                    ProbeResult(
                        target = target,
                        dnsIp = null,
                        tls443Status = TlsStatus.BLOCKED,
                        tls8443Status = TlsStatus.BLOCKED,
                        recommendation = if (ips == null) {
                            "DNS Failed (try DoH or VPN DNS)"
                        } else {
                            "No IPv4 Records Found"
                        },
                        isReachable = false
                    )
                )
                continue
            }

            val chosen = if (maxIpsPerHost > 0) ips.take(maxIpsPerHost) else ips
            val total = chosen.size
            chosen.forEachIndexed { idx, ip ->
                expandedList.add(
                    ExpandedTarget(
                        target = target,
                        resolvedIp = ip,
                        nodeIndex = idx + 1,
                        nodeTotal = total
                    )
                )
            }
        }

        expandedList to failedDns
    }

    suspend fun probeExpandedTarget(
        expanded: ExpandedTarget,
        ports: List<Int>
    ): ProbeResult = withContext(Dispatchers.IO) {
        val target = expanded.target
        val ip = expanded.resolvedIp

        // Probe all requested TCP ports in parallel so 12 ports take ~2.2s total.
        val tcpResults = coroutineScope {
            ports.map { port ->
                async { port to probeTcp(ip, port, TCP_TIMEOUT_MS) }
            }.awaitAll()
        }

        val openPorts = LinkedHashMap<Int, Long>()
        for ((port, ms) in tcpResults) {
            if (ms != null) {
                openPorts[port] = ms
            }
        }

        // Run TLS handshake probes on 443 and 8443 in parallel when open.
        val (tls443Pair, tls8443Pair) = coroutineScope {
            val d443 = async {
                if (openPorts.containsKey(443)) {
                    probeTls(ip, target.hostname, 443, TLS_TIMEOUT_MS)
                } else {
                    TlsStatus.BLOCKED to null
                }
            }
            val d8443 = async {
                if (openPorts.containsKey(8443)) {
                    probeTls(ip, target.hostname, 8443, TLS_TIMEOUT_MS)
                } else {
                    TlsStatus.BLOCKED to null
                }
            }
            d443.await() to d8443.await()
        }

        val (tls443Status, tls443Ms) = tls443Pair
        val (tls8443Status, tls8443Ms) = tls8443Pair

        val tls443Open = tls443Status == TlsStatus.OK || tls443Status == TlsStatus.TLS_RESP
        val tls8443Open = tls8443Status == TlsStatus.OK || tls8443Status == TlsStatus.TLS_RESP

        val bestMs = when {
            tls443Ms != null && tls443Open -> tls443Ms
            tls8443Ms != null && tls8443Open -> tls8443Ms
            tls443Open && openPorts.containsKey(443) -> openPorts[443]
            tls8443Open && openPorts.containsKey(8443) -> openPorts[8443]
            else -> openPorts.values.minOrNull()
        }

        val isReachable = openPorts.isNotEmpty()
        val recommendations = mutableListOf<String>()

        when {
            tls443Open -> recommendations.add("Stealth:443 / WStunnel:443 / TCP:443")
            openPorts.containsKey(443) -> recommendations.add("TCP:443 (TLS DPI?)")
        }

        when {
            tls8443Open -> recommendations.add("Stealth:8443 / WStunnel:8443")
            openPorts.containsKey(8443) -> recommendations.add("Stealth:8443")
        }

        val altStealthPorts = openPorts.keys.filter { it != 443 && it != 8443 && it != 1194 }
        for (port in altStealthPorts.take(4)) {
            recommendations.add("Stealth/TCP:$port")
        }

        if (openPorts.containsKey(1194)) {
            recommendations.add("TCP:1194")
        }

        val recommendationText = if (recommendations.isEmpty()) {
            "Blocked / Unreachable"
        } else {
            recommendations.joinToString("  |  ")
        }

        ProbeResult(
            target = target,
            dnsIp = ip,
            nodeIndex = expanded.nodeIndex,
            nodeTotal = expanded.nodeTotal,
            openPorts = openPorts,
            tls443Ms = tls443Ms,
            tls443Status = tls443Status,
            tls8443Ms = tls8443Ms,
            tls8443Status = tls8443Status,
            bestMs = bestMs,
            recommendation = recommendationText,
            isReachable = isReachable
        )
    }

    private fun probeTcp(ip: String, port: Int, timeoutMs: Int): Long? {
        val socket = Socket()
        return try {
            val start = SystemClock.elapsedRealtime()
            socket.connect(InetSocketAddress(ip, port), timeoutMs)
            SystemClock.elapsedRealtime() - start
        } catch (_: IOException) {
            null
        } catch (_: Exception) {
            null
        } finally {
            try {
                socket.close()
            } catch (_: IOException) {
            }
        }
    }

    private fun probeTls(ip: String, hostname: String, port: Int, timeoutMs: Int): Pair<TlsStatus, Long?> {
        var plainSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        return try {
            val start = SystemClock.elapsedRealtime()
            plainSocket = Socket()
            plainSocket.connect(InetSocketAddress(ip, port), timeoutMs)
            plainSocket.soTimeout = timeoutMs

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = factory.createSocket(plainSocket, hostname, port, true) as SSLSocket
            sslSocket.soTimeout = timeoutMs
            sslSocket.startHandshake()

            val elapsed = SystemClock.elapsedRealtime() - start
            TlsStatus.OK to elapsed
        } catch (_: SocketTimeoutException) {
            TlsStatus.TIMEOUT to null
        } catch (e: SSLHandshakeException) {
            val msg = (e.message ?: "").lowercase()
            if (msg.contains("reset") || msg.contains("closed") || msg.contains("terminated")) {
                TlsStatus.BLOCKED to null
            } else {
                // Server responded with a TLS alert / certificate mismatch — path is open.
                TlsStatus.TLS_RESP to null
            }
        } catch (_: SSLException) {
            TlsStatus.BLOCKED to null
        } catch (_: IOException) {
            TlsStatus.BLOCKED to null
        } catch (_: Exception) {
            TlsStatus.TIMEOUT to null
        } finally {
            try {
                sslSocket?.close()
            } catch (_: IOException) {
            }
            try {
                plainSocket?.close()
            } catch (_: IOException) {
            }
        }
    }
}

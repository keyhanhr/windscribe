package com.keyhan.windscribetester

import android.os.SystemClock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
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
    private const val TCP_443_TIMEOUT_MS = 3500
    private const val TLS_443_TIMEOUT_MS = 4000
    private const val FALLBACK_TCP_TIMEOUT_MS = 2500

    suspend fun probeServer(target: ServerTarget): ProbeResult = withContext(Dispatchers.IO) {
        val ip = try {
            InetAddress.getByName(target.hostname).hostAddress
        } catch (_: UnknownHostException) {
            return@withContext ProbeResult(
                target = target,
                dnsIp = null,
                tls443Status = TlsStatus.BLOCKED,
                recommendation = "DNS Failed (try DoH or VPN DNS)",
                isReachable = false
            )
        } catch (_: Exception) {
            return@withContext ProbeResult(
                target = target,
                dnsIp = null,
                tls443Status = TlsStatus.TIMEOUT,
                recommendation = "DNS Lookup Error",
                isReachable = false
            )
        }

        val tcp443Ms = probeTcp(ip, 443, TCP_443_TIMEOUT_MS)
        val (tlsStatus, tlsMs) = if (tcp443Ms != null) {
            probeTls(ip, target.hostname, 443, TLS_443_TIMEOUT_MS)
        } else {
            TlsStatus.BLOCKED to null
        }
        val tcp80Ms = probeTcp(ip, 80, FALLBACK_TCP_TIMEOUT_MS)
        val tcp1194Ms = probeTcp(ip, 1194, FALLBACK_TCP_TIMEOUT_MS)

        val candidates = listOfNotNull(tlsMs, tcp443Ms, tcp80Ms, tcp1194Ms)
        val bestMs = when {
            tlsMs != null && (tlsStatus == TlsStatus.OK || tlsStatus == TlsStatus.TLS_RESP) -> tlsMs
            tcp443Ms != null -> tcp443Ms
            else -> candidates.minOrNull()
        }

        val isReachable = bestMs != null
        val recommendations = mutableListOf<String>()
        when {
            tlsStatus == TlsStatus.OK || tlsStatus == TlsStatus.TLS_RESP -> {
                recommendations.add("Stealth:443 / WStunnel:443 / TCP:443")
            }
            tcp443Ms != null -> {
                recommendations.add("TCP:443 (TLS DPI possible)")
            }
        }
        if (tcp80Ms != null) {
            recommendations.add("TCP:80 / Stealth:80")
        }
        if (tcp1194Ms != null) {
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
            tcp443Ms = tcp443Ms,
            tls443Ms = tlsMs,
            tls443Status = tlsStatus,
            tcp80Ms = tcp80Ms,
            tcp1194Ms = tcp1194Ms,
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

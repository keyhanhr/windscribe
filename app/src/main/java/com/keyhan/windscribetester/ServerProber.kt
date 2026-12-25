package com.keyhan.windscribetester

import android.os.SystemClock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object ServerProber {
    private const val IKEV2_TIMEOUT_MS = 2500
    private const val STEALTH_TLS_TIMEOUT_MS = 2600
    private const val TCP_TIMEOUT_MS = 2200
    private const val CHUNK_SIZE = 3
    private const val CHUNK_DELAY_MS = 60L

    private val random = SecureRandom()

    suspend fun probeDatacenter(
        target: DatacenterTarget,
        stealthPortList: List<Int>,
        tcpPortList: List<Int>
    ): DatacenterResult = withContext(Dispatchers.IO) {
        val node = target.nodes.first()

        // 1. Real RFC 7296 IKE_SA_INIT UDP 500 probe on node.ip
        val ikev2Ms = probeIkev2(node.ip, IKEV2_TIMEOUT_MS)

        // 2. Real TLS handshake Stealth probes on node.ip3 (paced in small chunks)
        val stealthOpen = LinkedHashMap<Int, Long>()
        for (chunk in stealthPortList.chunked(CHUNK_SIZE)) {
            val hits = coroutineScope {
                chunk.map { port ->
                    async { port to probeStealthTls(node.ip3, node.hostname, port, STEALTH_TLS_TIMEOUT_MS) }
                }.awaitAll()
            }
            for ((port, ms) in hits) {
                if (ms != null) stealthOpen[port] = ms
            }
            delay(CHUNK_DELAY_MS)
        }

        // 3. WStunnel : 443 reuses ip3:443 TLS result (no duplicate hit)
        val wstunnelMs = if (stealthPortList.contains(443)) {
            stealthOpen[443]
        } else {
            probeStealthTls(node.ip3, node.hostname, 443, STEALTH_TLS_TIMEOUT_MS)
        }

        // 4. OpenVPN TCP probes on node.ip2 (paced in small chunks)
        val tcpOpen = LinkedHashMap<Int, Long>()
        for (chunk in tcpPortList.chunked(CHUNK_SIZE)) {
            val hits = coroutineScope {
                chunk.map { port ->
                    async { port to probeTcp(node.ip2, port, TCP_TIMEOUT_MS) }
                }.awaitAll()
            }
            for ((port, ms) in hits) {
                if (ms != null) tcpOpen[port] = ms
            }
            delay(CHUNK_DELAY_MS)
        }

        // Prefer verified IKEv2 / Stealth / WStunnel hits before raw TCP.
        val primaryHits = mutableListOf<ProtocolPortHit>()
        if (ikev2Ms != null) {
            primaryHits.add(ProtocolPortHit("IKEv2", 500, ikev2Ms))
        }
        for ((port, ms) in stealthOpen) {
            primaryHits.add(ProtocolPortHit("Stealth", port, ms))
        }
        if (wstunnelMs != null) {
            primaryHits.add(ProtocolPortHit("WStunnel", 443, wstunnelMs))
        }

        val tcpHits = tcpOpen.map { (port, ms) -> ProtocolPortHit("TCP", port, ms) }

        val bestHit = primaryHits.minByOrNull { it.rttMs } ?: tcpHits.minByOrNull { it.rttMs }

        DatacenterResult(
            target = target,
            node = node,
            ikev2Ms = ikev2Ms,
            stealthPorts = stealthOpen,
            wstunnelMs = wstunnelMs,
            tcpPorts = tcpOpen,
            bestHit = bestHit,
            isReachable = bestHit != null
        )
    }

    /**
     * Sends a minimal RFC 7296 IKE_SA_INIT packet to UDP port 500 and validates
     * that the reply matches our random 8-byte Initiator SPI.
     */
    private fun probeIkev2(ip: String, timeoutMs: Int): Long? {
        var socket: DatagramSocket? = null
        return try {
            val spi = ByteArray(8).also { random.nextBytes(it) }
            val keData = ByteArray(256).also { random.nextBytes(it) }
            val nonceData = ByteArray(32).also { random.nextBytes(it) }

            val propBody = ByteBuffer.allocate(36).apply {
                // Transform 1: ENCR_AES_CBC (12), key length 256
                put(3); put(0); putShort(12); put(1); put(0); putShort(12); putShort(0x800e.toShort()); putShort(256)
                // Transform 2: PRF_HMAC_SHA2_256 (5)
                put(3); put(0); putShort(8); put(2); put(0); putShort(5)
                // Transform 3: INTEG_AUTH_HMAC_SHA2_256_128 (12)
                put(3); put(0); putShort(8); put(3); put(0); putShort(12)
                // Transform 4: DH_GROUP_14 (14)
                put(0); put(0); putShort(8); put(4); put(0); putShort(14)
            }.array()

            val prop = ByteBuffer.allocate(8 + propBody.size).apply {
                put(0); put(0); putShort((8 + propBody.size).toShort())
                put(1); put(1); put(0); put(4)
                put(propBody)
            }.array()

            val sa = ByteBuffer.allocate(4 + prop.size).apply {
                put(34); put(0); putShort((4 + prop.size).toShort())
                put(prop)
            }.array()

            val ke = ByteBuffer.allocate(8 + keData.size).apply {
                put(40); put(0); putShort((8 + keData.size).toShort())
                putShort(14); putShort(0)
                put(keData)
            }.array()

            val nonce = ByteBuffer.allocate(4 + nonceData.size).apply {
                put(0); put(0); putShort((4 + nonceData.size).toShort())
                put(nonceData)
            }.array()

            val bodyLen = sa.size + ke.size + nonce.size
            val packetBytes = ByteBuffer.allocate(28 + bodyLen).apply {
                put(spi)
                putLong(0L) // responder SPI
                put(33)     // next payload = SA
                put(0x20)   // version 2.0
                put(34)     // exchange type = IKE_SA_INIT
                put(0x08)   // flags = Initiator
                putInt(0)   // message ID
                putInt(28 + bodyLen)
                put(sa)
                put(ke)
                put(nonce)
            }.array()

            val addr = InetAddress.getByName(ip)
            socket = DatagramSocket()
            socket.soTimeout = timeoutMs

            val start = SystemClock.elapsedRealtime()
            socket.send(DatagramPacket(packetBytes, packetBytes.size, addr, 500))

            val respBuf = ByteArray(2048)
            val respPkt = DatagramPacket(respBuf, respBuf.size)
            socket.receive(respPkt)
            val elapsed = SystemClock.elapsedRealtime() - start

            if (respPkt.length >= 28) {
                var spiMatch = true
                for (i in 0 until 8) {
                    if (respBuf[i] != spi[i]) {
                        spiMatch = false
                        break
                    }
                }
                if (spiMatch) elapsed else null
            } else {
                null
            }
        } catch (_: Exception) {
            null
        } finally {
            socket?.close()
        }
    }

    /**
     * Connects to [ip3]:[port] and verifies a real TLS handshake response
     * (either full success or genuine peer TLS alert/cert mismatch).
     */
    private fun probeStealthTls(ip3: String, hostname: String, port: Int, timeoutMs: Int): Long? {
        var plainSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        val start = SystemClock.elapsedRealtime()
        return try {
            plainSocket = Socket()
            plainSocket.connect(InetSocketAddress(ip3, port), timeoutMs)
            plainSocket.soTimeout = timeoutMs

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = factory.createSocket(plainSocket, hostname, port, true) as SSLSocket
            sslSocket.soTimeout = timeoutMs
            sslSocket.startHandshake()

            SystemClock.elapsedRealtime() - start
        } catch (_: SocketTimeoutException) {
            null
        } catch (e: SSLHandshakeException) {
            val msg = (e.message ?: "").lowercase()
            if (
                msg.contains("reset") ||
                msg.contains("closed") ||
                msg.contains("terminated") ||
                msg.contains("eof") ||
                msg.contains("timed out") ||
                msg.contains("timeout") ||
                msg.contains("broken pipe")
            ) {
                null
            } else {
                // Server responded with a genuine TLS alert/certificate check.
                (SystemClock.elapsedRealtime() - start).coerceAtLeast(1L)
            }
        } catch (_: SSLException) {
            null
        } catch (_: IOException) {
            null
        } catch (_: Exception) {
            null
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

    private fun probeTcp(ip2: String, port: Int, timeoutMs: Int): Long? {
        val socket = Socket()
        return try {
            val start = SystemClock.elapsedRealtime()
            socket.connect(InetSocketAddress(ip2, port), timeoutMs)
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
}

package com.keyhan.windscribetester

import android.os.Bundle
import android.os.SystemClock
import android.text.InputType
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButton
import com.google.android.material.button.MaterialButtonToggleGroup
import com.google.android.material.progressindicator.LinearProgressIndicator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

class MainActivity : AppCompatActivity() {

    private enum class FilterMode { USA_ONLY, MY_PLAN, ALL }
    private enum class DepthMode(val maxIpsPerHost: Int) {
        FAST(1),
        DEEP(5),
        ULTRA(0)
    }
    private enum class PortMode(val ports: List<Int>) {
        CORE(CORE_PORTS),
        ALL(ALL_WINDSCRIBE_PORTS)
    }
    private enum class SortMode { PING, USA_PRIORITY }

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var scanJob: Job? = null

    private val allServers = DEFAULT_SERVERS.toMutableList()
    private val latestResults = mutableListOf<ProbeResult>()

    private var filterMode = FilterMode.MY_PLAN
    private var depthMode = DepthMode.DEEP
    private var portMode = PortMode.ALL
    private var sortMode = SortMode.PING
    private var lastRenderMs = 0L

    private lateinit var toggleFilter: MaterialButtonToggleGroup
    private lateinit var toggleDepth: MaterialButtonToggleGroup
    private lateinit var togglePorts: MaterialButtonToggleGroup
    private lateinit var toggleSort: MaterialButtonToggleGroup
    private lateinit var btnScan: MaterialButton
    private lateinit var btnAddServer: MaterialButton
    private lateinit var progressBar: LinearProgressIndicator
    private lateinit var tvStatus: TextView
    private lateinit var tvPortSummary: TextView
    private lateinit var recyclerResults: RecyclerView
    private val adapter = ResultAdapter()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        toggleFilter = findViewById(R.id.toggleFilter)
        toggleDepth = findViewById(R.id.toggleDepth)
        togglePorts = findViewById(R.id.togglePorts)
        toggleSort = findViewById(R.id.toggleSort)
        btnScan = findViewById(R.id.btnScan)
        btnAddServer = findViewById(R.id.btnAddServer)
        progressBar = findViewById(R.id.progressBar)
        tvStatus = findViewById(R.id.tvStatus)
        tvPortSummary = findViewById(R.id.tvPortSummary)
        recyclerResults = findViewById(R.id.recyclerResults)

        recyclerResults.layoutManager = LinearLayoutManager(this)
        recyclerResults.adapter = adapter

        toggleFilter.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (isChecked) {
                filterMode = when (checkedId) {
                    R.id.btnFilterUsa -> FilterMode.USA_ONLY
                    R.id.btnFilterAll -> FilterMode.ALL
                    else -> FilterMode.MY_PLAN
                }
                renderResults()
                updatePortSummary()
            }
        }

        toggleDepth.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (isChecked) {
                depthMode = when (checkedId) {
                    R.id.btnDepthFast -> DepthMode.FAST
                    R.id.btnDepthUltra -> DepthMode.ULTRA
                    else -> DepthMode.DEEP
                }
            }
        }

        togglePorts.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (isChecked) {
                portMode = if (checkedId == R.id.btnPortsCore) PortMode.CORE else PortMode.ALL
            }
        }

        toggleSort.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (isChecked) {
                sortMode = if (checkedId == R.id.btnSortUsa) SortMode.USA_PRIORITY else SortMode.PING
                renderResults()
            }
        }

        btnScan.setOnClickListener {
            if (scanJob?.isActive == true) {
                stopScan()
            } else {
                startScan()
            }
        }

        btnAddServer.setOnClickListener {
            showAddServerDialog()
        }
    }

    private fun startScan() {
        val targets = when (filterMode) {
            FilterMode.USA_ONLY -> allServers.filter { it.isUsa }
            FilterMode.MY_PLAN -> allServers.filter { it.isMyPlan }
            FilterMode.ALL -> allServers.toList()
        }
        if (targets.isEmpty()) {
            tvStatus.text = "No servers match the selected filter."
            return
        }

        val selectedPorts = portMode.ports
        latestResults.clear()
        adapter.submitList(emptyList())
        tvPortSummary.visibility = View.GONE
        lastRenderMs = 0L

        btnScan.text = getString(R.string.btn_stop_scan)
        progressBar.visibility = View.VISIBLE
        progressBar.isIndeterminate = true
        tvStatus.text = "Resolving DNS for ${targets.size} region(s)..."

        scanJob = uiScope.launch {
            val (expandedTargets, failedDns) = ServerProber.expandTargets(
                targets = targets,
                maxIpsPerHost = depthMode.maxIpsPerHost
            )
            latestResults.addAll(failedDns)

            val totalIps = expandedTargets.size
            if (totalIps == 0) {
                renderResults()
                progressBar.isIndeterminate = false
                progressBar.visibility = View.GONE
                btnScan.text = getString(R.string.btn_start_scan)
                tvStatus.text = "DNS failed for all ${targets.size} region(s)."
                return@launch
            }

            progressBar.isIndeterminate = false
            progressBar.max = totalIps
            progressBar.progress = 0
            tvStatus.text = "Found $totalIps IP(s). Probing ${selectedPorts.size} ports each..."
            renderResults()

            // 8 concurrent IPs x 12 parallel TCP sockets = max 96 sockets.
            val concurrency = if (selectedPorts.size > 6) 8 else 10
            val semaphore = Semaphore(concurrency)
            var completed = 0

            val deferreds = expandedTargets.map { expanded ->
                async {
                    semaphore.withPermit {
                        val res = ServerProber.probeExpandedTarget(expanded, selectedPorts)
                        completed += 1
                        latestResults.add(res)
                        progressBar.progress = completed
                        tvStatus.text = "Scanned $completed/$totalIps IPs (${expanded.target.name}, ${selectedPorts.size} ports)..."
                        val now = SystemClock.elapsedRealtime()
                        if (now - lastRenderMs >= 250L || completed == totalIps) {
                            lastRenderMs = now
                            renderResults()
                            updatePortSummary()
                        }
                        res
                    }
                }
            }
            deferreds.awaitAll()

            renderResults()
            updatePortSummary()
            val reachableCount = latestResults.count { it.isReachable }
            val tlsOpenCount = latestResults.count { it.hasTlsOpen }
            val dnsFailSuffix = if (failedDns.isNotEmpty()) ", ${failedDns.size} DNS fail" else ""
            tvStatus.text = "Done: $reachableCount/$totalIps IPs reachable ($tlsOpenCount TLS open$dnsFailSuffix)."
            progressBar.visibility = View.GONE
            btnScan.text = getString(R.string.btn_start_scan)
        }
    }

    private fun stopScan() {
        scanJob?.cancel()
        scanJob = null
        progressBar.isIndeterminate = false
        progressBar.visibility = View.GONE
        btnScan.text = getString(R.string.btn_start_scan)
        renderResults()
        updatePortSummary()
        tvStatus.text = "Scan stopped (${latestResults.size} tested)."
    }

    private fun currentFilteredResults(): List<ProbeResult> {
        return when (filterMode) {
            FilterMode.USA_ONLY -> latestResults.filter { it.target.isUsa }
            FilterMode.MY_PLAN -> latestResults.filter { it.target.isMyPlan }
            FilterMode.ALL -> latestResults
        }
    }

    private fun updatePortSummary() {
        val filtered = currentFilteredResults()
        if (filtered.isEmpty()) {
            tvPortSummary.visibility = View.GONE
            return
        }
        val counts = mutableMapOf<Int, Int>()
        for (res in filtered) {
            for (port in res.openPorts.keys) {
                counts[port] = (counts[port] ?: 0) + 1
            }
        }
        tvPortSummary.visibility = View.VISIBLE
        if (counts.isEmpty()) {
            tvPortSummary.text = "Open ports: none found yet"
        } else {
            val ranked = counts.entries
                .sortedWith(compareByDescending<Map.Entry<Int, Int>> { it.value }.thenBy { it.key })
                .joinToString("  ") { "${it.key}(${it.value})" }
            tvPortSummary.text = "Open ports: $ranked"
        }
    }

    private fun renderResults() {
        val filtered = currentFilteredResults()

        val sorted = when (sortMode) {
            SortMode.PING -> filtered.sortedWith(
                compareBy<ProbeResult>(
                    { !it.isReachable },
                    { !it.hasTlsOpen },
                    { it.bestMs ?: Long.MAX_VALUE },
                    { it.target.usaPriority }
                )
            )
            SortMode.USA_PRIORITY -> filtered.sortedWith(
                compareBy<ProbeResult>(
                    { !it.isReachable },
                    { it.target.usaPriority },
                    { it.bestMs ?: Long.MAX_VALUE }
                )
            )
        }

        adapter.submitList(sorted)
    }

    private fun showAddServerDialog() {
        val pad = (16 * resources.displayMetrics.density).toInt()
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
        }

        val inputName = EditText(this).apply {
            hint = "Label (e.g. US East Custom)"
            inputType = InputType.TYPE_CLASS_TEXT
        }
        val inputHost = EditText(this).apply {
            hint = "Hostname (e.g. us-east-158.windscribe.com)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
        }
        val inputRegion = EditText(this).apply {
            hint = "Region (optional, e.g. USA or Europe)"
            inputType = InputType.TYPE_CLASS_TEXT
        }

        container.addView(inputName)
        container.addView(inputHost)
        container.addView(inputRegion)

        AlertDialog.Builder(this)
            .setTitle("Add Custom Server")
            .setView(container)
            .setPositiveButton("Add") { _, _ ->
                val host = inputHost.text.toString().trim()
                if (host.isEmpty()) return@setPositiveButton
                val name = inputName.text.toString().trim().ifEmpty { host }
                val region = inputRegion.text.toString().trim().ifEmpty { "Custom" }
                val usaPriority = when {
                    host.contains("us-east", true) || region.contains("east", true) -> 1
                    host.contains("us-central", true) || region.contains("central", true) -> 2
                    host.contains("us-west", true) || region.contains("west", true) -> 3
                    else -> 99
                }
                allServers.add(ServerTarget(name, region, host, usaPriority, isMyPlan = true))
                tvStatus.text = "Added '$name'. Tap Start Scan to test it."
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    override fun onDestroy() {
        super.onDestroy()
        uiScope.cancel()
    }
}

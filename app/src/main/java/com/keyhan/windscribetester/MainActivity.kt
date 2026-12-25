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
    private enum class PortMode(val stealthPorts: List<Int>, val tcpPorts: List<Int>) {
        CORE(CORE_STEALTH_PORTS, CORE_TCP_PORTS),
        ALL(ALL_STEALTH_PORTS, ALL_TCP_PORTS)
    }
    private enum class SortMode { PING, USA_PRIORITY }

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var scanJob: Job? = null

    private val allDatacenters = mutableListOf<DatacenterTarget>()
    private val latestResults = mutableListOf<DatacenterResult>()

    private var filterMode = FilterMode.MY_PLAN
    private var portMode = PortMode.CORE
    private var sortMode = SortMode.PING
    private var lastRenderMs = 0L

    private lateinit var toggleFilter: MaterialButtonToggleGroup
    private lateinit var togglePorts: MaterialButtonToggleGroup
    private lateinit var toggleSort: MaterialButtonToggleGroup
    private lateinit var btnFilterUsa: MaterialButton
    private lateinit var btnFilterMyPlan: MaterialButton
    private lateinit var btnFilterAll: MaterialButton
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
        togglePorts = findViewById(R.id.togglePorts)
        toggleSort = findViewById(R.id.toggleSort)
        btnFilterUsa = findViewById(R.id.btnFilterUsa)
        btnFilterMyPlan = findViewById(R.id.btnFilterMyPlan)
        btnFilterAll = findViewById(R.id.btnFilterAll)
        btnScan = findViewById(R.id.btnScan)
        btnAddServer = findViewById(R.id.btnAddServer)
        progressBar = findViewById(R.id.progressBar)
        tvStatus = findViewById(R.id.tvStatus)
        tvPortSummary = findViewById(R.id.tvPortSummary)
        recyclerResults = findViewById(R.id.recyclerResults)

        recyclerResults.layoutManager = LinearLayoutManager(this)
        recyclerResults.adapter = adapter

        try {
            allDatacenters.addAll(DatacenterRepository.loadFromAssets(this))
            updateFilterLabels()
        } catch (e: Exception) {
            tvStatus.text = "Failed to load datacenter list: ${e.message}"
        }

        toggleFilter.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (isChecked) {
                filterMode = when (checkedId) {
                    R.id.btnFilterUsa -> FilterMode.USA_ONLY
                    R.id.btnFilterAll -> FilterMode.ALL
                    else -> FilterMode.MY_PLAN
                }
                renderResults()
                updateSummary()
            }
        }

        togglePorts.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (isChecked) {
                portMode = if (checkedId == R.id.btnPortsAll) PortMode.ALL else PortMode.CORE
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

    private fun updateFilterLabels() {
        val usaCount = allDatacenters.count { it.isUsa }
        val myPlanCount = allDatacenters.count { it.isMyPlan }
        btnFilterUsa.text = "USA ($usaCount)"
        btnFilterMyPlan.text = "My Plan ($myPlanCount)"
        btnFilterAll.text = "All (${allDatacenters.size})"
    }

    private fun startScan() {
        val targets = when (filterMode) {
            FilterMode.USA_ONLY -> allDatacenters.filter { it.isUsa }
            FilterMode.MY_PLAN -> allDatacenters.filter { it.isMyPlan }
            FilterMode.ALL -> allDatacenters.toList()
        }
        if (targets.isEmpty()) {
            tvStatus.text = "No datacenters match the selected filter."
            return
        }

        val stealthPorts = portMode.stealthPorts
        val tcpPorts = portMode.tcpPorts
        latestResults.clear()
        adapter.submitList(emptyList())
        tvPortSummary.visibility = View.GONE
        lastRenderMs = 0L

        btnScan.text = getString(R.string.btn_stop_scan)
        progressBar.visibility = View.VISIBLE
        progressBar.max = targets.size
        progressBar.progress = 0
        tvStatus.text = "Scanning 0/${targets.size} datacenters (gentle pacing)..."

        scanJob = uiScope.launch {
            // Gentle concurrency (max 3 datacenters) to avoid carrier anti-scan blocking.
            val semaphore = Semaphore(3)
            var completed = 0

            val deferreds = targets.map { target ->
                async {
                    semaphore.withPermit {
                        val res = ServerProber.probeDatacenter(target, stealthPorts, tcpPorts)
                        completed += 1
                        latestResults.add(res)
                        progressBar.progress = completed
                        tvStatus.text = "Scanned $completed/${targets.size}: ${target.displayName}"
                        val now = SystemClock.elapsedRealtime()
                        if (now - lastRenderMs >= 250L || completed == targets.size) {
                            lastRenderMs = now
                            renderResults()
                            updateSummary()
                        }
                        res
                    }
                }
            }
            deferreds.awaitAll()

            renderResults()
            updateSummary()
            val openCount = latestResults.count { it.isReachable }
            val verifiedCount = latestResults.count { it.bestHit != null && it.bestHit.protocol != "TCP" }
            tvStatus.text = "Done: $openCount/${targets.size} open ($verifiedCount IKEv2/Stealth/WStunnel). WireGuard/UDP not probed."
            progressBar.visibility = View.GONE
            btnScan.text = getString(R.string.btn_start_scan)
        }
    }

    private fun stopScan() {
        scanJob?.cancel()
        scanJob = null
        progressBar.visibility = View.GONE
        btnScan.text = getString(R.string.btn_start_scan)
        renderResults()
        updateSummary()
        tvStatus.text = "Scan stopped (${latestResults.size} tested)."
    }

    private fun currentFilteredResults(): List<DatacenterResult> {
        return when (filterMode) {
            FilterMode.USA_ONLY -> latestResults.filter { it.target.isUsa }
            FilterMode.MY_PLAN -> latestResults.filter { it.target.isMyPlan }
            FilterMode.ALL -> latestResults
        }
    }

    private fun sortedResults(filtered: List<DatacenterResult>): List<DatacenterResult> {
        return when (sortMode) {
            SortMode.PING -> filtered.sortedWith(
                compareBy<DatacenterResult>(
                    { !it.isReachable },
                    { it.bestHit == null || it.bestHit.protocol == "TCP" },
                    { it.bestHit?.rttMs ?: Long.MAX_VALUE },
                    { it.target.usaPriority }
                )
            )
            SortMode.USA_PRIORITY -> filtered.sortedWith(
                compareBy<DatacenterResult>(
                    { !it.isReachable },
                    { it.target.usaPriority },
                    { it.bestHit?.rttMs ?: Long.MAX_VALUE }
                )
            )
        }
    }

    private fun updateSummary() {
        val sorted = sortedResults(currentFilteredResults())
        if (sorted.isEmpty()) {
            tvPortSummary.visibility = View.GONE
            return
        }
        tvPortSummary.visibility = View.VISIBLE

        val top = sorted.firstOrNull { it.bestHit != null }
        val ikev2Count = sorted.count { it.ikev2Ms != null }
        val stealthCount = sorted.count { it.stealthPorts.isNotEmpty() }
        val wstunnelCount = sorted.count { it.wstunnelMs != null }
        val tcpCount = sorted.count { it.tcpPorts.isNotEmpty() }

        val countsLine = "Hits: IKEv2($ikev2Count)  Stealth($stealthCount)  WStunnel($wstunnelCount)  TCP($tcpCount)"
        if (top?.bestHit != null) {
            tvPortSummary.text = "Best: ${top.target.displayName} -> ${top.bestHit.formatShort()}\n$countsLine"
        } else {
            tvPortSummary.text = "Best: none open yet\n$countsLine"
        }
    }

    private fun renderResults() {
        adapter.submitList(sortedResults(currentFilteredResults()))
    }

    private fun showAddServerDialog() {
        val pad = (16 * resources.displayMetrics.density).toInt()
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
        }

        val inputCity = EditText(this).apply {
            hint = "City / Label (e.g. Zurich - Custom)"
            inputType = InputType.TYPE_CLASS_TEXT
        }
        val inputHost = EditText(this).apply {
            hint = "IP or Hostname (e.g. 146.70.126.50)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
        }
        val inputRegion = EditText(this).apply {
            hint = "Region (optional, e.g. Switzerland)"
            inputType = InputType.TYPE_CLASS_TEXT
        }

        container.addView(inputCity)
        container.addView(inputHost)
        container.addView(inputRegion)

        AlertDialog.Builder(this)
            .setTitle("Add Custom Datacenter")
            .setView(container)
            .setPositiveButton("Add") { _, _ ->
                val hostOrIp = inputHost.text.toString().trim()
                if (hostOrIp.isEmpty()) return@setPositiveButton
                val cityLabel = inputCity.text.toString().trim().ifEmpty { hostOrIp }
                val region = inputRegion.text.toString().trim().ifEmpty { "Custom" }
                val usaPriority = when {
                    hostOrIp.contains("us-east", true) || region.contains("east", true) -> 1
                    hostOrIp.contains("us-central", true) || region.contains("central", true) -> 2
                    hostOrIp.contains("us-west", true) || region.contains("west", true) -> 3
                    else -> 99
                }
                val node = DatacenterNode(hostname = hostOrIp, ip = hostOrIp, ip2 = hostOrIp, ip3 = hostOrIp)
                allDatacenters.add(
                    DatacenterTarget(
                        region = region,
                        city = cityLabel,
                        nick = "",
                        usaPriority = usaPriority,
                        isMyPlan = true,
                        nodes = listOf(node)
                    )
                )
                updateFilterLabels()
                tvStatus.text = "Added '$cityLabel'. Tap Start Scan to test it."
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    override fun onDestroy() {
        super.onDestroy()
        uiScope.cancel()
    }
}

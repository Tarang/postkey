package io.postkey.android.data

import io.postkey.android.bridge.AntiPoisoningFormatter
import io.postkey.android.bridge.PolicyWarning
import io.postkey.android.security.VaultBlobStorage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.math.BigDecimal
import java.util.concurrent.TimeUnit

@Serializable
data class ChainRpcConfig(
    val chainId: Long,
    val name: String,
    val slug: String,
    val primaryRpcUrl: String,
    val secondaryRpcUrl: String,
    val bundlerUrl: String? = null,
    val explorerBaseUrl: String,
    val entryPointV07: String = "0x0000000071727De22E5E9d8BAf0edAc6f37da032",
    val swapGuardAddress: String? = null
)

sealed class BroadcastOutcome {
    data class Submitted(val txHash: String) : BroadcastOutcome()
    /**
     * Network timeout or ambiguous RPC response AFTER dispatch:
     * MUST NOT be auto-retried; requires chain reconciliation.
     */
    data class SubmissionUnknown(val localTxHash: String?, val reason: String) : BroadcastOutcome()
    data class RejectedByRpc(val code: Int, val reason: String) : BroadcastOutcome()
}

data class ChainReceiptStatus(
    val mined: Boolean,
    val statusHex: String?, // "0x1" or "0x0"
    val blockNumber: Long?
)

data class IndependentCheckResult(
    val simulationSucceeded: Boolean,
    val pinnedBlockHash: String?,
    val recipientHasCode: Boolean?,
    val simulationSummary: String,
    val priceCheckSummary: String,
    val priceCheckPassed: Boolean?,
    val additionalWarnings: List<PolicyWarning>,
    val observedUnitPriceUsd: BigDecimal? = null
)

/**
 * Direct Phone Broadcast + Independent Secondary RPC & Price Sanity Client (DESIGN.md §2 & §5.1).
 *
 * Security invariants:
 * - Phone broadcasts signed EIP-1559 transactions (`eth_sendRawTransaction`) and ERC-4337 v0.7
 *   UserOperations (`eth_sendUserOperation`) directly to user-configured RPC / Bundler endpoints —
 *   eliminating Worker signed-tx withholding and double-spend replay.
 * - Independent secondary RPC performs block-pinned (`EIP-1898`) simulation & contract checks.
 * - Independent price sanity check fails closed with `PRICE_UNAVAILABLE` if unreachable.
 */
class DirectBroadcastClient(
    private val chainConfigs: MutableMap<Long, ChainRpcConfig> = defaultChainConfigs().toMutableMap(),
    private val storage: VaultBlobStorage? = null,
    private val priceFeedBaseUrl: String = "https://coins.llama.fi/prices/current",
    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        // Strictly disable HTTP/SSL redirects on RPC / Bundler / Price feed calls
        .followRedirects(false)
        .followSslRedirects(false)
        .build(),
    private val json: Json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
) {
    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private const val CHAIN_CONFIGS_STORAGE_KEY = "direct_broadcast_chain_configs_v1"
        private const val ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
        private const val CANONICAL_ENTRY_POINT_V07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"

        fun defaultChainConfigs(): Map<Long, ChainRpcConfig> = mapOf(
            84532L to ChainRpcConfig(
                chainId = 84532L,
                name = "Base Sepolia",
                slug = "base-sepolia",
                primaryRpcUrl = "https://sepolia.base.org",
                secondaryRpcUrl = "https://base-sepolia-rpc.publicnode.com",
                bundlerUrl = "https://api.pimlico.io/v2/84532/rpc",
                explorerBaseUrl = "https://sepolia.basescan.org"
            ),
            421614L to ChainRpcConfig(
                chainId = 421614L,
                name = "Arbitrum Sepolia",
                slug = "arbitrum-sepolia",
                primaryRpcUrl = "https://sepolia-rollup.arbitrum.io/rpc",
                secondaryRpcUrl = "https://arbitrum-sepolia-rpc.publicnode.com",
                bundlerUrl = "https://api.pimlico.io/v2/421614/rpc",
                explorerBaseUrl = "https://sepolia.arbiscan.io"
            ),
            8453L to ChainRpcConfig(
                chainId = 8453L,
                name = "Base",
                slug = "base",
                primaryRpcUrl = "https://mainnet.base.org",
                secondaryRpcUrl = "https://base-rpc.publicnode.com",
                bundlerUrl = "https://api.pimlico.io/v2/8453/rpc",
                explorerBaseUrl = "https://basescan.org"
            ),
            42161L to ChainRpcConfig(
                chainId = 42161L,
                name = "Arbitrum One",
                slug = "arbitrum",
                primaryRpcUrl = "https://arb1.arbitrum.io/rpc",
                secondaryRpcUrl = "https://arbitrum-one-rpc.publicnode.com",
                bundlerUrl = "https://api.pimlico.io/v2/42161/rpc",
                explorerBaseUrl = "https://arbiscan.io"
            )
        )
    }

    init {
        loadPersistedConfigs()
    }

    @Synchronized
    fun getConfig(chainId: Long): ChainRpcConfig =
        chainConfigs[chainId] ?: throw IllegalArgumentException("Unsupported chainId $chainId")

    @Synchronized
    fun updateChainConfig(config: ChainRpcConfig) {
        requireHttpsUrl("Primary RPC", config.primaryRpcUrl)
        requireHttpsUrl("Secondary RPC", config.secondaryRpcUrl)
        config.bundlerUrl?.let { requireHttpsUrl("ERC-4337 Bundler", it) }
        requireHttpsUrl("Explorer URL", config.explorerBaseUrl)
        val normalizedGuard = config.swapGuardAddress?.trim()?.takeIf { it.isNotEmpty() }
        if (normalizedGuard != null) {
            require(AntiPoisoningFormatter.isValidEvmAddress(normalizedGuard)) {
                "Invalid SwapGuard EVM address: $normalizedGuard"
            }
            require(!normalizedGuard.equals(ZERO_ADDRESS, ignoreCase = true)) {
                "SwapGuard cannot be the zero address"
            }
            require(
                !normalizedGuard.equals(config.entryPointV07, ignoreCase = true) &&
                    !normalizedGuard.equals(CANONICAL_ENTRY_POINT_V07, ignoreCase = true)
            ) {
                "SwapGuard cannot be the ERC-4337 EntryPoint address"
            }
        }
        chainConfigs[config.chainId] = config.copy(swapGuardAddress = normalizedGuard)
        persistConfigs()
    }

    private fun loadPersistedConfigs() {
        val raw = storage?.readString(CHAIN_CONFIGS_STORAGE_KEY) ?: return
        runCatching {
            val loaded = json.decodeFromString(ListSerializer(ChainRpcConfig.serializer()), raw)
            for (cfg in loaded) {
                chainConfigs[cfg.chainId] = cfg
            }
        }
    }

    private fun persistConfigs() {
        val store = storage ?: return
        val encoded = json.encodeToString(
            ListSerializer(ChainRpcConfig.serializer()),
            chainConfigs.values.sortedBy { it.chainId }
        )
        store.writeString(CHAIN_CONFIGS_STORAGE_KEY, encoded)
    }

    private fun requireHttpsUrl(label: String, rawUrl: String) {
        val parsed = rawUrl.trim().toHttpUrl()
        require(parsed.scheme == "https") {
            "$label URL must use HTTPS (got '${parsed.scheme}://${parsed.host}')"
        }
    }

    @Synchronized
    fun listChainConfigs(): List<ChainRpcConfig> = chainConfigs.values.sortedBy { it.chainId }

    /**
     * Broadcasts an EIP-1559 signed raw transaction directly from the phone to the user's primary RPC.
     */
    suspend fun broadcastRawEip1559Transaction(
        chainId: Long,
        rawSignedTxHex: String,
        expectedLocalTxHash: String
    ): BroadcastOutcome = withContext(Dispatchers.IO) {
        val cfg = getConfig(chainId)
        val params = buildJsonArray { add(JsonPrimitive(rawSignedTxHex)) }
        try {
            val response = jsonRpcCall(cfg.primaryRpcUrl, "eth_sendRawTransaction", params)
            val errObj = response["error"]?.jsonObject
            if (errObj != null) {
                val code = errObj["code"]?.jsonPrimitive?.contentOrNull?.toIntOrNull() ?: -32000
                val msg = errObj["message"]?.jsonPrimitive?.contentOrNull ?: "RPC error"
                // "already known" means mempool accepted it previously -> treat as submitted
                if (msg.contains("already known", ignoreCase = true)) {
                    return@withContext BroadcastOutcome.Submitted(expectedLocalTxHash)
                }
                return@withContext BroadcastOutcome.RejectedByRpc(code, msg)
            }
            val txHash = response["result"]?.jsonPrimitive?.contentOrNull
                ?: return@withContext BroadcastOutcome.SubmissionUnknown(
                    expectedLocalTxHash,
                    "RPC returned null txHash result"
                )
            // Security invariant (#29 Finding 5b): RPC returned txHash MUST match locally computed txHash!
            if (!txHash.equals(expectedLocalTxHash, ignoreCase = true)) {
                return@withContext BroadcastOutcome.RejectedByRpc(
                    -32001,
                    "RPC returned mismatched txHash '$txHash' (expected '$expectedLocalTxHash')"
                )
            }
            BroadcastOutcome.Submitted(expectedLocalTxHash)
        } catch (e: IOException) {
            // Ambiguous network error AFTER sending bytes -> SUBMISSION_UNKNOWN (NEVER auto-retry!)
            BroadcastOutcome.SubmissionUnknown(expectedLocalTxHash, e.message ?: "Network error during broadcast")
        }
    }

    /**
     * Broadcasts a signed ERC-4337 v0.7 PackedUserOperation directly from the phone to the user's Bundler.
     * Translates Rust snake_case fields to standard ERC-4337 v0.7 camelCase RPC fields AND verifies
     * the bundler-returned `userOpHash` matches `expectedUserOpHash` (#63 item 2 & 4).
     */
    suspend fun broadcastUserOperation(
        chainId: Long,
        signedUserOpJson: String,
        expectedUserOpHash: String
    ): BroadcastOutcome = withContext(Dispatchers.IO) {
        val cfg = getConfig(chainId)
        val bundler = cfg.bundlerUrl
            ?: return@withContext BroadcastOutcome.RejectedByRpc(-32000, "No ERC-4337 Bundler URL configured for ${cfg.name}")
        requireHttpsUrl("ERC-4337 Bundler", bundler)
        val rpcUserOp = io.postkey.android.bridge.RustFfiCodecs.toErc4337V07BundlerRpcObject(signedUserOpJson)
        val params = buildJsonArray {
            add(rpcUserOp)
            add(JsonPrimitive(cfg.entryPointV07))
        }
        try {
            val response = jsonRpcCall(bundler, "eth_sendUserOperation", params)
            val errObj = response["error"]?.jsonObject
            if (errObj != null) {
                val code = errObj["code"]?.jsonPrimitive?.contentOrNull?.toIntOrNull() ?: -32000
                val msg = errObj["message"]?.jsonPrimitive?.contentOrNull ?: "Bundler error"
                return@withContext BroadcastOutcome.RejectedByRpc(code, msg)
            }
            val userOpHash = response["result"]?.jsonPrimitive?.contentOrNull
                ?: return@withContext BroadcastOutcome.SubmissionUnknown(expectedUserOpHash, "Missing userOpHash in bundler response")
            if (!userOpHash.equals(expectedUserOpHash, ignoreCase = true)) {
                return@withContext BroadcastOutcome.RejectedByRpc(
                    -32001,
                    "Bundler returned mismatched userOpHash '$userOpHash' (expected '$expectedUserOpHash')"
                )
            }
            BroadcastOutcome.Submitted(expectedUserOpHash)
        } catch (e: IOException) {
            BroadcastOutcome.SubmissionUnknown(expectedUserOpHash, e.message ?: "Network error during bundler broadcast")
        }
    }

    suspend fun fetchTransactionCount(
        chainId: Long,
        address: String,
        tag: String = "pending",
        useSecondaryRpc: Boolean = false
    ): Long = withContext(Dispatchers.IO) {
        val cfg = getConfig(chainId)
        val rpcUrl = if (useSecondaryRpc) cfg.secondaryRpcUrl else cfg.primaryRpcUrl
        val params = buildJsonArray {
            add(JsonPrimitive(address))
            add(JsonPrimitive(tag))
        }
        val response = jsonRpcCall(rpcUrl, "eth_getTransactionCount", params)
        val hex = response["result"]?.jsonPrimitive?.contentOrNull ?: "0x0"
        hex.removePrefix("0x").toLongOrNull(16) ?: 0L
    }

    suspend fun fetchTransactionReceipt(chainId: Long, txHash: String): ChainReceiptStatus =
        withContext(Dispatchers.IO) {
            val cfg = getConfig(chainId)
            val params = buildJsonArray { add(JsonPrimitive(txHash)) }
            val response = jsonRpcCall(cfg.secondaryRpcUrl, "eth_getTransactionReceipt", params)
            val resultObj = response["result"] as? JsonObject
                ?: return@withContext ChainReceiptStatus(mined = false, statusHex = null, blockNumber = null)
            val statusHex = resultObj["status"]?.jsonPrimitive?.contentOrNull
            val blockHex = resultObj["blockNumber"]?.jsonPrimitive?.contentOrNull
            val blockNum = blockHex?.removePrefix("0x")?.toLongOrNull(16)
            ChainReceiptStatus(mined = true, statusHex = statusHex, blockNumber = blockNum)
        }

    /**
     * Runs independent secondary RPC block-pinned (`EIP-1898`) simulation & code inspection plus
     * independent external price-feed sanity check. Fails closed to explicit warning flags if offline.
     */
    suspend fun runIndependentSecondaryChecks(
        chainId: Long,
        fromAddress: String,
        targetAddress: String,
        callDataHex: String = "0x",
        valueHex: String = "0x0",
        priceLookupCoinKey: String? = null, // e.g. "base:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" or "coingecko:ethereum"
        minExpectedPriceUsd: BigDecimal? = null
    ): IndependentCheckResult = withContext(Dispatchers.IO) {
        val cfg = getConfig(chainId)
        val warnings = mutableListOf<PolicyWarning>()

        // 1. Fetch latest block hash on independent secondary RPC for EIP-1898 pinning
        var pinnedHash: String? = null
        var simSucceeded = false
        var recipientHasCode: Boolean? = null
        var simSummary = "Secondary RPC unavailable"

        runCatching {
            val blockResp = jsonRpcCall(
                cfg.secondaryRpcUrl,
                "eth_getBlockByNumber",
                buildJsonArray {
                    add(JsonPrimitive("latest"))
                    add(JsonPrimitive(false))
                }
            )
            pinnedHash = (blockResp["result"] as? JsonObject)?.get("hash")?.jsonPrimitive?.contentOrNull

            val codeResp = jsonRpcCall(
                cfg.secondaryRpcUrl,
                "eth_getCode",
                buildJsonArray {
                    add(JsonPrimitive(targetAddress))
                    add(JsonPrimitive("latest"))
                }
            )
            val codeHex = codeResp["result"]?.jsonPrimitive?.contentOrNull ?: "0x"
            recipientHasCode = codeHex != "0x" && codeHex != "0x0"

            val callObj = buildJsonObject {
                put("from", fromAddress)
                put("to", targetAddress)
                put("data", callDataHex)
                put("value", valueHex)
            }
            val blockParam: JsonElement = if (pinnedHash != null) {
                buildJsonObject { put("blockHash", pinnedHash!!) }
            } else {
                JsonPrimitive("latest")
            }
            val simResp = jsonRpcCall(
                cfg.secondaryRpcUrl,
                "eth_call",
                buildJsonArray {
                    add(callObj)
                    add(blockParam)
                }
            )
            val errObj = simResp["error"] as? JsonObject
            if (errObj == null) {
                simSucceeded = true
                simSummary = "Independent secondary RPC simulation succeeded"
            } else {
                simSucceeded = false
                simSummary = "Simulation reverted: ${errObj["message"]?.jsonPrimitive?.contentOrNull ?: "unknown"}"
            }
        }.onFailure {
            simSummary = "Secondary RPC unreachable (${it.message ?: "offline"})"
        }

        // 2. Independent price sanity check (fails closed with PRICE_UNAVAILABLE if unreachable!)
        var priceSummary = "Price feed check not requested"
        var pricePassed: Boolean? = null
        var observedPrice: BigDecimal? = null
        if (priceLookupCoinKey != null) {
            runCatching {
                val priceUsd = fetchIndependentUsdPrice(priceLookupCoinKey)
                observedPrice = priceUsd
                if (priceUsd == null) {
                    warnings += PolicyWarning.PRICE_UNAVAILABLE
                    priceSummary = "Independent price unavailable (fail-closed warning)"
                    pricePassed = false
                } else if (minExpectedPriceUsd != null && priceUsd < minExpectedPriceUsd) {
                    warnings += PolicyWarning.PRICE_DEVIATION
                    priceSummary = "Independent price \$$priceUsd below threshold \$$minExpectedPriceUsd"
                    pricePassed = false
                } else {
                    priceSummary = "Independent price confirmed: \$$priceUsd"
                    pricePassed = true
                }
            }.onFailure {
                warnings += PolicyWarning.PRICE_UNAVAILABLE
                priceSummary = "Independent price feed unreachable (fail-closed warning)"
                pricePassed = false
            }
        }

        IndependentCheckResult(
            simulationSucceeded = simSucceeded,
            pinnedBlockHash = pinnedHash,
            recipientHasCode = recipientHasCode,
            simulationSummary = simSummary,
            priceCheckSummary = priceSummary,
            priceCheckPassed = pricePassed,
            additionalWarnings = warnings,
            observedUnitPriceUsd = observedPrice
        )
    }

    suspend fun fetchIndependentPricesUsd(coinKeys: List<String>): Map<String, BigDecimal> =
        withContext(Dispatchers.IO) {
            val distinct = coinKeys.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
            if (distinct.isEmpty()) return@withContext emptyMap()
            val joined = distinct.joinToString(",")
            val url = "$priceFeedBaseUrl/$joined"
            requireHttpsUrl("Price feed endpoint", url)
            runCatching {
                val req = Request.Builder().url(url).get().build()
                httpClient.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return@use emptyMap()
                    val body = resp.body?.string() ?: return@use emptyMap()
                    val coins = json.parseToJsonElement(body).jsonObject["coins"]?.jsonObject
                        ?: return@use emptyMap()
                    buildMap {
                        for (k in distinct) {
                            val p = coins[k]?.jsonObject?.get("price")?.jsonPrimitive?.contentOrNull
                                ?.toBigDecimalOrNull()
                            if (p != null && p > BigDecimal.ZERO) put(k, p)
                        }
                    }
                }
            }.getOrDefault(emptyMap())
        }

    private fun fetchIndependentUsdPrice(coinKey: String): BigDecimal? {
        val url = "$priceFeedBaseUrl/$coinKey"
        requireHttpsUrl("Price feed endpoint", url)
        val req = Request.Builder().url(url).get().build()
        httpClient.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) return null
            val body = resp.body?.string() ?: return null
            val root = json.parseToJsonElement(body).jsonObject
            val coins = root["coins"]?.jsonObject ?: return null
            val entry = coins[coinKey]?.jsonObject ?: return null
            val priceStr = entry["price"]?.jsonPrimitive?.contentOrNull ?: return null
            return priceStr.toBigDecimalOrNull()
        }
    }

    private fun jsonRpcCall(url: String, method: String, params: JsonArray): JsonObject {
        requireHttpsUrl("JSON-RPC endpoint", url)
        val payload = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", 1)
            put("method", method)
            put("params", params)
        }
        val req = Request.Builder()
            .url(url)
            .post(payload.toString().toRequestBody(JSON_MEDIA_TYPE))
            .header("Accept", "application/json")
            .build()
        httpClient.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw IOException("JSON-RPC HTTP ${resp.code} from $url")
            }
            val raw = resp.body?.string() ?: throw IOException("Empty JSON-RPC body")
            return json.parseToJsonElement(raw).jsonObject
        }
    }
}

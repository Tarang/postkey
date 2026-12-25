package io.postkey.android

import android.app.Application
import io.postkey.android.bridge.UniFfiPostkeyCoreBridge
import io.postkey.android.data.AddressBookStore
import io.postkey.android.data.AuthorizationLogStore
import io.postkey.android.data.DirectBroadcastClient
import io.postkey.android.data.LocalNonceManager
import io.postkey.android.data.PostkeyFirebaseMessagingService
import io.postkey.android.data.PostkeyRepository
import io.postkey.android.data.WorkerApiClient
import io.postkey.android.security.AndroidKeyStoreBackend
import io.postkey.android.security.DeviceKeyManager
import io.postkey.android.security.FileVaultBlobStorage
import io.postkey.android.security.LocalSafetyStore
import io.postkey.android.security.SpendingKeyManager
import io.postkey.android.ui.state.PostkeyAppController

class PostkeyApp : Application() {

    lateinit var repository: PostkeyRepository
        private set

    lateinit var controller: PostkeyAppController
        private set

    override fun onCreate() {
        super.onCreate()

        PostkeyFirebaseMessagingService.ensureNotificationChannel(this)

        val smartAccountCreationCodeHex = runCatching {
            assets.open("postkey_smart_account_creation_code.hex").bufferedReader().use { it.readText().trim() }
        }.getOrNull()

        val storage = FileVaultBlobStorage(this)
        val keystore = AndroidKeyStoreBackend()
        val bridge = UniFfiPostkeyCoreBridge(
            smartAccountCreationCodeHex = smartAccountCreationCodeHex
        )

        val spendingKeyManager = SpendingKeyManager(keystore, storage, bridge)
        val deviceKeyManager = DeviceKeyManager(keystore, storage, bridge)
        val safetyStore = LocalSafetyStore(storage, keystore)
        val addressBookStore = AddressBookStore(storage)
        val authLogStore = AuthorizationLogStore(storage)
        val nonceManager = LocalNonceManager(storage)
        val workerApi = WorkerApiClient(
            deviceKeyManager = deviceKeyManager,
            allowLocalhostCleartext = BuildConfig.ALLOW_LOCALHOST_WORKER
        )
        val broadcastClient = DirectBroadcastClient(storage = storage)

        repository = PostkeyRepository(
            bridge = bridge,
            spendingKeyManager = spendingKeyManager,
            deviceKeyManager = deviceKeyManager,
            safetyStore = safetyStore,
            addressBookStore = addressBookStore,
            authLogStore = authLogStore,
            nonceManager = nonceManager,
            workerApi = workerApi,
            broadcastClient = broadcastClient,
            storage = storage
        )
        controller = PostkeyAppController(repository)
    }
}

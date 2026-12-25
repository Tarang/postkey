package io.postkey.android.data

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import io.postkey.android.MainActivity
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow

/**
 * Pure-Kotlin notification policy enforcing DESIGN.md §8.2 & Android 14+ push rules:
 * - ALWAYS posts a generic user-visible notification (`"New Postkey approval request"`).
 * - NEVER includes transaction amounts, addresses, symbols, agent names, or request codes in the notification.
 * - NEVER provides a notification-level Approve action button (tapping opens the app's Clear-Signing UI).
 * - NEVER processes silent data-only pushes without posting a visible notification.
 */
object PushNotificationPolicy {
    const val CHANNEL_ID = "postkey_approvals"
    const val GENERIC_TITLE = "Postkey"
    const val GENERIC_BODY = "New Postkey approval request"
    const val NOTIFICATION_ID = 4101

    data class GenericNotificationSpec(
        val channelId: String,
        val title: String,
        val body: String,
        val priority: Int,
        val actionButtons: List<String>,
        val visibility: Int,
        val autoCancel: Boolean
    )

    /**
     * Intentionally ignores ALL fields of `untrustedPushPayload` so hostile or leaked FCM payload
     * data can never appear on the lock screen or trigger notification-level signing.
     */
    @Suppress("UNUSED_PARAMETER")
    fun buildGenericNotificationSpec(untrustedPushPayload: Map<String, String>): GenericNotificationSpec {
        return GenericNotificationSpec(
            channelId = CHANNEL_ID,
            title = GENERIC_TITLE,
            body = GENERIC_BODY,
            priority = NotificationCompat.PRIORITY_HIGH,
            actionButtons = emptyList(), // Strictly ZERO notification-level Approve/Sign actions!
            visibility = NotificationCompat.VISIBILITY_PRIVATE,
            autoCancel = true
        )
    }
}

/**
 * In-process wakeup bus connecting FCM receipt & token rotation to the active repository.
 */
object PushEventBus {
    private val _inboxWakeup = MutableSharedFlow<Long>(extraBufferCapacity = 8)
    val inboxWakeup: SharedFlow<Long> = _inboxWakeup.asSharedFlow()

    private val _fcmTokenRotated = MutableSharedFlow<String>(extraBufferCapacity = 4)
    val fcmTokenRotated: SharedFlow<String> = _fcmTokenRotated.asSharedFlow()

    fun emitInboxWakeup() {
        _inboxWakeup.tryEmit(System.currentTimeMillis())
    }

    fun emitTokenRotated(token: String) {
        if (token.isNotBlank()) {
            _fcmTokenRotated.tryEmit(token)
        }
    }
}

/**
 * Optional FCM receiver (DESIGN.md §8.2).
 * Push-independent polling & foreground WebSocket always work even if FCM is unconfigured.
 */
class PostkeyFirebaseMessagingService : FirebaseMessagingService() {

    override fun onMessageReceived(message: RemoteMessage) {
        // Android 14+ compliance: high-priority FCM messages MUST always post a user-visible notification.
        // We strictly ignore `message.data` & `message.notification` text to keep zero sensitive data in push.
        val spec = PushNotificationPolicy.buildGenericNotificationSpec(message.data)
        postGenericVisibleNotification(this, spec)
        PushEventBus.emitInboxWakeup()
    }

    override fun onNewToken(token: String) {
        PushEventBus.emitTokenRotated(token)
    }

    companion object {
        fun ensureNotificationChannel(context: Context) {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val existing = manager.getNotificationChannel(PushNotificationPolicy.CHANNEL_ID)
            if (existing == null) {
                val channel = NotificationChannel(
                    PushNotificationPolicy.CHANNEL_ID,
                    "Approval Requests",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {
                    description = "Generic alerts when a new Postkey approval request is ready to review."
                    setShowBadge(true)
                    lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
                }
                manager.createNotificationChannel(channel)
            }
        }

        fun postGenericVisibleNotification(
            context: Context,
            spec: PushNotificationPolicy.GenericNotificationSpec =
                PushNotificationPolicy.buildGenericNotificationSpec(emptyMap())
        ) {
            ensureNotificationChannel(context)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val granted = ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS
                ) == PackageManager.PERMISSION_GRANTED
                if (!granted) return
            }

            val launchIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            }
            val contentIntent = PendingIntent.getActivity(
                context,
                0,
                launchIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            // Strictly ZERO addAction(...) calls — never approve from notification shade!
            val notification = NotificationCompat.Builder(context, spec.channelId)
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentTitle(spec.title)
                .setContentText(spec.body)
                .setPriority(spec.priority)
                .setCategory(NotificationCompat.CATEGORY_MESSAGE)
                .setVisibility(spec.visibility)
                .setAutoCancel(spec.autoCancel)
                .setContentIntent(contentIntent)
                .build()

            NotificationManagerCompat.from(context)
                .notify(PushNotificationPolicy.NOTIFICATION_ID, notification)
        }
    }
}

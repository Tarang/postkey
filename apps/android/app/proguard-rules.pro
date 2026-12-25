# UniFFI & JNA native bridge preservation
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.** { *; }
-keep class com.postkey.core.** { *; }
-keep class io.postkey.core.** { *; }

# Keep kotlinx.serialization DTOs and serializers
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class io.postkey.android.data.**$$serializer { *; }
-keepclassmembers class io.postkey.android.data.** {
    *** Companion;
}

# Keep Firebase Messaging service entry point
-keep class io.postkey.android.data.PostkeyFirebaseMessagingService { *; }

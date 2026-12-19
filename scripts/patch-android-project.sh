#!/usr/bin/env bash
# Adatta il progetto Gradle generato da `tauri android init` (gitignored):
# - permesso REQUEST_INSTALL_PACKAGES, per aprire l'installer di sistema
#   sull'APK di aggiornamento scaricato dall'app;
# - cache-path nel FileProvider del template, perché l'APK scaricato sta
#   nella cache dell'app;
# - regola R8 che tiene FileProvider.getUriForFile: nella build release il
#   minify lascia solo il costruttore (lo chiama solo il manifest) e la
#   chiamata via JNI da android_update.rs falliva con NoSuchMethodError;
# - niente backup: l'identità e la cronologia non devono finire nel backup
#   automatico di Google né nei trasferimenti tra dispositivi.
# - tastiera e barre di sistema: con l'edge-to-edge del template Android
#   sposta in su tutta la finestra quando si apre la tastiera (la barra in
#   alto e gli ultimi messaggi finiscono sotto la status bar). MainActivity
#   invece ridimensiona la WebView sopra la tastiera (adjustResize + padding
#   dell'inset IME) e passa all'interfaccia gli inset veri delle barre.
# - connessione in background: appena l'app non è più in primo piano Android
#   ne congela il processo, e senza server push non arriverebbe più nulla.
#   KeepAliveService è un servizio in primo piano (tipo specialUse, con la sua
#   notifica fissa) che tiene vivo il processo finché l'app resta tra le
#   recenti; chiuderla dalle recenti ferma anche il servizio (stopWithTask).
#   L'utente può spegnerlo dalle impostazioni (ponte MsnNativeBackground).
# Idempotente: si può rilanciare dopo ogni `android init`.
# Uso: scripts/patch-android-project.sh [apps/desktop/src-tauri/gen/android]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PROJECT="${1:-$ROOT_DIR/apps/desktop/src-tauri/gen/android}"
MAIN="$PROJECT/app/src/main"
MANIFEST="$MAIN/AndroidManifest.xml"
PATHS="$MAIN/res/xml/file_paths.xml"
EXTRACTION="$MAIN/res/xml/data_extraction_rules.xml"
PROGUARD="$PROJECT/app/proguard-rules.pro"

if [[ ! -f "$MANIFEST" ]]; then
  echo "AndroidManifest.xml non trovato in $MAIN (lancia prima 'tauri android init')" >&2
  exit 1
fi

if ! grep -q 'android.permission.REQUEST_INSTALL_PACKAGES' "$MANIFEST"; then
  perl -0pi -e 's|(\n\s*<application)|\n    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />$1|' "$MANIFEST"
  grep -q 'android.permission.REQUEST_INSTALL_PACKAGES' "$MANIFEST" || {
    echo "Impossibile aggiungere REQUEST_INSTALL_PACKAGES a $MANIFEST" >&2
    exit 1
  }
fi

if ! grep -q 'androidx.core.content.FileProvider' "$MANIFEST"; then
  echo "Il manifest non dichiara il FileProvider del template Tauri" >&2
  exit 1
fi

if [[ ! -f "$PATHS" ]]; then
  mkdir -p "$(dirname "$PATHS")"
  cat > "$PATHS" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<paths xmlns:android="http://schemas.android.com/apk/res/android">
    <cache-path name="msnnext_cache" path="." />
</paths>
XML
elif ! grep -q '<cache-path' "$PATHS"; then
  perl -0pi -e 's|</paths>|    <cache-path name="msnnext_cache" path="." />\n</paths>|' "$PATHS"
fi

# Chiamato solo via JNI (android_update.rs): R8 non lo vede e lo toglierebbe.
if ! grep -q 'msnnext: FileProvider' "$PROGUARD" 2>/dev/null; then
  cat >> "$PROGUARD" <<'PRO'

# msnnext: FileProvider.getUriForFile is called from Rust over JNI.
-keep class androidx.core.content.FileProvider { public static *** getUriForFile(...); }
PRO
fi

# Il ponte degli inset (MainActivity.InsetsBridge) è chiamato solo dalla pagina.
if ! grep -q 'msnnext: JavascriptInterface' "$PROGUARD" 2>/dev/null; then
  cat >> "$PROGUARD" <<'PRO'

# msnnext: methods called from the page through addJavascriptInterface.
-keepclassmembers class * { @android.webkit.JavascriptInterface <methods>; }
PRO
fi

# Backup disattivato: allowBackup copre Android <= 11, le regole di estrazione
# coprono backup cloud e trasferimento tra dispositivi da Android 12.
if ! grep -q 'android:allowBackup' "$MANIFEST"; then
  perl -0pi -e 's|<application\b|<application\n        android:allowBackup="false"\n        android:fullBackupContent="false"\n        android:dataExtractionRules="\@xml/data_extraction_rules"|' "$MANIFEST"
  grep -q 'android:allowBackup="false"' "$MANIFEST" || {
    echo "Impossibile disattivare il backup in $MANIFEST" >&2
    exit 1
  }
fi
mkdir -p "$(dirname "$EXTRACTION")"
cat > "$EXTRACTION" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<data-extraction-rules>
    <cloud-backup>
        <exclude domain="root" path="." />
        <exclude domain="file" path="." />
        <exclude domain="database" path="." />
        <exclude domain="sharedpref" path="." />
        <exclude domain="external" path="." />
    </cloud-backup>
    <device-transfer>
        <exclude domain="root" path="." />
        <exclude domain="file" path="." />
        <exclude domain="database" path="." />
        <exclude domain="sharedpref" path="." />
        <exclude domain="external" path="." />
    </device-transfer>
</data-extraction-rules>
XML

# La tastiera ridimensiona la finestra invece di spostarla (vedi MainActivity).
if ! grep -q 'android:windowSoftInputMode' "$MANIFEST"; then
  perl -0pi -e 's|android:name="\.MainActivity"|android:name=".MainActivity"\n            android:windowSoftInputMode="adjustResize"|' "$MANIFEST"
  grep -q 'android:windowSoftInputMode="adjustResize"' "$MANIFEST" || {
    echo "Impossibile impostare windowSoftInputMode in $MANIFEST" >&2
    exit 1
  }
fi

ACTIVITY="$(find "$MAIN/java" -name MainActivity.kt | head -n 1)"
if [[ -z "$ACTIVITY" ]]; then
  echo "MainActivity.kt non trovata in $MAIN/java" >&2
  exit 1
fi
PACKAGE_LINE="$(grep -m1 '^package ' "$ACTIVITY")"

# Servizio in primo piano per restare collegati in background.
for permission in FOREGROUND_SERVICE FOREGROUND_SERVICE_SPECIAL_USE POST_NOTIFICATIONS; do
  if ! grep -q "android.permission.$permission\"" "$MANIFEST"; then
    perl -0pi -e 's|(\n\s*<application)|\n    <uses-permission android:name="android.permission.'"$permission"'" />$1|' "$MANIFEST"
    grep -q "android.permission.$permission\"" "$MANIFEST" || {
      echo "Impossibile aggiungere $permission a $MANIFEST" >&2
      exit 1
    }
  fi
done
if ! grep -q 'android:name=".KeepAliveService"' "$MANIFEST"; then
  perl -0pi -e 's|(\n\s*</application>)|\n        <service\n            android:name=".KeepAliveService"\n            android:exported="false"\n            android:stopWithTask="true"\n            android:foregroundServiceType="specialUse">\n            <property\n                android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"\n                android:value="Keeps the peer-to-peer connection open to receive messages: the app has no push server." />\n        </service>$1|' "$MANIFEST"
  grep -q 'android:name=".KeepAliveService"' "$MANIFEST" || {
    echo "Impossibile dichiarare KeepAliveService in $MANIFEST" >&2
    exit 1
  }
fi
mkdir -p "$MAIN/res/drawable"
cat > "$MAIN/res/drawable/ic_msnnext_status.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="24dp"
    android:height="24dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="#FFFFFFFF"
        android:pathData="M4,3h16a2,2 0,0 1,2 2v11a2,2 0,0 1,-2 2H9l-5,4v-4a2,2 0,0 1,-2 -2V5a2,2 0,0 1,2 -2z" />
</vector>
XML
{
  echo "$PACKAGE_LINE"
  cat <<'KOTLIN'

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import java.util.Locale

// msnnext: generata da scripts/patch-android-project.sh, non modificarla qui.
// Servizio in primo piano che tiene vivo il processo (e quindi il nodo P2P)
// mentre l'app è in background. Non fa altro: la rete resta nel core Rust.
class KeepAliveService : Service() {
  override fun onBind(intent: Intent?): IBinder? = null

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    val italian = Locale.getDefault().language == "it"
    if (Build.VERSION.SDK_INT >= 26) {
      val channel = NotificationChannel(
        CHANNEL,
        if (italian) "Connessione in background" else "Background connection",
        NotificationManager.IMPORTANCE_LOW
      )
      channel.setShowBadge(false)
      getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
    }
    val open = PendingIntent.getActivity(
      this,
      0,
      Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
      PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
    )
    val notification = NotificationCompat.Builder(this, CHANNEL)
      .setSmallIcon(R.drawable.ic_msnnext_status)
      .setContentTitle("msnnext")
      .setContentText(if (italian) "Connesso per ricevere i messaggi" else "Connected to receive messages")
      .setOngoing(true)
      .setShowWhen(false)
      .setPriority(NotificationCompat.PRIORITY_LOW)
      .setContentIntent(open)
      .build()
    return try {
      if (Build.VERSION.SDK_INT >= 34) {
        startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
      } else {
        startForeground(NOTIFICATION_ID, notification)
      }
      START_STICKY
    } catch (error: Exception) {
      // Avvio non consentito in questo momento (app non visibile): si
      // riprova alla prossima apertura.
      stopSelf()
      START_NOT_STICKY
    }
  }

  companion object {
    private const val CHANNEL = "msnnext-background"
    private const val NOTIFICATION_ID = 0x6d736e
    private const val PREFERENCES = "msnnext-native"
    private const val ENABLED = "background"

    fun enabled(context: Context): Boolean =
      context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).getBoolean(ENABLED, true)

    fun setEnabled(context: Context, enabled: Boolean) {
      context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit().putBoolean(ENABLED, enabled).apply()
      apply(context)
    }

    // Avvia o ferma il servizio secondo la scelta dell'utente. Va chiamata
    // con l'app visibile: da Android 12 un servizio in primo piano non parte
    // dal background.
    fun apply(context: Context) {
      val intent = Intent(context, KeepAliveService::class.java)
      try {
        if (enabled(context)) ContextCompat.startForegroundService(context, intent)
        else context.stopService(intent)
      } catch (error: Exception) {
        // Senza servizio l'app funziona come prima: solo in primo piano.
      }
    }
  }
}
KOTLIN
} > "$(dirname "$ACTIVITY")/KeepAliveService.kt"
{
  echo "$PACKAGE_LINE"
  cat <<'KOTLIN'

import android.graphics.Color
import android.os.Bundle
import android.view.View
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

// msnnext: generata da scripts/patch-android-project.sh, non modificarla qui.
// Con l'edge-to-edge Android non ridimensiona più la finestra quando si apre
// la tastiera e la sposta in su: qui la WebView si restringe sopra la
// tastiera (padding pari all'inset IME) e l'interfaccia riceve gli inset veri
// delle barre di sistema come variabili CSS (--safe-*), perché
// env(safe-area-inset-*) nella WebView non è affidabile.
class MainActivity : TauriActivity() {
  @Volatile private var insetsJson = "{}"
  private var webView: WebView? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
    val content = findViewById<View>(android.R.id.content)
    ViewCompat.setOnApplyWindowInsetsListener(content) { view, insets ->
      val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
      val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
      val keyboard = insets.isVisible(WindowInsetsCompat.Type.ime()) && ime.bottom > bars.bottom
      view.setPadding(0, 0, 0, if (keyboard) ime.bottom else 0)
      val density = resources.displayMetrics.density
      fun dp(px: Int) = px / density
      insetsJson = "{\"top\":${dp(bars.top)},\"right\":${dp(bars.right)}," +
        "\"bottom\":${if (keyboard) 0f else dp(bars.bottom)},\"left\":${dp(bars.left)},\"keyboard\":$keyboard}"
      publishInsets()
      // Gli inset li gestisce la pagina tramite --safe-*: la WebView non li
      // riapplica una seconda volta.
      WindowInsetsCompat.CONSUMED
    }
  }

  override fun onStart() {
    super.onStart()
    // L'app è visibile: è il momento in cui il servizio può partire.
    KeepAliveService.apply(this)
  }

  override fun onWebViewCreate(webView: WebView) {
    this.webView = webView
    webView.addJavascriptInterface(InsetsBridge(), "MsnNativeInsets")
    webView.addJavascriptInterface(BackgroundBridge(), "MsnNativeBackground")
    findViewById<View>(android.R.id.content)?.let { ViewCompat.requestApplyInsets(it) }
  }

  private fun publishInsets() {
    val target = webView ?: return
    val json = insetsJson
    target.post { target.evaluateJavascript("window.__msnInsets && window.__msnInsets($json)", null) }
  }

  // Impostazione "resta collegato in background".
  inner class BackgroundBridge {
    @JavascriptInterface
    fun isEnabled(): Boolean = KeepAliveService.enabled(this@MainActivity)

    @JavascriptInterface
    fun setEnabled(enabled: Boolean) {
      runOnUiThread { KeepAliveService.setEnabled(this@MainActivity, enabled) }
    }
  }

  inner class InsetsBridge {
    @JavascriptInterface
    fun get(): String = insetsJson

    // Colore dello spazio sotto la WebView che si vede mentre la tastiera
    // scorre (per esempio tornando dal pannello emoticon alla tastiera).
    @JavascriptInterface
    fun setBackdrop(color: String) {
      val parsed = try { Color.parseColor(color) } catch (error: IllegalArgumentException) { return }
      runOnUiThread { findViewById<View>(android.R.id.content)?.setBackgroundColor(parsed) }
    }
  }
}
KOTLIN
} > "$ACTIVITY"

echo "Progetto Android pronto (aggiornamenti APK, servizio in background): $PROJECT"

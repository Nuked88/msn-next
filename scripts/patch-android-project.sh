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

  override fun onWebViewCreate(webView: WebView) {
    this.webView = webView
    webView.addJavascriptInterface(InsetsBridge(), "MsnNativeInsets")
    findViewById<View>(android.R.id.content)?.let { ViewCompat.requestApplyInsets(it) }
  }

  private fun publishInsets() {
    val target = webView ?: return
    val json = insetsJson
    target.post { target.evaluateJavascript("window.__msnInsets && window.__msnInsets($json)", null) }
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

echo "Progetto Android pronto per gli aggiornamenti APK: $PROJECT"

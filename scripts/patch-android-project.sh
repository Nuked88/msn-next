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

echo "Progetto Android pronto per gli aggiornamenti APK: $PROJECT"

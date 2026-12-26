# Rigenera src/lib/standardEmoji.ts: npm pack emojibase-data, poi
# python3 scripts/gen-standard-emoji.py <cartella package> src/lib/standardEmoji.ts
import json, sys
src = sys.argv[1]; out = sys.argv[2]
data = json.load(open(src + '/en/data.json'))
keys = ['smileys','people','nature','food','travel','activities','objects','symbols','flags']
groups = {0:'smileys',1:'people',3:'nature',4:'food',5:'travel',6:'activities',7:'objects',8:'symbols',9:'flags'}
by = {k: [] for k in keys}
for e in sorted(data, key=lambda e: e.get('order', 1e9)):
    g = e.get('group')
    if g not in groups or e.get('version', 99) > 15.0: continue
    by[groups[g]].append(e['emoji'])
lines = ["// Generato con scripts/gen-standard-emoji.py da emojibase-data 18 (gruppi Unicode, solo emoji fino alla",
         "// versione 15.0, senza varianti di tono della pelle). I glifi sono",
         "// separati da spazi per tenere il file piccolo.",
         "",
         "export type StandardEmojiGroup = { key: string; icon: string; emojis: string[] }",
         "",
         "const RAW: [string, string, string][] = ["]
icons = {'smileys':'😀','people':'👋','nature':'🐻','food':'🍔','travel':'🚗','activities':'⚽','objects':'💡','symbols':'🔣','flags':'🏁'}
for k in keys:
    lines.append(f"  [{json.dumps(k)}, {json.dumps(icons[k], ensure_ascii=False)}, {json.dumps(' '.join(by[k]), ensure_ascii=False)}],")
lines += ["]", "",
  "export const STANDARD_EMOJI_GROUPS: StandardEmojiGroup[] = RAW.map(([key, icon, emojis]) => ({ key, icon, emojis: emojis.split(' ') }))", ""]
open(out, 'w').write('\n'.join(lines))
print({k: len(v) for k, v in by.items()}, sum(map(len, by.values())))

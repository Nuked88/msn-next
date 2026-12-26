// Intl.DateTimeFormat costa molto da creare (toLocaleTimeString ne crea uno
// a ogni chiamata): qui ne teniamo uno per lingua e formato, così la lista
// delle chat e le cronologie lunghe non rifanno lo stesso lavoro ogni volta.
const cache = new Map<string, Intl.DateTimeFormat>()

export function dateFormat(locale: string | string[] | undefined, options: Intl.DateTimeFormatOptions) {
  const key = `${Array.isArray(locale) ? locale.join(',') : locale ?? ''}|${JSON.stringify(options)}`
  let format = cache.get(key)
  if (!format) {
    format = new Intl.DateTimeFormat(locale, options)
    cache.set(key, format)
  }
  return format
}

/** Ore e minuti di un messaggio (sempre a 24 ore, come prima). */
export function clockTime(ms: number) {
  return dateFormat('it', { hour: '2-digit', minute: '2-digit' }).format(ms)
}

/** Stesso giorno di calendario, nell'ora locale. */
export function sameLocalDay(a: number, b: number) {
  const x = new Date(a)
  const y = new Date(b)
  return x.getFullYear() === y.getFullYear() && x.getMonth() === y.getMonth() && x.getDate() === y.getDate()
}

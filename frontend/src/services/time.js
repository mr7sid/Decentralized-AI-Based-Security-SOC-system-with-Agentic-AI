export const TIME_ZONE = 'Asia/Karachi'
export const TIME_ZONE_LABEL = 'PKT (UTC+05:00)'
const options = { timeZone: TIME_ZONE, year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: true }
export function parsedTime(value) {
  if (typeof value !== 'string' || !value.trim()) return null
  // Legacy offset-free database timestamps are UTC, never browser local time.
  const normalized = /^\d{4}-\d\d-\d\d[T ]\d\d:\d\d/.test(value) && !/(Z|[+-]\d\d:?\d\d)$/i.test(value) ? value.replace(' ', 'T') + 'Z' : value
  const date = new Date(normalized)
  return Number.isFinite(date.getTime()) ? date : null
}
export function pktTimestamp(value) {
  const date = parsedTime(value)
  if (!date) return 'Not available'
  return new Intl.DateTimeFormat('en-GB', options).format(date).replace(/\b(am|pm)\b/g, x => x.toUpperCase()) + ' PKT'
}
export function pktClock(value) {
  const date = parsedTime(value)
  return date ? new Intl.DateTimeFormat('en-GB', { timeZone: TIME_ZONE, hour: '2-digit', minute: '2-digit', hour12: false }).format(date) : '—'
}
export function utcTooltip(value) { const date = parsedTime(value); return date ? date.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : 'Not available' }
export function pktInput(value) {
  const date = parsedTime(value)
  if (!date) return ''
  const parts = new Intl.DateTimeFormat('en-CA', { timeZone: TIME_ZONE, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(date)
  const p = Object.fromEntries(parts.map(x => [x.type, x.value]))
  return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`
}
export function pktInputToUtc(value) {
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(value) || Number(value.slice(0, 4)) === 0) return ''
  // Resolve wall-clock fields through the IANA timezone, including historical
  // offsets. Comparing the round trip rejects impossible dates/DST gaps.
  const wall = Date.parse(value + 'Z')
  if (!Number.isFinite(wall)) return ''
  let candidate = wall
  for (let i = 0; i < 3; i++) {
    if (!Number.isFinite(candidate)) return ''
    candidate += wall - Date.parse(pktInput(new Date(candidate).toISOString()) + 'Z')
  }
  if (!Number.isFinite(candidate)) return ''
  const result = new Date(candidate).toISOString()
  return pktInput(result) === value ? result : ''
}

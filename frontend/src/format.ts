/** Logs are shown in UTC so the times match the file. */
export function formatTime(iso: string | null, withDate = true): string {
  if (!iso) return 'No time given'
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: 'UTC',
    ...(withDate ? { day: 'numeric', month: 'short' } : {}),
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(new Date(iso))
}

export function formatDuration(seconds: number): string {
  const units: [number, string][] = [
    [86400, 'day'],
    [3600, 'hour'],
    [60, 'minute'],
  ]
  for (const [size, name] of units) {
    if (seconds >= size && seconds % size === 0) {
      const n = seconds / size
      return n === 1 ? name : `${n} ${name}s`
    }
  }
  return seconds === 1 ? 'second' : `${seconds} seconds`
}

/** A round number at or above the value, for the top of a chart axis. */
export function niceMax(value: number): number {
  if (value <= 4) return 4
  const power = 10 ** Math.floor(Math.log10(value))
  return [1, 2, 4, 6, 8, 10].map((m) => m * power).find((n) => n >= value)!
}

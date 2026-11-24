export function certificateDate(value, locale, now = Date.now(), includeRelative = true) {
  const instant = new Date(value);
  const date = new Intl.DateTimeFormat(locale, { day: '2-digit', month: '2-digit', year: 'numeric' }).format(instant);
  const time = new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit' }).format(instant);
  if (!includeRelative) return `${date} ${time}`;
  const seconds = (instant.getTime() - now) / 1000;
  const units = [['year', 365.25 * 86400], ['month', 30.4375 * 86400], ['day', 86400], ['hour', 3600], ['minute', 60]];
  const [unit, size] = units.find(([, size]) => Math.abs(seconds) >= size) || ['second', 1];
  const relative = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' }).format(Math.round(seconds / size) || 0, unit);
  return `${date} ${time} (${relative})`;
}

// Numbers and times as people read them.

function scaled(value, units, step = 1000) {
  let index = 0;
  while (value >= step && index < units.length - 1) {
    value /= step;
    index += 1;
  }
  const digits = value >= 100 || index === 0 ? 0 : value >= 10 ? 1 : 2;
  return `${Number(value.toFixed(digits))} ${units[index]}`;
}

export const bytes = (n) => scaled(n, ["B", "kB", "MB", "GB", "TB"]);
/** Takes bytes per second; network speed is usually given in bits. */
export const rate = (n) => scaled(n * 8, ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"]);
export const count = (n) => n.toLocaleString("en");

const clockFormat = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const dateFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });

export const clock = (seconds) => clockFormat.format(seconds * 1000);
export const preciseClock = (seconds) => `${clock(seconds)}.${String(Math.floor((seconds % 1) * 1000)).padStart(3, "0")}`;
export const date = (seconds) => dateFormat.format(seconds * 1000);

const dayFormat = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short" });
const weekdayFormat = new Intl.DateTimeFormat("en-GB", { weekday: "short" });
const shortDateFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" });
export const weekday = (date) => weekdayFormat.format(date);
export const shortDate = (date) => shortDateFormat.format(date);
/** These three take a Date. */
export const day = (date) => dayFormat.format(date);

export function duration(seconds) {
  if (seconds < 60) return `${Math.max(0, Math.round(seconds))} s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172800) return `${Number((seconds / 3600).toFixed(1))} h`;
  return `${Math.round(seconds / 86400)} days`;
}

export function ago(seconds) {
  const age = Date.now() / 1000 - seconds;
  if (age < 5) return "now";
  return age < 86400 ? `${duration(age)} ago` : date(seconds);
}

/** A part of a whole, where little is never shown as nothing. */
export function share(part, whole) {
  const percent = (part / Math.max(whole, 1)) * 100;
  return percent >= 1 ? `${Math.round(percent)}%` : percent > 0 ? "<1%" : "0%";
}

export const plural = (n, word) => `${count(n)} ${word}${n === 1 ? "" : "s"}`;

// Wording for the website's badge panel. The server decides whether the badge shows; this only explains its answer.
export function badgeStatus(view) {
  if (!view) return { tone: "muted", text: "" };
  if (!view.enabled) return { tone: "muted", text: "Off. Nothing is public." };
  if (view.showing) return { tone: "good", text: `Showing: Grade ${view.grade}, scanned ${shortDate(view.scanned_at)}.` };
  return { tone: "warn", text: `Switched on, but showing nothing right now: ${view.message || "no current result."}` };
}

export function shortDate(iso) {
  const day = new Date(iso);
  if (Number.isNaN(day.getTime())) return "";
  return day.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

export const BADGE_RULES = (view) =>
  `It shows only while ownership is verified and the latest full scan finished completely with grade ${view?.min_grade || "B"} or better, at most ${view?.max_age_days || 30} days ago. ` +
  "Accepted risks still count. Otherwise the image is empty and the page says there is no current result. Only the website name, the grade and the date are public. " +
  `Changes can take up to ${view?.cache_minutes || 10} minutes to show everywhere.`;

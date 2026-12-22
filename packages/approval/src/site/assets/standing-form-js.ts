// SPDX-License-Identifier: BUSL-1.1
/**
 * The shared picker and restatement fragment of the standing approval forms
 * (plan 2026-12-08 §3.5 "Pickers"; Card G1, wired into the approval page by
 * F2). A JavaScript source string that a page script is composed with
 * (`STANDING_FORM_JS + pageScript`, the way `APP_CSS` composes
 * `APPROVAL_CSS`), so each page still loads one script under
 * `script-src 'self'`. It writes text only (`textContent`), never HTML; no
 * eval, no inline handlers, nothing from another origin.
 *
 * It defines one global, `STANDING_FORM`, and binds to fields by NAME
 * inside the element it is given (`root`, usually the `<form>`), so it is
 * page-agnostic. Fields it reads when present:
 *
 *   standingLife (approval page: preset minutes) | standingLifeDays (/grants: whole days)
 *   standingUsesPerHour, standingSignUsesPerHour (the signing rate),
 *   standingMaxUses, standingNotify, standingGitClean (checkbox)
 *   standingNotBefore   <input type="datetime-local">, with `data-min-ms` /
 *                       `data-max-ms` (the server's instants) and min/max
 *   standingWindowStart, standingWindowEnd   <input type="time">
 *   standingWindowDays  seven checkboxes, values Mon..Sun
 *   standingTz          <select> of IANA zones
 *   standingMinInterval
 * and, optionally, an element `#standingTzNote` for the "your zone is not
 * in the list" note.
 *
 *   STANDING_FORM.init(root) → { zone, known, added }
 *     Pre-sets `standingTz` to the browser's zone when the list holds it
 *     (`known`); a valid zone the list lacks (V8's list has `Asia/Calcutta`,
 *     browsers may report `Asia/Kolkata`) is added as an option, text only,
 *     and selected (`added`); otherwise the server's default stays and the
 *     note is written. It keeps the `standingNotBefore` min/max equal to the
 *     server's instants shown in the selected zone (again on every zone
 *     change; a picked start the moved range no longer holds is cleared,
 *     never converted or clamped). A page whose picker carries no
 *     `data-min-ms` / `data-max-ms`
 *     (the approval page, Card F1) has them derived first from its min/max,
 *     read in the zone the server pre-selected.
 *   STANDING_FORM.read(root) → { ok: true, values } | { ok: false, field, message }
 *     The fields above as strings (a radio group, `standingLife` on the
 *     approval page, gives its checked value; `standingWindowDays` an array,
 *     `standingGitClean` a boolean). Refuses a zone the list or `Intl` does
 *     not know, a malformed, out-of-range, spring-forward-gap or repeated
 *     start, a start the life (from the server clock the page carries) cannot
 *     reach or that would end past maxDays, a life, rate, total or interval
 *     that is not a whole number within its input's min/max (or empty where
 *     `required`; a control inside a hidden container is not checked, except
 *     the approval page's rate, which the life alone decides), and
 *     a malformed or empty window. The server checks all of it
 *     again; this only spares a round trip.
 *   STANDING_FORM.restate(values, nowMs) → string[]
 *     The confirmation lines shown before the passkey step: the start, the
 *     end and the daily window, each in words in its zone with the zone's
 *     name and the absolute UTC time.
 *   STANDING_FORM.show(listEl, lines)
 *     Replaces `listEl`'s children with one `<li>` per line (text only).
 *   STANDING_FORM.localToUtc(local, tz) → { ok: true, ms } | { ok: false, reason }
 *     As the server's `localToUtc` (reasons malformed, zone, gap, repeated).
 */
export const STANDING_FORM_JS = `"use strict";
var STANDING_FORM = (function () {
  var DAY_MS = 86400000;
  var HOUR_MS = 3600000;
  var MINUTE_MS = 60000;
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var LOCAL = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2})$/;
  var HHMM = /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/;
  var WHOLE = /^[1-9][0-9]{0,8}$/;
  /** The numeric controls, with the words a refusal names them by. */
  var NUMBERS = [
    ["standingLifeDays", "The life in days"],
    ["standingUsesPerHour", "The number of uses in any hour"],
    ["standingSignUsesPerHour", "The number of signatures in any hour"],
    ["standingMaxUses", "The number of uses in all"],
    ["standingMinInterval", "The number of seconds between uses"]
  ];
  var ZONE_NAME = /^[A-Za-z_][A-Za-z0-9_+\-/]{0,63}$/;
  var VALUE_NAMES = ["standingLife", "standingLifeDays", "standingUsesPerHour", "standingSignUsesPerHour", "standingMaxUses", "standingNotify", "standingNotBefore", "standingWindowStart", "standingWindowEnd", "standingTz", "standingMinInterval"];

  function field(root, name) {
    return root.querySelector('[name="' + name + '"]');
  }

  /** A radio group's checked value ("" when none is); any other control's value. */
  function valueOf(root, name) {
    var el = field(root, name);
    if (!el) return null;
    if (el.type !== "radio") return String(el.value || "");
    var v = "";
    each(root.querySelectorAll('[name="' + name + '"]'), function (r) {
      if (r.checked) v = String(r.value || "");
    });
    return v;
  }

  /** Whether el or a container of it inside root is hidden: a control the owner cannot see is not one Review asks about. */
  function hiddenIn(root, el) {
    for (var n = el; n && n !== root; n = n.parentNode) if (n.hidden === true) return true;
    return false;
  }

  function each(list, fn) {
    Array.prototype.forEach.call(list, fn);
  }

  function browserZone() {
    try {
      return new Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    } catch (e) {
      return "";
    }
  }

  function zoneOk(tz) {
    if (typeof tz !== "string" || tz === "") return false;
    try {
      new Intl.DateTimeFormat("en-US", { timeZone: tz });
      return true;
    } catch (e) {
      return false;
    }
  }

  function hasOption(sel, v) {
    var found = false;
    each(sel.options, function (o) {
      if (o.value === v) found = true;
    });
    return found;
  }

  function pad(n) {
    return (n < 10 ? "0" : "") + n;
  }

  /** The wall clock of instant ms in tz. */
  function parts(ms, tz) {
    var out = {};
    var f = new Intl.DateTimeFormat("en-US", { timeZone: tz, hourCycle: "h23", weekday: "short", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
    each(f.formatToParts(new Date(ms)), function (p) {
      out[p.type] = p.value;
    });
    return { y: Number(out.year), mo: Number(out.month), d: Number(out.day), h: Number(out.hour) % 24, mi: Number(out.minute), wd: out.weekday, zn: out.timeZoneName || "" };
  }

  function wallMs(p) {
    return Date.UTC(p.y, p.mo - 1, p.d, p.h, p.mi);
  }

  function localValue(p) {
    return p.y + "-" + pad(p.mo) + "-" + pad(p.d) + "T" + pad(p.h) + ":" + pad(p.mi);
  }

  function localToUtc(local, tz) {
    var m = LOCAL.exec(typeof local === "string" ? local : "");
    if (!m) return { ok: false, reason: "malformed" };
    var y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]), h = Number(m[4]), mi = Number(m[5]);
    if (y < 1970 || y > 9998 || mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59) return { ok: false, reason: "malformed" };
    var wall = Date.UTC(y, mo - 1, d, h, mi);
    var check = new Date(wall);
    if (check.getUTCMonth() !== mo - 1 || check.getUTCDate() !== d) return { ok: false, reason: "malformed" };
    if (!zoneOk(tz)) return { ok: false, reason: "zone" };
    var offsets = [];
    for (var k = -15; k <= 15; k++) {
      var t = wall + k * HOUR_MS;
      var off = wallMs(parts(t, tz)) - t;
      if (offsets.indexOf(off) < 0) offsets.push(off);
    }
    var found = [];
    each(offsets, function (o) {
      var t = wall - o;
      if (wallMs(parts(t, tz)) === wall && found.indexOf(t) < 0) found.push(t);
    });
    if (found.length === 0) return { ok: false, reason: "gap" };
    if (found.length > 1) return { ok: false, reason: "repeated" };
    return { ok: true, ms: found[0] };
  }

  /** "Sat 3 Jan 2099, 09:00 GMT+11 in Australia/Sydney (2099-01-02 22:00 UTC)". */
  function inWords(ms, tz) {
    var p = parts(ms, tz);
    var utc = new Date(ms).toISOString().slice(0, 16).replace("T", " ") + " UTC";
    return p.wd + " " + p.d + " " + MONTHS[p.mo - 1] + " " + p.y + ", " + pad(p.h) + ":" + pad(p.mi) + (p.zn ? " " + p.zn : "") + " in " + tz + " (" + utc + ")";
  }

  /** The first window start at or after fromMs, on one of days (all when empty). */
  function nextStart(start, days, tz, fromMs) {
    for (var i = 0; i <= 8; i++) {
      var p = parts(fromMs + i * DAY_MS, tz);
      if (days.length > 0 && days.indexOf(p.wd) < 0) continue;
      var r = localToUtc(p.y + "-" + pad(p.mo) + "-" + pad(p.d) + "T" + start, tz);
      if (r.ok && r.ms >= fromMs) return r.ms;
    }
    return null;
  }

  function bounds(root) {
    var nb = field(root, "standingNotBefore");
    var sel = field(root, "standingTz");
    if (!nb || !sel || !zoneOk(sel.value)) return;
    var lo = Number(nb.getAttribute("data-min-ms"));
    var hi = Number(nb.getAttribute("data-max-ms"));
    if (lo > 0) nb.setAttribute("min", localValue(parts(lo, sel.value)));
    if (hi > 0) nb.setAttribute("max", localValue(parts(hi, sel.value)));
    // a picked start the moved range no longer holds is cleared, never converted or clamped: the owner picks again (G2-1)
    var v = String(nb.value || "");
    var min = nb.getAttribute("min");
    var max = nb.getAttribute("max");
    if (v !== "" && ((min && v < min) || (max && v > max))) nb.value = "";
  }

  /** The zone the server pre-selected (its \`selected\` attribute, not a value the browser may have restored), else UTC. */
  function serverZone(sel) {
    var z = "UTC";
    each(sel.options, function (o) {
      if (o.hasAttribute("selected")) z = o.value;
    });
    return z;
  }

  /**
   * A page that carries the server's instants only as the picker's min/max
   * attributes in the server's pre-selected zone (the approval page, Card F1)
   * gets them as data-min-ms / data-max-ms, read before the zone moves.
   */
  function serverInstants(root, sel) {
    var nb = field(root, "standingNotBefore");
    if (!nb || Number(nb.getAttribute("data-min-ms")) > 0) return;
    var tz = serverZone(sel);
    var lo = localToUtc(nb.getAttribute("min") || "", tz);
    var hi = localToUtc(nb.getAttribute("max") || "", tz);
    if (lo.ok && hi.ok && lo.ms <= hi.ms) {
      nb.setAttribute("data-min-ms", String(lo.ms));
      nb.setAttribute("data-max-ms", String(hi.ms));
    }
  }

  function init(root) {
    var sel = field(root, "standingTz");
    var zone = browserZone();
    var known = false;
    var added = false;
    if (sel) {
      serverInstants(root, sel);
      known = zone !== "" && hasOption(sel, zone);
      // a valid zone the list lacks (V8's list has Asia/Calcutta, not Asia/Kolkata): added as text and chosen (G1 review finding 8)
      if (!known && ZONE_NAME.test(zone) && zoneOk(zone)) {
        var opt = document.createElement("option");
        opt.value = zone;
        opt.textContent = zone;
        sel.appendChild(opt);
        added = true;
      }
      if (known || added) sel.value = zone;
      sel.addEventListener("change", function () {
        bounds(root);
      });
    }
    bounds(root);
    var note = root.querySelector("#standingTzNote");
    if (note && !known && !added && zone !== "") note.textContent = "Your browser's time zone (" + zone + ") is not in the list: choose the zone you mean.";
    return { zone: zone, known: known, added: added };
  }

  function fail(name, message) {
    return { ok: false, field: name, message: message };
  }

  function read(root) {
    var values = {};
    each(VALUE_NAMES, function (n) {
      var v = valueOf(root, n);
      if (v !== null) values[n] = v;
    });
    var days = [];
    each(root.querySelectorAll('[name="standingWindowDays"]'), function (el) {
      if (el.checked) days.push(el.value);
    });
    values.standingWindowDays = days;
    var git = field(root, "standingGitClean");
    if (git) values.standingGitClean = git.checked === true;

    var sel = field(root, "standingTz");
    var tz = values.standingTz || "";
    if (sel && (!hasOption(sel, tz) || !zoneOk(tz))) return fail("standingTz", "Choose a time zone from the list.");
    // a number Review cannot create is refused here, so no confirm step is offered that can only fail (G2 review finding 4)
    for (var i = 0; i < NUMBERS.length; i++) {
      var name = NUMBERS[i][0];
      var el = field(root, name);
      if (!el) continue;
      // the approval page's rate is a control only for a life above an hour; below it, hidden and never sent. The life
      // alone decides it, as it decides the sending: a container left hidden from an earlier life must not skip the check
      var byLife = name === "standingUsesPerHour" && values.standingLife !== undefined;
      if (byLife && !(Number(values.standingLife) > 60)) continue;
      if (!byLife && hiddenIn(root, el)) continue;
      var v = values[name] || "";
      var lo = Number(el.getAttribute("min") || "1");
      var hi = el.getAttribute("max") ? Number(el.getAttribute("max")) : Infinity;
      var range = " a whole number from " + lo + (hi < Infinity ? " to " + hi : " up") + ".";
      if (v === "") {
        if (el.hasAttribute("required")) return fail(name, NUMBERS[i][1] + " is required:" + range);
        continue;
      }
      if (!WHOLE.test(v) || Number(v) < lo || Number(v) > hi) return fail(name, NUMBERS[i][1] + " must be" + range);
    }
    var nb = field(root, "standingNotBefore");
    if (values.standingNotBefore) {
      var r = localToUtc(values.standingNotBefore, tz);
      if (!r.ok && r.reason === "gap") return fail("standingNotBefore", "That start time does not exist in " + tz + " (the clocks go forward then). Choose another time.");
      if (!r.ok && r.reason === "repeated") return fail("standingNotBefore", "That start time happens twice in " + tz + " (the clocks go back then). Choose another time.");
      if (!r.ok) return fail("standingNotBefore", "That start time is not valid.");
      var min = nb ? nb.getAttribute("min") : null;
      var max = nb ? nb.getAttribute("max") : null;
      if ((min && values.standingNotBefore < min) || (max && values.standingNotBefore > max)) return fail("standingNotBefore", "That start time is outside the allowed range.");
      // the life, from the server's clock the page carries: a start at or after the end decides nothing, and an end
      // past maxDays from now (the picker's latest instant plus its minute) is refused by the server
      var servedAt = nb ? Number(nb.getAttribute("data-min-ms")) : NaN;
      var latest = nb ? Number(nb.getAttribute("data-max-ms")) + MINUTE_MS : NaN;
      var lifeDays = Number(values.standingLifeDays);
      var lifeMinutes = Number(values.standingLife);
      var end = lifeDays > 0 && servedAt > 0 ? servedAt + lifeDays * DAY_MS : lifeMinutes > 0 ? r.ms + lifeMinutes * MINUTE_MS : NaN;
      if (!isNaN(end)) {
        if (r.ms >= end) return fail("standingNotBefore", "That start time is after the life ends: choose an earlier start or a longer life.");
        if (latest > 0 && end > latest) return fail("standingNotBefore", "With that start it would end later than allowed: choose an earlier start or a shorter life.");
      }
    }
    var s = values.standingWindowStart || "";
    var e = values.standingWindowEnd || "";
    if (s !== "" || e !== "" || days.length > 0) {
      if (!HHMM.test(s)) return fail("standingWindowStart", "Choose when the daily window starts.");
      if (!HHMM.test(e)) return fail("standingWindowEnd", "Choose when the daily window ends.");
      if (s === e) return fail("standingWindowEnd", "The window must end at another time than it starts.");
    }
    return { ok: true, values: values };
  }

  function restate(values, nowMs) {
    var tz = values.standingTz || "UTC";
    var lines = [];
    var start = nowMs;
    if (values.standingNotBefore) {
      var r = localToUtc(values.standingNotBefore, tz);
      if (r.ok) start = r.ms;
      lines.push("Starts " + inWords(start, tz) + ".");
    } else {
      lines.push("Starts now: " + inWords(nowMs, tz) + ".");
    }
    var days = Number(values.standingLifeDays);
    var minutes = Number(values.standingLife);
    if (days > 0) lines.push("Ends " + inWords(nowMs + days * DAY_MS, tz) + ", " + days + " day" + (days === 1 ? "" : "s") + " after it is created.");
    else if (minutes > 0) lines.push("Ends " + inWords(start + minutes * MINUTE_MS, tz) + ".");
    var s = values.standingWindowStart;
    var e = values.standingWindowEnd;
    if (s && e) {
      var wd = values.standingWindowDays || [];
      var next = nextStart(s, wd, tz, start);
      lines.push(
        "Only between " + s + " and " + e + (e <= s ? " the next day" : "") + " in " + tz + ", " +
          (wd.length > 0 ? "starting on " + wd.join(", ") : "every day") +
          (next === null ? "." : "; the first window starts " + inWords(next, tz) + "."),
      );
    }
    return lines;
  }

  function show(listEl, lines) {
    while (listEl.firstChild) listEl.removeChild(listEl.firstChild);
    each(lines, function (line) {
      var li = document.createElement("li");
      li.textContent = String(line);
      listEl.appendChild(li);
    });
  }

  return { init: init, read: read, restate: restate, show: show, localToUtc: localToUtc };
})();
`;

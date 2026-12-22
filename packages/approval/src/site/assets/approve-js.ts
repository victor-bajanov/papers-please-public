// SPDX-License-Identifier: BUSL-1.1
import { STANDING_FORM_JS } from "./standing-form-js";
import { NO_SUBSCRIPTION_LINE } from "../pages/approval-blocks";

/**
 * `/assets/approve.js`: the approval page script (§5.4, Q19: served as a
 * constant, `script-src 'self'`, no inline code, no eval). It reads the
 * approval id, tier and the three CSRF tokens from `<main data-page=
 * "approval">`, and:
 *
 * - Approve, tier 2: POST `/r/<id>/begin`, `navigator.credentials.get`
 *   with the server's options (base64url ↔ ArrayBuffer), POST
 *   `/r/<id>/approve` with the nonce and the assertion as JSON.
 * - Approve, tier 1: POST `/r/<id>/approve` with the token only.
 * - Decline: POST `/r/<id>/decline`.
 *
 * On every approval page (pending or decided) it first rewrites the text of
 * each `time[datetime]` outside "Request details" to local time (the
 * details keep the server's UTC text), and while pending writes how long is
 * left before the approval expires into `#expires-in`, once a second.
 *
 * The review tick (SR-D23): on a page with `#review-ack` (a red or
 * dangerous review), Approve does nothing but ask for the tick until it is
 * ticked; then begin and approve carry `reviewAck: true`. A 400
 * `review_ack` (the review ended red after the page loaded) says to reload
 * and read it. Without the box no `reviewAck` key is ever sent.
 *
 * Every POST is JSON, same origin, with credentials. After a 200 or 409 the
 * page reloads itself (a GET of the same URL) to show what was decided,
 * except a begin refused with 409 `no_passkey` (every passkey suspended, or
 * none device-bound under policy), which shows a fixed message instead of
 * reloading forever; any other answer shows a fixed message with
 * `textContent`. Nothing the server
 * sends is written as HTML, and nothing is loaded from elsewhere.
 *
 * The timed standing approval block (Card F2, plan 2026-12-08 §3.5, §4.2),
 * when the page has it (`#standing`, Card F1's markup): the script is
 * composed with G1's `STANDING_FORM_JS` (one script, `script-src 'self'`),
 * moves the zone and the picker bounds to the browser's zone, and shows the
 * `usesPerHour` control only for a life above an hour. With "(no)" checked,
 * Approve is exactly the path above and begin carries no standing key. With
 * a life checked, Approve only restates the choice in words (each time in
 * its zone and in UTC, counted from the server's clock the page carries);
 * the passkey step starts from the restatement's own confirm button, and any
 * edit of the block, or Change, discards the restatement (during the
 * passkey prompt too: then no /approve is posted). Begin then
 * carries the restated choices (never `standingUsesPerHour` for a life of an
 * hour or less); `/approve` never carries a standing key. A refused begin or
 * approve is shown and never retried, least of all without the choices: the
 * owner chooses again.
 */
export const APPROVE_JS = `${STANDING_FORM_JS}
(function () {
  var main = document.querySelector('main[data-page="approval"]');
  if (!main) return;

  // Times: the server writes UTC; outside Request details, show local time instead (text only).
  function localText(ms) {
    var d = new Date(ms);
    try {
      return d.toLocaleString(undefined, {
        year: "numeric", month: "short", day: "numeric",
        hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short"
      });
    } catch (e) {
      return d.toString();
    }
  }
  var times = document.querySelectorAll ? document.querySelectorAll("time[datetime]") : [];
  for (var t = 0; t < times.length; t++) {
    if (times[t].closest && times[t].closest("details.more")) continue;
    var at = Date.parse(times[t].getAttribute("datetime") || "");
    if (!isNaN(at)) times[t].textContent = localText(at);
  }
  var expiresAt = document.querySelector('time[data-rel="expires"]');
  var expiresIn = document.getElementById("expires-in");
  function left(ms) {
    var s = Math.floor(ms / 1000);
    if (s < 60) return s + " s";
    if (s < 3600) return Math.floor(s / 60) + " min " + (s % 60) + " s";
    return Math.floor(s / 3600) + " h " + Math.floor((s % 3600) / 60) + " min";
  }
  if (expiresAt && expiresIn) {
    var end = Date.parse(expiresAt.getAttribute("datetime") || "");
    if (!isNaN(end)) {
      var tick = function () {
        var ms = end - Date.now();
        expiresIn.textContent = ms > 0 ? " (in " + left(ms) + ")" : " (time is up)";
      };
      tick();
      if (typeof setInterval === "function") setInterval(tick, 1000);
    }
  }

  var id = main.getAttribute("data-approval-id") || "";
  if (!/^[A-Za-z0-9_-]{22}$/.test(id)) return;
  var tier = main.getAttribute("data-tier");
  var csrf = {
    begin: main.getAttribute("data-csrf-begin") || "",
    approve: main.getAttribute("data-csrf-approve") || "",
    decline: main.getAttribute("data-csrf-decline") || ""
  };
  var base = "/r/" + id;
  var statusEl = document.getElementById("status");
  var buttons = [document.getElementById("approve"), document.getElementById("decline")];
  // the review tick (SR-D23): on a red or dangerous review page only; the server refuses an approve without it
  var ackEl = document.getElementById("review-ack");

  /** \`b\` with \`reviewAck: true\` when the page's tick is there and ticked. */
  function withAck(b) {
    if (ackEl && ackEl.checked === true) b.reviewAck = true;
    return b;
  }

  function say(text, isError) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.className = isError ? "status error" : "status";
  }

  function busy(on) {
    for (var i = 0; i < buttons.length; i++) if (buttons[i]) buttons[i].disabled = on;
  }

  function b64uToBuf(s) {
    var b = String(s).replace(/-/g, "+").replace(/_/g, "/");
    while (b.length % 4) b += "=";
    var bin = atob(b);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  }

  function post(step, body) {
    return fetch(base + "/" + step, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
  }

  function settle(res) {
    if (res.status === 200 || res.status === 409) {
      location.reload();
      return;
    }
    busy(false);
    if (res.status === 400 && res.json) {
      return res.json().then(
        function (body) {
          if (body && body.error === "review_ack") say("The review of this request needs your attention. Reload the page and read it. Nothing was approved.", true);
          else say("Something went wrong (400). Nothing was changed.", true);
        },
        function () {
          say("Something went wrong (400). Nothing was changed.", true);
        }
      );
    }
    if (res.status === 403) say("That was not accepted. Nothing was approved.", true);
    else if (res.status === 404) say("This approval is not available.", true);
    else say("Something went wrong (" + res.status + "). Nothing was changed.", true);
  }

  function requestOptions(o) {
    var pk = {
      challenge: b64uToBuf(o.challenge),
      rpId: o.rpId,
      userVerification: "required",
      timeout: o.timeout,
      allowCredentials: []
    };
    var list = o.allowCredentials || [];
    for (var i = 0; i < list.length; i++) {
      var c = { type: "public-key", id: b64uToBuf(list[i].id) };
      if (list[i].transports) c.transports = list[i].transports;
      pk.allowCredentials.push(c);
    }
    return { publicKey: pk };
  }

  function assertionJson(cred) {
    var r = cred.response;
    var out = {
      id: cred.id,
      rawId: bufToB64u(cred.rawId),
      type: cred.type,
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
      response: {
        clientDataJSON: bufToB64u(r.clientDataJSON),
        authenticatorData: bufToB64u(r.authenticatorData),
        signature: bufToB64u(r.signature)
      }
    };
    if (r.userHandle) out.response.userHandle = bufToB64u(r.userHandle);
    if (cred.authenticatorAttachment) out.authenticatorAttachment = cred.authenticatorAttachment;
    return out;
  }

  function beginRefused(res) {
    if (res.status !== 409) return settle(res);
    // a 409 is "already decided" (reload to show it) unless no passkey can be offered:
    // reloading then would only loop, so say so and stay
    return res.json().then(
      function (body) {
        if (body && body.error === "no_passkey") {
          busy(false);
          say("You need a usable passkey on this device for this approval. Ask an admin for help.", true);
          return;
        }
        settle(res);
      },
      function () {
        settle(res);
      }
    );
  }

  function approvePasskey() {
    return post("begin", withAck({ csrf: csrf.begin })).then(function (res) {
      if (res.status !== 200) return beginRefused(res);
      return res.json().then(function (begun) {
        say("Confirm with your passkey.", false);
        return navigator.credentials.get(requestOptions(begun.options)).then(function (cred) {
          if (!cred) throw new Error("no credential");
          return post("approve", withAck({ csrf: csrf.approve, nonce: begun.nonce, response: assertionJson(cred) })).then(settle);
        });
      });
    });
  }

  function failed() {
    busy(false);
    say("The passkey check did not finish. Nothing was approved.", true);
  }

  // ---- the timed standing approval block (Card F2) ----
  var standingEl = tier === "2" ? document.getElementById("standing") : null;
  var standing = standingEl ? standingSetup(standingEl) : null;

  function standingSetup(root) {
    var loadedAt = Date.now();
    STANDING_FORM.init(root);
    var nb = root.querySelector('[name="standingNotBefore"]');
    // the server's clock when it served the page (F1's picker bounds, read by the fragment's init)
    var servedAt = nb ? Number(nb.getAttribute("data-min-ms")) : NaN;
    var uphInput = root.querySelector('[name="standingUsesPerHour"]');
    var uph = uphInput ? uphInput.parentNode || uphInput : null;

    var box = document.createElement("div");
    box.setAttribute("id", "standing-confirm-box");
    box.className = "confirm";
    box.hidden = true;
    var head = document.createElement("p");
    head.textContent = "Check what will be allowed again before you confirm:";
    var list = document.createElement("ul");
    list.setAttribute("id", "standing-restate");
    list.className = "restate";
    var actions = document.createElement("div");
    actions.className = "actions";
    var go = document.createElement("button");
    go.setAttribute("type", "button");
    go.setAttribute("id", "standing-confirm");
    go.className = "primary";
    go.textContent = "Approve and allow again, with your passkey";
    var back = document.createElement("button");
    back.setAttribute("type", "button");
    back.setAttribute("id", "standing-back");
    back.textContent = "Change";
    actions.appendChild(go);
    actions.appendChild(back);
    box.appendChild(head);
    box.appendChild(list);
    box.appendChild(actions);
    root.appendChild(box);

    // edits counts every edit of the block (and Change): one during the passkey prompt aborts the approval
    var st = { root: root, box: box, list: list, go: go, reviewed: null, edits: 0, rateCeiling: uphInput ? String(uphInput.getAttribute("max") || "") : "" };

    st.life = function () {
      var v = "no";
      Array.prototype.forEach.call(root.querySelectorAll('[name="standingLife"]'), function (r) {
        if (r.checked) v = String(r.value);
      });
      return v;
    };
    // the server's clock now: when it served the page, plus the time since by the browser's clock (its offset cancels out)
    st.now = function () {
      return servedAt > 0 ? servedAt + Math.max(0, Date.now() - loadedAt) : NaN;
    };
    st.discard = function () {
      st.reviewed = null;
      box.hidden = true;
    };
    function lifeShown() {
      var life = st.life();
      if (uph) uph.hidden = !(life !== "no" && Number(life) > 60);
    }
    lifeShown();
    function edited() {
      st.edits++;
      st.discard();
    }
    root.addEventListener("change", function () {
      lifeShown();
      edited();
    });
    root.addEventListener("input", edited);
    back.addEventListener("click", edited);
    go.addEventListener("click", function () {
      // the snapshot taken at the restatement, captured now; it is spent whatever the answer
      var snap = st.reviewed;
      if (snap === null) return;
      st.reviewed = null;
      go.disabled = true;
      busy(true);
      say("", false);
      approveStanding(snap, st.edits).catch(standingFailed);
    });
    return st;
  }

  var NOTIFY_WORDS = {
    history: "Each use is recorded only in your history.",
    digest: "Each use is listed in a daily summary.",
    push: "Each use sends you a notification."
  };

  /** What will be allowed again, in words (the time lines come from the fragment). */
  function standingWhat(v, life) {
    // what the timed matcher matches (a device page carries #device-notes; any other caller is a service), never "exactly like it"
    var what = document.getElementById("device-notes") ? "with the same command, directory and secrets from this device" : "from the same service for the same action and target";
    var lines = ["This request is allowed again: later requests " + what + " are approved without asking you, each for one use."];
    // with the rate left empty the server stores the ceiling, so that is what is restated
    if (Number(life) > 60) {
      if (v.standingUsesPerHour) lines.push("At most " + v.standingUsesPerHour + " uses in any hour.");
      else if (standing && standing.rateCeiling) lines.push("At most " + standing.rateCeiling + " uses in any hour (your organisation's limit).");
    }
    lines.push(v.standingMaxUses ? "At most " + v.standingMaxUses + " uses in all." : "No limit on the number of uses in all.");
    if (NOTIFY_WORDS[v.standingNotify]) lines.push(NOTIFY_WORDS[v.standingNotify]);
    if (v.standingGitClean === true) lines.push("Only while the git tree is clean.");
    if (v.standingMinInterval) lines.push("At least " + v.standingMinInterval + " seconds between uses.");
    return lines;
  }

  /** The begin body: the token and the choices as restated, empty fields left out (STANDING_FIELDS, approve-service.ts). */
  function standingBody(v, life) {
    var b = { csrf: csrf.begin, standingLife: life };
    function put(k) {
      if (typeof v[k] === "string" && v[k] !== "") b[k] = v[k];
    }
    // the rate is a control only for a life above an hour; the input stays rendered and pre-filled when hidden
    if (Number(life) > 60) put("standingUsesPerHour");
    put("standingMaxUses");
    put("standingNotify");
    if (v.standingGitClean === true) b.standingGitClean = "on";
    // the zone only with a time that uses it: a plain life is never refused over a zone it does not use (CR-5)
    if (v.standingNotBefore || v.standingWindowStart || v.standingWindowEnd || (v.standingWindowDays && v.standingWindowDays.length > 0)) put("standingTz");
    put("standingNotBefore");
    put("standingWindowStart");
    put("standingWindowEnd");
    if (v.standingWindowDays && v.standingWindowDays.length > 0) b.standingWindowDays = v.standingWindowDays.slice();
    put("standingMinInterval");
    return b;
  }

  function standingReview() {
    var st = standing;
    st.discard();
    var life = st.life();
    var r = STANDING_FORM.read(st.root);
    if (!r.ok) return say(r.message, true);
    var now = st.now();
    if (!(now > 0)) return say("This page cannot show when the approval would start. Reload it and try again.", true);
    r.values.standingLife = life;
    STANDING_FORM.show(st.list, standingWhat(r.values, life).concat(STANDING_FORM.restate(r.values, now)));
    st.reviewed = standingBody(r.values, life);
    st.go.disabled = false;
    st.box.hidden = false;
    say("Check what will be allowed again, then confirm with your passkey.", false);
  }

  var STANDING_REFUSED = {
    gap: "That start time does not exist in the chosen time zone (the clocks go forward then). Choose another time.",
    repeated: "That start time happens twice in the chosen time zone (the clocks go back then). Choose another time.",
    unavailable: "A standing approval cannot be created now: you may already have as many as allowed.",
    not_offered: "Allowing this again is no longer offered for this approval.",
    invalid: "Those limits were not accepted.",
    no_subscription: ${JSON.stringify(NO_SUBSCRIPTION_LINE)}
  };

  /** A refusal after a begin that carried standing choices: shown, never retried; the owner chooses again. */
  function standingStop(text) {
    if (standing) standing.discard();
    busy(false);
    say(text, true);
  }

  function standingBeginRefused(res) {
    if (res.status === 400) {
      return res.json().then(
        function (body) {
          var why = body && body.error === "standing" ? STANDING_REFUSED[body.detail] || STANDING_REFUSED.invalid : "That was not accepted.";
          standingStop(why + " Nothing was approved.");
        },
        function () {
          standingStop("That was not accepted. Nothing was approved.");
        }
      );
    }
    if (res.status === 409) {
      return res.json().then(
        function (body) {
          if (body && body.error === "no_passkey") return standingStop("You need a usable passkey on this device for this approval. Ask an admin for help.");
          location.reload();
        },
        function () {
          location.reload();
        }
      );
    }
    return standingSettle(res);
  }

  function standingSettle(res) {
    // 200: approved (and created); 409: decided meanwhile; the reload shows which
    if (res.status === 200 || res.status === 409) {
      location.reload();
      return;
    }
    if (standing) standing.discard();
    settle(res);
  }

  function approveStanding(body, mark) {
    return post("begin", withAck(body)).then(function (res) {
      if (res.status !== 200) return standingBeginRefused(res);
      return res.json().then(function (begun) {
        say("Confirm with your passkey.", false);
        return navigator.credentials.get(requestOptions(begun.options)).then(function (cred) {
          if (!cred) throw new Error("no credential");
          // the block was edited while the prompt was open: what was signed is no longer what the page shows
          if (standing && standing.edits !== mark) return standingStop("The choices changed while the passkey prompt was open. Nothing was approved: check them and confirm again.");
          // the choices are bound by the challenge at begin; /approve carries none
          return post("approve", withAck({ csrf: csrf.approve, nonce: begun.nonce, response: assertionJson(cred) })).then(standingSettle);
        });
      });
    });
  }

  function standingFailed() {
    if (standing) standing.discard();
    failed();
  }

  var approveBtn = document.getElementById("approve");
  if (approveBtn) {
    approveBtn.addEventListener("click", function () {
      if (ackEl && ackEl.checked !== true) {
        say("Tick \u201cI have read the warning\u201d first. Nothing was approved.", true);
        return;
      }
      if (standing && standing.life() !== "no") return standingReview();
      busy(true);
      say("", false);
      var p = tier === "2" ? approvePasskey() : post("approve", withAck({ csrf: csrf.approve })).then(settle);
      p.catch(failed);
    });
  }

  var declineBtn = document.getElementById("decline");
  if (declineBtn) {
    declineBtn.addEventListener("click", function () {
      busy(true);
      say("", false);
      post("decline", { csrf: csrf.decline }).then(settle).catch(failed);
    });
  }
})();
`;

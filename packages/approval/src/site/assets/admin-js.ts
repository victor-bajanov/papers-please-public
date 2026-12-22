// SPDX-License-Identifier: BUSL-1.1
/**
 * `/assets/admin.js`: the page script of `/grants` and `/admin/*` (Q19:
 * served as a constant, `script-src 'self'`, no inline script). It picks its
 * behaviour from `<main data-page>` and sends every POST as JSON with the
 * page's CSRF token from `data-csrf`, same origin, to fixed paths.
 *
 * - `/grants`: a revoke button posts `{ grantId }` to `/grants/revoke`; a
 *   standing approval's revoke button posts `{ standingId }` to
 *   `/standing/revoke` (no passkey). The New standing approval form
 *   (Card G1): "Review" checks the pickers (`STANDING_FORM.read`) and shows
 *   the restatement of every time in words with its zone and UTC
 *   (`STANDING_FORM.restate`); only its "Create with passkey" button then
 *   posts `{ form }` to `/standing/begin`, asks for the passkey with the
 *   server's options, and posts `{ nonce, response, label, fromApprovalId }`
 *   to `/standing/create` (the server creates what it staged at begin, never
 *   a re-posted form).
 * - `/admin/*`: every action is begin → passkey → finish (§3.5 "fresh
 *   assertion"): `POST /admin/<action>/begin { body }`, then
 *   `navigator.credentials.get` with the server's options, then
 *   `POST /admin/<action>/finish { body, nonce, response }` with the same
 *   body (the server binds the assertion to it). `<action>` must be one of
 *   the fixed names below. Bodies come from a button's `data-body` JSON or
 *   from a form's fields (a `data-json` field is parsed as JSON).
 *
 * The New form's site release set editor (#72, SR10) is shown only while
 * the target kind is exactly `site` (the single release fields hidden then);
 * its 16 rows are server-rendered, and the script only shows, hides and
 * clears them ("Add host", "Remove") and posts each of the four repeated
 * fields as an array in row order; fields it hides (the set rows, or the
 * single release while the set is shown) are not posted. It creates no
 * element.
 *
 * `review-read` (card ADM, SR-D48) is one of those actions: its finish
 * answers a flagged review's intent, description and reasons (or that the
 * text was purged), which the script writes into `#review-text` as text
 * under its own fixed labels, and the page is not reloaded.
 *
 * Every value the server sends back is written with `textContent`.
 *
 * Composed with the shared picker fragment (`STANDING_FORM_JS`, first), so
 * the page still loads one script.
 */
import { STANDING_FORM_JS } from "./standing-form-js";
import { NO_SUBSCRIPTION_LINE } from "../pages/approval-blocks";

export const ADMIN_JS = STANDING_FORM_JS + `"use strict";
(function () {
  var main = document.querySelector("main[data-page]");
  if (!main) return;
  var page = main.getAttribute("data-page");
  var csrf = main.getAttribute("data-csrf") || "";
  var statusEl = document.getElementById("status");
  var resultEl = document.getElementById("result");

  var ACTIONS = ["user-create", "user-role", "link-add", "link-remove", "ticket-enrol", "ticket-recover", "policy-replace", "deprovision", "grant-revoke", "standing-revoke-all", "review-read"];

  var MESSAGES = {
    not_found: "That no longer exists.",
    last_admin: "Refused: this is the only active tenant admin. Make someone else an admin first.",
    user_inactive: "That user is not active.",
    invalid_user: "That user could not be created: check the email (it may already be in use) and the role.",
    invalid_policy: "That policy document is not valid. Nothing was changed.",
    invalid_link: "That account name is not valid.",
    unknown_deployment: "That deployment is not registered for this tenant.",
    principal_taken: "That account is already linked to someone else.",
    identity_taken: "That sign-in is already linked to someone else.",
    issuer_linked: "That user already has a sign-in linked.",
    cannot_issue: "A link cannot be issued for that user (an enrolled user needs a recovery link).",
    no_passkey: "You need a usable passkey for admin actions.",
    assertion_refused: "The passkey was not accepted. Try again.",
    invalid_request: "That request could not be read.",
    bad_json: "That is not valid JSON.",
    standing_disabled: "Standing approvals are turned off for this tenant.",
    invalid_form: "Some fields need another look.",
    invalid_spec: "That standing approval is not allowed by the current policy, or names a device that is not yours and active.",
    refused: "That standing approval could not be created. Check the device, label and limits, then start again.",
    too_many: "You already have the most standing approvals allowed. Revoke one first.",
    unavailable: "That cannot be done just now. Try again later.",
    no_passkey_standing: "You need a usable passkey to create a standing approval.",
    not_flagged: "This review was not flagged, so its text cannot be read.",
    // S16: the same fixed words as the page's prompt
    no_subscription: ${JSON.stringify(NO_SUBSCRIPTION_LINE)},
  };

  var FIELD_PROBLEMS = {
    required: "needed",
    invalid: "not valid",
    too_complex: "pattern too complex",
    out_of_range: "outside the allowed range",
    malformed: "not a valid time",
    gap: "does not exist in that time zone (the clocks go forward)",
    repeated: "happens twice in that time zone (the clocks go back)",
    zone: "unknown time zone",
    order: "not in sorted order",
  };

  // #72 SR10: the set editor's repeated fields have one label per row; a problem names the field by these fixed words
  var SET_NAMES = ["standingSetHost", "standingSetRef", "standingSetRefMode", "standingSetVersion"];
  var SINGLE_RELEASE_NAMES = ["standingReleaseRef", "standingReleaseRefMode", "standingReleaseVersion"];
  var FIELD_LABELS = {
    standingSetHost: "Set hosts",
    standingSetRef: "Set vault entries",
    standingSetRefMode: "Set match modes",
    standingSetVersion: "Set versions",
    standingTargetValueMode: "Target match mode",
    // #77: the device fieldset's no-masking box (its label wraps the input, so it has no label[for])
    standingNoMasking: "Output not masked",
  };

  function say(text, isError) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.className = isError ? "status error" : "status";
  }

  function fail(body, status) {
    var code = body && typeof body.error === "string" ? body.error : "";
    say(MESSAGES[code] || ("The request failed (" + status + ")."), true);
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

  function post(path, body) {
    body.csrf = csrf;
    return fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { return { status: r.status, ok: r.ok, body: j }; });
    });
  }

  function requestOptions(o) {
    var pk = Object.assign({}, o);
    pk.challenge = b64uToBuf(o.challenge);
    pk.allowCredentials = (o.allowCredentials || []).map(function (d) {
      var out = { type: "public-key", id: b64uToBuf(d.id) };
      if (d.transports) out.transports = d.transports;
      return out;
    });
    return pk;
  }

  function assertionJSON(c) {
    var r = c.response;
    var response = {
      clientDataJSON: bufToB64u(r.clientDataJSON),
      authenticatorData: bufToB64u(r.authenticatorData),
      signature: bufToB64u(r.signature),
    };
    if (r.userHandle) response.userHandle = bufToB64u(r.userHandle);
    var out = {
      id: c.id,
      rawId: bufToB64u(c.rawId),
      type: c.type,
      response: response,
      clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
    };
    if (c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
    return out;
  }

  // card ADM: one labelled line of the review answer; every value goes in as text
  function reviewLine(box, label, value) {
    var p = document.createElement("p");
    var l = document.createElement("strong");
    l.textContent = label + ": ";
    p.appendChild(l);
    var v = document.createElement("span");
    v.textContent = value;
    p.appendChild(v);
    box.appendChild(p);
  }

  function showReview(body) {
    var box = document.getElementById("review-text");
    if (!box) return;
    box.textContent = "";
    if (body && body.purged === true) {
      reviewLine(box, "Review", "The review text has been deleted (30-day retention).");
      return;
    }
    var r = body && body.review;
    if (!r || typeof r !== "object") return;
    reviewLine(box, "Result", String(r.result));
    reviewLine(box, "Dangerous", r.dangerous === true ? "yes" : "no");
    reviewLine(box, "Agent's stated intent (written by the agent, not checked)", typeof r.intent === "string" ? r.intent : "None given");
    reviewLine(box, "Reviewer's description (model output)", typeof r.description === "string" ? r.description : "None");
    var reasons = Array.isArray(r.reasons) ? r.reasons : [];
    if (reasons.length === 0) reviewLine(box, "Reviewer's reasons (model output)", "None");
    for (var i = 0; i < reasons.length; i++) {
      reviewLine(box, "Reviewer's reason (model output, " + String(reasons[i] && reasons[i].code) + ")", String(reasons[i] && reasons[i].text));
    }
    var note = document.createElement("p");
    note.textContent =
      "This read is recorded in the audit chain. " +
      (body.notified === true
        ? "A notice was sent to the user's devices."
        : "No notice reached the user's devices; the read is in their history and the audit chain.");
    box.appendChild(note);
  }

  function showResult(action, body) {
    if (action === "review-read") return showReview(body);
    if (!resultEl) return;
    resultEl.textContent = "";
    if (body && typeof body.url === "string") {
      var label = action === "ticket-recover" ? "Recovery link (valid from one hour, for 24 hours; shown once):" : "Enrolment link (valid 15 minutes; shown once):";
      var p = document.createElement("span");
      p.textContent = label + " ";
      var code = document.createElement("code");
      code.textContent = body.url;
      resultEl.appendChild(p);
      resultEl.appendChild(code);
      if (typeof body.notified === "number") {
        var n = document.createElement("span");
        n.textContent = " The user's devices notified: " + body.notified + ".";
        resultEl.appendChild(n);
      }
    }
  }

  function runAction(action, body) {
    if (ACTIONS.indexOf(action) < 0) return Promise.resolve();
    say("Confirm with your passkey…");
    return post("/admin/" + action + "/begin", { body: body }).then(function (b) {
      if (!b.ok) return fail(b.body, b.status);
      return navigator.credentials.get({ publicKey: requestOptions(b.body.options) }).then(assertionJSON).then(function (response) {
        return post("/admin/" + action + "/finish", { body: body, nonce: b.body.nonce, response: response }).then(function (f) {
          if (!f.ok) return fail(f.body, f.status);
          say("Done.");
          showResult(action, f.body);
          if (typeof f.body.url !== "string" && action !== "review-read") setTimeout(function () { location.reload(); }, 800);
        });
      }, function () {
        say("The passkey prompt was cancelled or not allowed.", true);
      });
    });
  }

  function guarded(el, fn) {
    el.disabled = true;
    Promise.resolve(fn()).then(function () { el.disabled = false; }, function () { el.disabled = false; say("Something went wrong.", true); });
  }

  if (page === "grants") {
    Array.prototype.forEach.call(document.querySelectorAll("[data-revoke-grant]"), function (el) {
      el.addEventListener("click", function () {
        guarded(el, function () {
          return post("/grants/revoke", { grantId: el.getAttribute("data-revoke-grant") }).then(function (r) {
            if (!r.ok) return fail(r.body, r.status);
            say("Revoked.");
            var li = el.closest("li");
            if (li) li.parentNode.removeChild(li);
          });
        });
      });
    });
  }

  if (page === "grants") {
    Array.prototype.forEach.call(document.querySelectorAll("[data-revoke-standing]"), function (el) {
      el.addEventListener("click", function () {
        guarded(el, function () {
          return post("/standing/revoke", { standingId: el.getAttribute("data-revoke-standing") }).then(function (r) {
            if (!r.ok) return fail(r.body, r.status);
            say("Revoked.");
            setTimeout(function () { location.reload(); }, 800);
          });
        });
      });
    });

    var form = document.querySelector("form[data-standing-form]");
    if (form) {
      var box = document.getElementById("standingConfirmBox");
      var restateList = document.getElementById("standingRestate");
      var confirmBtn = document.getElementById("standingConfirm");
      var backBtn = document.getElementById("standingBack");
      var pending = null;

      var collect = function () {
        var body = {};
        // fields the script hides are not posted (the server reads absent as blank), so a problem never names one the owner cannot see
        var setBox = form.querySelector("[data-set-editor]");
        var singleBox = form.querySelector("[data-single-release]");
        var setHidden = !!setBox && setBox.hidden;
        var singleHidden = !!singleBox && singleBox.hidden;
        var hiddenSetFields = [];
        // plan P10: the signing purpose the owner did not choose is not posted either (its block is hidden)
        var purposeBoxes = form.querySelectorAll("[data-sign-purpose]");
        for (var pb = 0; pb < purposeBoxes.length; pb++) {
          if (!purposeBoxes[pb].hidden) continue;
          var inBox = purposeBoxes[pb].querySelectorAll("[name]");
          for (var pf = 0; pf < inBox.length; pf++) hiddenSetFields.push(inBox[pf]);
        }
        // CR finding 1: once a kind is chosen, the other kinds' fieldsets (hidden) post nothing (e.g. a ticked "Output
        // not masked" box after switching to provider or sign), so the server never refuses a control the owner cannot
        // see. With no kind chosen the server refuses the missing kind first, and everything posts as before.
        var hiddenKindFields = [];
        var chosenKind = false;
        var kindChoices = form.querySelectorAll('input[name="standingCallerKind"]');
        for (var kc = 0; kc < kindChoices.length; kc++) if (kindChoices[kc].checked) chosenKind = true;
        var kindSets = chosenKind ? form.querySelectorAll("fieldset[data-kind]") : [];
        for (var ks = 0; ks < kindSets.length; ks++) {
          if (!kindSets[ks].hidden) continue;
          var inKind = kindSets[ks].querySelectorAll("[name]");
          for (var kf = 0; kf < inKind.length; kf++) hiddenKindFields.push(inKind[kf]);
        }
        var setRowsNow = form.querySelectorAll("[data-set-row]");
        for (var h = 0; h < setRowsNow.length; h++) {
          if (!setRowsNow[h].hidden) continue;
          var inRow = setRowsNow[h].querySelectorAll("[name]");
          for (var hf = 0; hf < inRow.length; hf++) hiddenSetFields.push(inRow[hf]);
        }
        for (var i = 0; i < form.elements.length; i++) {
          var f = form.elements[i];
          if (!f.name || f.disabled) continue;
          if (hiddenKindFields.indexOf(f) >= 0) continue;
          if (setHidden && SET_NAMES.indexOf(f.name) >= 0) continue;
          if (singleHidden && SINGLE_RELEASE_NAMES.indexOf(f.name) >= 0) continue;
          if (SET_NAMES.indexOf(f.name) < 0 && hiddenSetFields.indexOf(f) >= 0) continue;
          if (SET_NAMES.indexOf(f.name) >= 0) {
            // one item per rendered row, in row order; a row the page hides posts blank (its mode exact), so a value
            // put there by a browser or an extension is never bound without being shown
            if (!body[f.name]) body[f.name] = [];
            body[f.name].push(hiddenSetFields.indexOf(f) >= 0 ? (f.name === "standingSetRefMode" ? "exact" : "") : f.value);
          } else if (f.type === "radio") {
            if (f.checked) body[f.name] = f.value;
          } else if (f.type === "checkbox") {
            if (f.name === "standingWindowDays") {
              if (!body.standingWindowDays) body.standingWindowDays = [];
              if (f.checked) body.standingWindowDays.push(f.value);
            } else if (f.checked) {
              body[f.name] = "on";
            }
          } else {
            body[f.name] = f.value;
          }
        }
        return body;
      };

      var fieldProblems = function (fields) {
        var parts = [];
        Object.keys(fields || {}).forEach(function (name) {
          var label = document.querySelector('label[for="' + name + '"]');
          var what = FIELD_LABELS[name] || (label ? label.textContent : name);
          parts.push(what + ": " + (FIELD_PROBLEMS[fields[name]] || "not valid"));
        });
        return parts.join("; ");
      };

      form.addEventListener("submit", function (ev) {
        ev.preventDefault();
        var r = STANDING_FORM.read(form);
        if (!r.ok) return say(r.message, true);
        pending = collect();
        // the restatement comes before any passkey step
        // counted from the server instant the page carries (the notBefore picker's data-min-ms), not the browser clock (review finding 9)
        var nbField = form.querySelector('[name="standingNotBefore"]');
        var serverNow = nbField ? Number(nbField.getAttribute("data-min-ms")) : NaN;
        STANDING_FORM.show(restateList, STANDING_FORM.restate(r.values, serverNow > 0 ? serverNow : Date.now()));
        if (box) box.hidden = false;
        say("Check the times, then create it with your passkey.");
      });

      // any edit after Review discards the reviewed snapshot: the owner reviews again before a passkey step (review finding 1)
      var discard = function () {
        pending = null;
        if (box) box.hidden = true;
      };
      form.addEventListener("input", discard);
      form.addEventListener("change", discard);
      if (backBtn) backBtn.addEventListener("click", discard);

      if (confirmBtn) confirmBtn.addEventListener("click", function () {
        // the reviewed snapshot, taken at the click: only this local is used after the passkey prompt (G1 re-check nit R1)
        var snap = pending;
        if (snap === null) return;
        guarded(confirmBtn, function () {
          say("Confirm with your passkey…");
          return post("/standing/begin", { form: snap }).then(function (b) {
            if (!b.ok) {
              if (b.body && b.body.error === "invalid_form") return say(MESSAGES.invalid_form + " " + fieldProblems(b.body.fields), true);
              if (b.body && b.body.error === "no_passkey") return say(MESSAGES.no_passkey_standing, true);
              return fail(b.body, b.status);
            }
            return navigator.credentials.get({ publicKey: requestOptions(b.body.options) }).then(assertionJSON).then(function (response) {
              // edited (or reviewed again) while the prompt was open: what was reviewed is no longer what the form shows
              if (pending !== snap) return say("The form changed while the passkey prompt was open. Nothing was created: review it and confirm again.", true);
              return post("/standing/create", { nonce: b.body.nonce, response: response, label: snap.standingLabel, fromApprovalId: snap.standingFrom }).then(function (c) {
                if (!c.ok) return fail(c.body, c.status);
                say("Created.");
                setTimeout(function () { location.assign("/grants"); }, 800);
              });
            }, function () {
              say("The passkey prompt was cancelled or not allowed.", true);
            });
          });
        });
      });

      // the kind radios show only the chosen kind's fieldset; none chosen hides both (without JS, both stay visible)
      var kindRadios = form.querySelectorAll('input[name="standingCallerKind"]');
      var showKind = function () {
        var kind = "";
        for (var k = 0; k < kindRadios.length; k++) if (kindRadios[k].checked) kind = kindRadios[k].value;
        var sets = form.querySelectorAll("fieldset[data-kind]");
        for (var s = 0; s < sets.length; s++) sets[s].hidden = sets[s].getAttribute("data-kind") !== kind;
        // plan P10 (D16): a signing row has its own rate box (sign.usesPerHour); the standing one is not its
        var standingRate = form.querySelector('[data-rate="standing"]');
        if (standingRate) standingRate.hidden = kind === "sign";
      };
      for (var r = 0; r < kindRadios.length; r++) kindRadios[r].addEventListener("change", showKind);
      showKind();

      // plan P10: the signing purpose radios show only the chosen purpose's block (both stay visible without JS)
      var purposeRadios = form.querySelectorAll('input[name="standingSignPurpose"]');
      var showPurpose = function () {
        var purpose = "";
        for (var q = 0; q < purposeRadios.length; q++) if (purposeRadios[q].checked) purpose = purposeRadios[q].value;
        var boxes = form.querySelectorAll("[data-sign-purpose]");
        for (var x = 0; x < boxes.length; x++) boxes[x].hidden = boxes[x].getAttribute("data-sign-purpose") !== purpose;
      };
      for (var pr = 0; pr < purposeRadios.length; pr++) purposeRadios[pr].addEventListener("change", showPurpose);
      showPurpose();

      // #72 SR10: the site release set editor, only for target kind "site" (the single release fields hidden then).
      // Every row is server-rendered: Add host unhides the next hidden row, Remove clears and hides its row; no
      // element is created and nothing is written as HTML. Without this script every row shows.
      var setEditor = form.querySelector("[data-set-editor]");
      var single = form.querySelector("[data-single-release]");
      var targetKind = form.querySelector('[name="standingTargetKind"]');
      var setRowEls = form.querySelectorAll("[data-set-row]");
      var rowFilled = function (row) {
        var inputs = row.querySelectorAll("input[name]");
        for (var j = 0; j < inputs.length; j++) if (inputs[j].value !== "") return true;
        return false;
      };
      var showSet = function () {
        var site = !!targetKind && targetKind.value === "site";
        if (setEditor) setEditor.hidden = !site;
        if (single) single.hidden = site;
      };
      if (setEditor) {
        for (var sr = 0; sr < setRowEls.length; sr++) setRowEls[sr].hidden = !(sr < 2 || rowFilled(setRowEls[sr]));
        var addBtn = form.querySelector("[data-set-add]");
        if (addBtn) addBtn.addEventListener("click", function () {
          for (var a = 0; a < setRowEls.length; a++) {
            if (setRowEls[a].hidden) {
              setRowEls[a].hidden = false;
              break;
            }
          }
          discard();
        });
        Array.prototype.forEach.call(form.querySelectorAll("[data-set-remove]"), function (btn) {
          btn.addEventListener("click", function () {
            var row = form.querySelector('[data-set-row="' + btn.getAttribute("data-set-remove") + '"]');
            if (!row) return;
            var inputs = row.querySelectorAll("input[name]");
            for (var j = 0; j < inputs.length; j++) inputs[j].value = "";
            var modes = row.querySelectorAll("select[name]");
            for (var m = 0; m < modes.length; m++) modes[m].value = "exact";
            row.hidden = true;
            discard();
          });
        });
      }
      if (targetKind) {
        targetKind.addEventListener("input", showSet);
        targetKind.addEventListener("change", showSet);
      }
      showSet();

      // last, after the submit listener: a failing init must never leave Review to the browser's native submit (review finding 7)
      STANDING_FORM.init(form);
    }
  }

  if (page === "admin") {
    Array.prototype.forEach.call(document.querySelectorAll("[data-admin-action]"), function (el) {
      el.addEventListener("click", function () {
        var body;
        try { body = JSON.parse(el.getAttribute("data-body") || "{}"); } catch (e) { return say(MESSAGES.bad_json, true); }
        guarded(el, function () { return runAction(el.getAttribute("data-admin-action"), body); });
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll("form[data-admin-form]"), function (form) {
      form.addEventListener("submit", function (ev) {
        ev.preventDefault();
        var body = {};
        for (var i = 0; i < form.elements.length; i++) {
          var f = form.elements[i];
          if (!f.name) continue;
          if (f.getAttribute("data-json") === "true") {
            try { body[f.name] = JSON.parse(f.value); } catch (e) { return say(MESSAGES.bad_json, true); }
          } else {
            body[f.name] = f.value;
          }
        }
        var button = form.querySelector("button[type=submit]") || form;
        guarded(button, function () { return runAction(form.getAttribute("data-admin-form"), body); });
      });
    });
  }
})();
`;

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

  var ACTIONS = ["user-create", "user-role", "link-add", "link-remove", "ticket-enrol", "ticket-recover", "policy-replace", "deprovision", "grant-revoke", "standing-revoke-all"];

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

  function showResult(action, body) {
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
          if (typeof f.body.url !== "string") setTimeout(function () { location.reload(); }, 800);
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
        for (var i = 0; i < form.elements.length; i++) {
          var f = form.elements[i];
          if (!f.name || f.disabled) continue;
          if (f.type === "radio") {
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
          var what = label ? label.textContent : name;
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
      };
      for (var r = 0; r < kindRadios.length; r++) kindRadios[r].addEventListener("change", showKind);
      showKind();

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

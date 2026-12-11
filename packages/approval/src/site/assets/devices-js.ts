// SPDX-License-Identifier: BUSL-1.1
/**
 * `/assets/devices.js`: the page script shared by `/enrol`, `/devices`,
 * `/link` and `/admin/bootstrap` (Q19: served as a constant, `script-src
 * 'self'`, no inline script). It picks its behaviour from
 * `<main data-page>` and sends every POST as JSON with the page's CSRF token
 * from `data-csrf`, same origin, to fixed paths.
 *
 * - WebAuthn `create`/`get` with base64url ↔ ArrayBuffer conversion of the
 *   server's options, and the credential back as the JSON the server takes.
 * - `/enrol`: the ticket is read from `location.hash` once, the fragment is
 *   cleared with `history.replaceState`, and the ticket is only ever sent in
 *   a POST body (§5.7). A `NotAllowedError` from `create` is explained as a
 *   passkey that may already exist for this site (phase 0 note).
 * - `/devices`: `pushManager.subscribe` runs only from a button press, with
 *   `userVisibleOnly: true` and the VAPID public key (§5.6).
 * - `/devices` pp section (P4B-12, D18, D52(h)): nothing about a pending
 *   enrolment is shown until a lookup succeeds; the looked-up code is kept
 *   and its field locked. Enrolling sends the allow-list text and expiry to
 *   `begin`, locks both fields while the passkey prompt is open, and sends
 *   `finish` exactly the `binding` begin answered (never the form again),
 *   since a finish that differs spends the claim. The allow-list editor does
 *   the same with its own binding; revoke is a plain CSRF POST. When an
 *   attempt has ended without success (an error answer or a failed
 *   connection) the form is usable again without a reload (P4B-16b): after
 *   begin the fields are freed and the same code can be tried again (a
 *   changed code needs its own lookup); after finish the spent code and its
 *   details are cleared so a new code can be looked up. The code field is
 *   locked from the moment lookup is pressed (freed again if the lookup
 *   fails). An accepted begin answer the script cannot use, or a passkey
 *   prompt that cannot start, frees the form with a fixed message.
 * - Registers `/sw.js` (scope `/`) so pushes are shown.
 *
 * Every value the server sends back is written with `textContent`.
 */
export const DEVICES_JS = `"use strict";
(function () {
  var main = document.querySelector("main[data-page]");
  if (!main) return;
  var page = main.getAttribute("data-page");
  var csrf = main.getAttribute("data-csrf") || "";
  var statusEl = document.getElementById("status");

  var MESSAGES = {
    not_found: "That link or code is not valid.",
    used: "That enrolment link has already been used.",
    expired: "That enrolment link has expired. Ask an admin for a new one.",
    not_yet_valid: "That recovery link is not valid yet. Try again later.",
    already_enrolled: "You are already enrolled. Add passkeys from your devices page.",
    user_inactive: "This account is not active.",
    identity_mismatch: "That link is for someone else, or for a different sign-in.",
    passkey_refused: "The passkey was not accepted. Try again.",
    ticket_spent: "Something went wrong after the link was used. Ask an admin for a new one.",
    no_passkey: "You need a usable passkey for this. Ask an admin for a recovery ticket.",
    cannot_remove: "That passkey cannot be removed: keep at least one usable passkey.",
    invalid_code: "That code is not valid. Check it and try again.",
    too_many_attempts: "Too many wrong codes. Wait ten minutes and try again.",
    principal_taken: "That account is already linked to someone else.",
    invalid_subscription: "This browser's push subscription was not accepted.",
    push_unavailable: "Notifications are not available right now.",
    wrong_key: "That key is not right.",
    already_bootstrapped: "This tenant already has an enrolled user.",
    email_required: "Your sign-in has no email address.",
    in_progress: "A passkey setup is already finishing in another tab. Wait a minute and try again.",
    pp_unavailable: "This site does not take pp devices right now.",
    invalid_allow_list: "That allow-list is not valid: refs separated by spaces (at most 64, no repeats), or * alone for every entry.",
    invalid_expiry: "Choose an expiry from the list.",
    too_many_devices: "You have 20 devices already. Revoke one first, then run pp enrol again.",
    device_exists: "That device is already enrolled.",
    not_claimed: "That enrolment changed or expired. Run pp enrol again and enter the new code.",
    enrol_unavailable: "The enrolment did not finish. Run pp enrol again and enter the new code.",
    device_not_found: "That device is not on your list.",
    revoke_incomplete: "The device is revoked here, but the change did not finish everywhere. Press Revoke again.",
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

  function show(id) {
    var el = document.getElementById(id);
    if (el) el.className = el.className.replace(/(^| )hidden( |$)/, " ").trim();
  }

  function hide(id) {
    var el = document.getElementById(id);
    if (el && !/(^| )hidden( |$)/.test(el.className)) el.className = (el.className + " hidden").trim();
  }

  var NETWORK_FAILED = "The connection failed. Check your network and try again.";
  var PROMPT_FAILED = "The passkey prompt could not be started. Try again, or reload this page.";

  // an accepted begin answer the script can use carries both the prompt's options and the binding finish resends
  function usableBegin(b) {
    return !!(b.body && b.body.options && b.body.binding);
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

  function descriptors(list) {
    return (list || []).map(function (d) {
      var out = { type: "public-key", id: b64uToBuf(d.id) };
      if (d.transports) out.transports = d.transports;
      return out;
    });
  }

  function creationOptions(o) {
    var pk = Object.assign({}, o);
    pk.challenge = b64uToBuf(o.challenge);
    pk.user = Object.assign({}, o.user, { id: b64uToBuf(o.user.id) });
    pk.excludeCredentials = descriptors(o.excludeCredentials);
    return pk;
  }

  function requestOptions(o) {
    var pk = Object.assign({}, o);
    pk.challenge = b64uToBuf(o.challenge);
    pk.allowCredentials = descriptors(o.allowCredentials);
    return pk;
  }

  function credentialJSON(c) {
    var r = c.response;
    var response = { clientDataJSON: bufToB64u(r.clientDataJSON) };
    if (r.attestationObject) {
      response.attestationObject = bufToB64u(r.attestationObject);
      if (typeof r.getTransports === "function") response.transports = r.getTransports();
    } else {
      response.authenticatorData = bufToB64u(r.authenticatorData);
      response.signature = bufToB64u(r.signature);
      if (r.userHandle) response.userHandle = bufToB64u(r.userHandle);
    }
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

  function create(options) {
    return navigator.credentials.create({ publicKey: creationOptions(options) }).then(credentialJSON);
  }

  function get(options) {
    return navigator.credentials.get({ publicKey: requestOptions(options) }).then(credentialJSON);
  }

  function webauthnError(err) {
    if (err && err.name === "NotAllowedError") {
      say("The passkey prompt was cancelled or not allowed.", true);
      show("existing-hint");
      return;
    }
    if (err && err.name === "InvalidStateError") {
      say("This device already has a passkey for this site.", true);
      show("existing-hint");
      return;
    }
    say("The passkey step failed.", true);
  }

  function on(id, fn) {
    var el = document.getElementById(id);
    if (el) el.addEventListener("click", function () { el.disabled = true; Promise.resolve(fn()).then(function () { el.disabled = false; }, function () { el.disabled = false; }); });
  }

  function value(id) {
    var el = document.getElementById(id);
    return el ? el.value : "";
  }

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(function () {});
  }

  if (page === "enrol") {
    // The ticket lives only in the fragment, which is never sent to the server.
    var ticket = location.hash.length > 1 ? location.hash.slice(1) : "";
    history.replaceState(null, "", location.pathname);
    if (!ticket) show("no-ticket");
    on("enrol-start", function () {
      if (!ticket) { show("no-ticket"); return; }
      say("Starting…");
      return post("/enrol/begin", { ticket: ticket }).then(function (b) {
        if (!b.ok) return fail(b.body, b.status);
        return create(b.body.options).then(function (response) {
          say("Saving…");
          return post("/enrol/finish", { ticket: ticket, nonce: b.body.nonce, response: response, label: value("label") }).then(function (f) {
            if (!f.ok) return fail(f.body, f.status);
            ticket = "";
            say("Your passkey is set up.");
            show("done");
          });
        }, webauthnError);
      });
    });
  }

  if (page === "bootstrap") {
    on("bootstrap-start", function () {
      var keyEl = document.getElementById("key");
      var key = keyEl ? keyEl.value : "";
      if (keyEl) keyEl.value = "";
      return post("/admin/bootstrap", { key: key }).then(function (b) {
        if (!b.ok) return fail(b.body, b.status);
        var link = document.getElementById("enrol-link");
        if (link && typeof b.body.enrolUrl === "string" && b.body.enrolUrl.indexOf(location.origin + "/enrol#") === 0) {
          link.setAttribute("href", b.body.enrolUrl);
        }
        say("You are the first admin. Continue to set up your passkey within 15 minutes.");
        show("done");
      });
    });
  }

  if (page === "link") {
    var code = "";
    var shown = null;
    function setText(id, text) {
      var el = document.getElementById(id);
      if (el) el.textContent = text;
    }
    on("link-lookup", function () {
      code = value("code");
      return post("/link/lookup", { code: code }).then(function (b) {
        if (!b.ok) return fail(b.body, b.status);
        shown = b.body;
        setText("link-deployment", b.body.deployment);
        setText("link-principal", b.body.principal);
        setText("link-session", b.body.sessionRef);
        setText("link-client", b.body.clientLabel || "Not given");
        show("link-details");
        say("Check these details, then confirm with your passkey.");
      });
    });
    on("link-confirm", function () {
      if (!shown) return;
      return post("/link/begin", { code: code }).then(function (b) {
        if (!b.ok) return fail(b.body, b.status);
        return get(b.body.options).then(function (assertion) {
          return post("/link/finish", {
            code: code,
            nonce: b.body.nonce,
            assertion: assertion,
            deployment: b.body.binding.deployment,
            principal: b.body.binding.principal,
          }).then(function (f) {
            if (!f.ok) return fail(f.body, f.status);
            say("Linked. You can return to your assistant.");
          });
        }, webauthnError);
      });
    });
  }

  if (page === "devices") {
    on("add-passkey", function () {
      return post("/devices/passkeys/add/begin", {}).then(function (b) {
        if (!b.ok) return fail(b.body, b.status);
        say("First confirm with a passkey you already have.");
        return get(b.body.assertion).then(function (assertion) {
          say("Now create the new passkey.");
          return create(b.body.registration).then(function (registration) {
            return post("/devices/passkeys/add/finish", {
              assertNonce: b.body.assertNonce,
              assertion: assertion,
              registerNonce: b.body.registerNonce,
              registration: registration,
              label: value("label"),
            }).then(function (f) {
              if (!f.ok) return fail(f.body, f.status);
              location.reload();
            });
          });
        }).catch(webauthnError);
      });
    });

    Array.prototype.forEach.call(document.querySelectorAll("[data-remove-credential]"), function (btn) {
      btn.addEventListener("click", function () {
        var id = btn.getAttribute("data-remove-credential");
        post("/devices/passkeys/remove/begin", { credentialId: id }).then(function (b) {
          if (!b.ok) return fail(b.body, b.status);
          return get(b.body.options).then(function (assertion) {
            return post("/devices/passkeys/remove/finish", { credentialId: id, nonce: b.body.nonce, assertion: assertion }).then(function (f) {
              if (!f.ok) return fail(f.body, f.status);
              location.reload();
            });
          }, webauthnError);
        });
      });
    });

    on("subscribe", function () {
      var key = main.getAttribute("data-vapid-key");
      if (!key || !("serviceWorker" in navigator) || !("PushManager" in window)) {
        say("This browser cannot receive notifications here. On iPhone, add this site to the Home Screen first.", true);
        return;
      }
      return navigator.serviceWorker.register("/sw.js", { scope: "/" })
        .then(function () { return navigator.serviceWorker.ready; })
        .then(function (reg) { return reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64uToBuf(key) }); })
        .then(function (sub) { return post("/devices/push/subscribe", { subscription: sub.toJSON() }); })
        .then(function (r) {
          if (!r.ok) return fail(r.body, r.status);
          location.reload();
        }, function () { say("Notifications were not allowed.", true); });
    });

    // pp devices
    var ppCode = "";
    var ppShown = false;
    function ppText(id, text) {
      var el = document.getElementById(id);
      if (el) el.textContent = typeof text === "string" ? text : "";
    }
    function ppLock(locked) {
      ["pp-allow", "pp-expiry"].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.disabled = locked;
      });
    }
    function ppCodeLocked(locked) {
      var el = document.getElementById("pp-code");
      if (el) el.readOnly = locked;
    }
    // After a finish attempt has ended without success the code is spent:
    // forget it and everything shown for it, so a new code can be looked up.
    function ppReset() {
      ppLock(false);
      ppShown = false;
      ppCode = "";
      var codeEl = document.getElementById("pp-code");
      if (codeEl) {
        codeEl.readOnly = false;
        codeEl.value = "";
      }
      ["pp-name", "pp-platform", "pp-assurance", "pp-fingerprint", "pp-server-key"].forEach(function (id) { ppText(id, ""); });
      hide("pp-details");
    }
    function ppFinishFail(body, status) {
      ppReset();
      if (body && body.error === "passkey_refused") {
        say("The passkey was not accepted. Run pp enrol again and enter the new code.", true);
        return;
      }
      fail(body, status);
    }
    on("pp-lookup", function () {
      var typed = value("pp-code");
      var codeEl = document.getElementById("pp-code");
      // the looked-up code is kept: while its field is locked, or unchanged, nothing is looked up again
      if (ppShown && ((codeEl && codeEl.readOnly) || typed === ppCode)) return;
      // an empty field is never sent: each lookup of a wrong code counts a miss against this user
      if (!/\\S/.test(typed)) {
        say("Enter the code pp enrol printed.", true);
        return;
      }
      if (ppShown) {
        ppShown = false;
        ppCode = "";
        hide("pp-details");
      }
      // the field is locked from the press on, so it can only ever show the code that was looked up
      ppCodeLocked(true);
      return post("/devices/pp/lookup", { code: typed }).then(function (b) {
        if (!b.ok) {
          ppCodeLocked(false);
          return fail(b.body, b.status);
        }
        ppCode = typed;
        ppShown = true;
        if (codeEl) codeEl.value = typed;
        ppText("pp-name", b.body.name);
        ppText("pp-platform", b.body.platform);
        ppText("pp-assurance", b.body.assurance);
        ppText("pp-fingerprint", b.body.fingerprint);
        ppText("pp-server-key", b.body.serverKey);
        show("pp-details");
        say("Check the name and both fingerprints against what pp enrol printed, then enrol with your passkey.");
      }, function () {
        ppCodeLocked(false);
        say(NETWORK_FAILED, true);
      });
    });
    on("pp-confirm", function () {
      if (!ppShown) return;
      // the field is editable again only after a begin that did not succeed; a changed code needs its own lookup
      var codeEl = document.getElementById("pp-code");
      if (codeEl && !codeEl.readOnly && codeEl.value !== ppCode) {
        say("Look up the new code first.", true);
        return;
      }
      var code = ppCode;
      var allowList = value("pp-allow");
      var expiry = value("pp-expiry");
      ppLock(true);
      ppCodeLocked(true);
      // a begin that did not succeed claimed nothing: the same code can be tried again, or another looked up
      function beginFailed() {
        ppLock(false);
        ppCodeLocked(false);
      }
      // an answer the script cannot use, or a browser that cannot open the prompt: nothing was finished
      function promptFailed() {
        beginFailed();
        say(PROMPT_FAILED, true);
      }
      return post("/devices/pp/begin", { code: code, allowList: allowList, expiry: expiry }).then(function (b) {
        if (!b.ok) {
          beginFailed();
          return fail(b.body, b.status);
        }
        if (!usableBegin(b)) return promptFailed();
        // finish gets exactly what begin bound (D52(h)); the form is not read again
        var binding = b.body.binding;
        return get(b.body.options).then(function (assertion) {
          say("Saving…");
          return post("/devices/pp/finish", {
            code: code,
            nonce: b.body.nonce,
            assertion: assertion,
            allowedRefs: binding.allowedRefs,
            expiryDays: binding.expiryDays,
          }).then(function (f) {
            if (!f.ok) return ppFinishFail(f.body, f.status);
            location.reload();
          }, function () {
            ppReset();
            say("The connection failed while enrolling. Reload this page to see whether the device was added; if not, run pp enrol again and enter the new code.", true);
          });
        }, function (err) {
          ppLock(false);
          webauthnError(err);
        });
      }, function () {
        beginFailed();
        say(NETWORK_FAILED, true);
      }).catch(promptFailed);
    });

    Array.prototype.forEach.call(document.querySelectorAll("[data-revoke-device]"), function (btn) {
      btn.addEventListener("click", function () {
        post("/devices/pp/revoke", { deviceId: btn.getAttribute("data-revoke-device") }).then(function (r) {
          if (!r.ok) return fail(r.body, r.status);
          location.reload();
        });
      });
    });

    Array.prototype.forEach.call(document.querySelectorAll("[data-allow-device]"), function (btn) {
      btn.addEventListener("click", function () {
        var item = btn.closest("[data-pp-device]");
        var input = item ? item.querySelector("[data-allow-input]") : null;
        if (!input) return;
        input.disabled = true;
        btn.disabled = true;
        function done() {
          input.disabled = false;
          btn.disabled = false;
        }
        function promptFailed() {
          done();
          say(PROMPT_FAILED, true);
        }
        post("/devices/pp/allow/begin", { deviceId: btn.getAttribute("data-allow-device"), allowList: input.value }).then(function (b) {
          if (!b.ok) {
            done();
            return fail(b.body, b.status);
          }
          if (!usableBegin(b)) return promptFailed();
          var binding = b.body.binding;
          return get(b.body.options).then(function (assertion) {
            return post("/devices/pp/allow/finish", { deviceId: binding.deviceId, nonce: b.body.nonce, assertion: assertion, allowedRefs: binding.allowedRefs }).then(function (f) {
              done();
              if (!f.ok) return fail(f.body, f.status);
              location.reload();
            }, function () {
              done();
              say(NETWORK_FAILED, true);
            });
          }, function (err) {
            done();
            webauthnError(err);
          });
        }, function () {
          done();
          say(NETWORK_FAILED, true);
        }).catch(promptFailed);
      });
    });

    Array.prototype.forEach.call(document.querySelectorAll("[data-unsubscribe]"), function (btn) {
      btn.addEventListener("click", function () {
        post("/devices/push/unsubscribe", { endpointHash: btn.getAttribute("data-unsubscribe") }).then(function (r) {
          if (!r.ok) return fail(r.body, r.status);
          location.reload();
        });
      });
    });
  }
})();
`;

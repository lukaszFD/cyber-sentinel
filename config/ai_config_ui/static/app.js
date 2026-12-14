// Cyber Sentinel — AI config editor. Loaded as an external file (CSP: script-src 'self').
(function () {
  "use strict";

  // Confirmation dialogs: <form data-confirm="..."> or <button data-confirm="...">.
  document.addEventListener("submit", function (e) {
    var msg = (e.submitter && e.submitter.dataset.confirm) || e.target.dataset.confirm;
    if (msg && !window.confirm(msg)) {
      e.preventDefault();
    }
  });

  // Threat scale: confirm only when a malicious flag actually changed,
  // and keep the yes/no tag next to each checkbox in sync.
  document.querySelectorAll("form[data-confirm-malicious]").forEach(function (form) {
    var boxes = form.querySelectorAll("input[type=checkbox][data-initial]");
    boxes.forEach(function (cb) {
      cb.addEventListener("change", function () {
        var tag = cb.parentElement.querySelector(".tag");
        if (tag) { tag.textContent = cb.checked ? "yes" : "no"; tag.classList.toggle("bad", cb.checked); }
      });
    });
    form.addEventListener("submit", function (e) {
      var changed = Array.prototype.some.call(boxes, function (cb) {
        return cb.checked !== (cb.dataset.initial === "on");
      });
      if (changed && !window.confirm(form.dataset.confirmMalicious)) { e.preventDefault(); }
    });
  });

  // "Select all" header checkbox: <input type=checkbox data-select-all="name">
  // toggles every checkbox with that name in the same form.
  document.querySelectorAll("input[type=checkbox][data-select-all]").forEach(function (all) {
    var form = all.form;
    if (!form) return;
    var boxes = form.querySelectorAll('input[type=checkbox][name="' + all.dataset.selectAll + '"]');
    var sync = function () {
      var n = Array.prototype.filter.call(boxes, function (cb) { return cb.checked; }).length;
      all.checked = n > 0 && n === boxes.length;
      all.indeterminate = n > 0 && n < boxes.length;
    };
    all.addEventListener("change", function () {
      boxes.forEach(function (cb) { cb.checked = all.checked; });
    });
    boxes.forEach(function (cb) { cb.addEventListener("change", sync); });
    sync();
  });

  // Line / character counter for prompt textareas.
  document.querySelectorAll("textarea[data-counter]").forEach(function (ta) {
    var out = ta.parentElement.parentElement.querySelector(".counter");
    if (!out) return;
    var update = function () {
      var v = ta.value;
      out.textContent = v.split("\n").length + " lines · " + v.length + " characters";
    };
    ta.addEventListener("input", update);
    update();
  });

  // Warn before leaving a page with unsaved edits (prompt editor, settings).
  var dirty = false;
  document.querySelectorAll("form[method=post] textarea:not([readonly]), form[method=post] input.num, form[method=post] select")
    .forEach(function (el) { el.addEventListener("input", function () { dirty = true; }); });
  document.addEventListener("submit", function () { dirty = false; });
  window.addEventListener("beforeunload", function (e) {
    if (dirty) { e.preventDefault(); e.returnValue = ""; }
  });

  // Tab inserts spaces in the prompt editor instead of leaving the field.
  document.querySelectorAll("textarea.prompt:not([readonly])").forEach(function (ta) {
    ta.addEventListener("keydown", function (e) {
      if (e.key === "Tab" && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey) {
        e.preventDefault();
        var s = ta.selectionStart, end = ta.selectionEnd;
        ta.setRangeText("    ", s, end, "end");
        ta.dispatchEvent(new Event("input"));
      }
    });
  });

  // Settings (#77): dependent rows follow their master switch, the server
  // checks the whole proposed set live (POST /settings/check — the same
  // rules as the save), and the first "Save" shows the changes first.
  var sform = document.getElementById("settings-form");
  if (sform) {
    var rows = sform.querySelectorAll("[data-depends-on]");
    var masterOn = function (key) {
      var el = sform.querySelector('[name="v__' + key + '"]');
      if (!el || el.value === "0") return false;
      var row = el.closest(".setting");
      var up = row && row.dataset.dependsOn;
      return up ? masterOn(up) : true;
    };
    var syncDeps = function () {
      rows.forEach(function (row) { row.classList.toggle("is-hidden", !masterOn(row.dataset.dependsOn)); });
    };
    syncDeps();

    var review = document.getElementById("settings-review");
    var ack = sform.querySelector("[data-ack]");
    var ackBox = ack && ack.querySelector("input");
    var saveBtn = sform.querySelector(".actions button[type=submit]");
    var saveText = saveBtn ? saveBtn.textContent : "";
    if (ack) ack.hidden = true;
    var last = null, timer = null;

    var fill = function (sel, items, render) {
      var box = document.querySelector(sel);
      if (!box) return;
      box.textContent = "";
      (items || []).forEach(function (it) { box.appendChild(render(it)); });
    };
    var li = function (text, tagText, tagClass) {
      var el = document.createElement("li");
      if (tagText) {
        var t = document.createElement("span");
        t.className = "tag " + tagClass; t.textContent = tagText;
        el.appendChild(t); el.appendChild(document.createTextNode(" "));
      }
      el.appendChild(document.createTextNode(text));
      return el;
    };
    var show = function (r) {
      last = r;
      fill("[data-summary-steps]", r.summary.steps, function (s) { return li(s); });
      fill("[data-summary-notes]", r.summary.notes, function (s) { return li(s); });
      fill("[data-summary-warnings]", r.warnings, function (s) { return li(s, "warning", "warn"); });
      fill("[data-review-errors]", r.errors, function (s) { return li(s, "error", "bad"); });
      fill("[data-review-warnings]", r.new_warnings, function (s) { return li(s, "new warning", "warn"); });
      fill("[data-review-diff]", r.diff, function (d) {
        var tr = document.createElement("tr");
        [d.label, d.old, d.new].forEach(function (v, i) {
          var td = document.createElement("td"); td.textContent = v;
          if (i) td.className = "mono"; tr.appendChild(td);
        });
        return tr;
      });
      if (ack) ack.hidden = !(r.new_warnings && r.new_warnings.length);
    };
    var check = function () {
      return fetch(sform.dataset.checkUrl, { method: "POST", body: new FormData(sform), credentials: "same-origin" })
        .then(function (resp) { return resp.ok ? resp.json() : null; })
        .then(function (r) { if (r) show(r); return r; })
        .catch(function () { return null; });
    };
    var changed = function () {
      syncDeps();
      sform.dataset.reviewed = "";
      if (saveBtn) saveBtn.textContent = saveText;
      if (review) review.hidden = true;
      clearTimeout(timer);
      timer = setTimeout(check, 400);
    };
    sform.addEventListener("input", changed);
    sform.addEventListener("change", changed);

    sform.addEventListener("submit", function (e) {
      if (sform.dataset.reviewed === "1" && last && !last.errors.length) {
        if (last.new_warnings.length && !(ackBox && ackBox.checked)) {
          e.preventDefault();
          window.alert("Tick 'I understand the warnings' to save, or change the values.");
        }
        return;  // reviewed: let the browser post the form
      }
      e.preventDefault();
      check().then(function (r) {
        if (!r) { sform.dataset.reviewed = "1"; sform.requestSubmit(); return; }  // check unavailable: the server still validates
        if (!r.diff.length && !r.errors.length) { window.alert("No changes to save."); return; }
        if (review) { review.hidden = false; review.scrollIntoView({ behavior: "smooth", block: "start" }); }
        if (!r.errors.length) {
          sform.dataset.reviewed = "1";
          if (saveBtn) saveBtn.textContent = "Confirm and save " + r.diff.length + " change" + (r.diff.length > 1 ? "s" : "");
        }
      });
    });
  }

  // Simulator: an auto-resolved IP belongs to the FQDN it was resolved for.
  // Editing the FQDN clears it (next live lookup re-resolves); typing an IP
  // by hand marks it as manual. The server applies the same rule.
  var simFqdn = document.querySelector('input[name="fqdn"]');
  var simIp = document.querySelector('input[name="observable_ip"]');
  var simAuto = document.querySelector('input[name="ip_auto"]');
  if (simFqdn && simIp && simAuto) {
    simFqdn.addEventListener("input", function () {
      var f = simFqdn.value.trim().toLowerCase().replace(/\.$/, "");
      if (simAuto.value && simAuto.value !== f) { simIp.value = ""; }
    });
    simIp.addEventListener("input", function () { simAuto.value = ""; });
  }
})();

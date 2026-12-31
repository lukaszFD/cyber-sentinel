/* AI Config UI demo in the docs. app.js is the real one; this file stands in for
   the server: POST /settings/check and the save. The functions follow app.py
   (_settings_from_form, _validate_settings, _dependency_checks, _path_summary,
   _step_values, _step_cards, _vt_scale) with the same names and texts. */
(function () {
  "use strict";

  var DATA = JSON.parse(document.getElementById("demo-data").textContent);
  var HELP = DATA.help;
  var label = function (k) { return HELP[k] ? HELP[k].label : k; };
  var has = function (v, k) { return Object.prototype.hasOwnProperty.call(v, k); };
  var getter = function (v) { return function (k, d) { return has(v, k) && v[k] !== null ? Number(v[k]) : (d || 0); }; };

  function validate(v) {
    var e = [];
    Object.keys(v).forEach(function (k) {
      var r = HELP[k];
      if (!r || r.text) return;
      if (r.integer && !Number.isInteger(v[k])) e.push(label(k) + ": must be a whole number");
      if (v[k] < r.min || v[k] > r.max) e.push(label(k) + ": allowed range " + r.min + "–" + r.max);
    });
    if (v.vt_low_max >= v.vt_medium_max) e.push("'" + label("vt_low_max") + "' must be lower than '" + label("vt_medium_max") + "'");
    if (v.vt_big_player_noise_max > v.vt_medium_max) e.push("'" + label("vt_big_player_noise_max") + "' must not exceed '" + label("vt_medium_max") + "'");
    if (v.vt_reserve_per_hour * 24 >= v.vt_daily_limit) {
      e.push("'" + label("vt_reserve_per_hour") + "' × 24 hours must stay below '" + label("vt_daily_limit") + "' — otherwise no check would ever run");
    }
    return e;
  }

  function dependencyChecks(v) {
    var g = getter(v), on = function (k) { return g(k) === 1; }, errors = [], warnings = [];
    var gate = g("vt_gate_min_malicious"), pmin = g("pihole_block_min_vt_malicious");
    if (on("pihole_block_enabled") && pmin < gate) {
      errors.push("'" + label("pihole_block_min_vt_malicious") + "' (" + pmin + ") must not be lower than '" +
        label("vt_gate_min_malicious") + "' (" + gate + ") — Pi-hole would block domains that never get a verdict from the AI and never get an e-mail");
    }
    if (on("pihole_block_enabled") && g("pihole_block_min_score") < g("email_min_score")) {
      warnings.push("Pi-hole blocks from a final score of " + g("pihole_block_min_score") + ", the e-mail starts at " +
        g("email_min_score") + ": some domains are blocked without an e-mail");
    }
    if (on("ai_enabled") && gate <= g("vt_low_max")) {
      warnings.push("The AI also analyses LOW-level domains (" + gate + " detections or more, LOW ends at " +
        g("vt_low_max") + "): many more Gemini requests, mostly about noise");
    }
    var limit = g("api_daily_limit_urlscan"), pages = on("sandbox_scan_enabled") && on("sandbox_urlscan_enabled");
    var recon = on("recon_enabled") ? g("recon_daily_limit") : 0, sandbox = pages ? g("sandbox_urlscan_daily_limit") : 0;
    if (limit > 0 && recon + sandbox > limit) {
      warnings.push("urlscan.io: Deep Recon (" + recon + ") + sandbox (" + sandbox + ") new scans a day exceed the shared daily limit (" +
        limit + "), before the main workflow's searches");
    }
    if (pages && g("sandbox_urlscan_daily_limit") === 0) {
      warnings.push("'" + label("sandbox_urlscan_enabled") + "' is On but its daily limit is 0 — no scan will run");
    }
    if (on("recon_enabled") && !on("recon_email_enabled") && on("recon_email_on_downgrade")) {
      warnings.push("'" + label("recon_email_on_downgrade") + "' has no effect while '" + label("recon_email_enabled") + "' is Off");
    }
    return { errors: errors, warnings: warnings };
  }

  function pathSummary(v) {
    var g = getter(v), gate = g("vt_gate_min_malicious"), med = g("vt_medium_max"), ai = g("ai_enabled", 1) === 1, notes = [];
    var steps = [
      "VirusTotal ≥ " + gate + " detections → " + (ai
        ? "AI analyst (" + (v.ai_model || "Gemini") + ", may move the rule score by ±" + g("ai_max_deviation") + ")"
        : "rule score only (AI off, nothing sent to Gemini)"),
      "E-mail when the final score is ≥ " + g("email_min_score") + " (only domains past the AI gate)",
      g("pihole_block_enabled") === 1 ? "Pi-hole blocks at ≥ " + g("pihole_block_min_vt_malicious") + " detections and a final score ≥ " + g("pihole_block_min_score") : "Pi-hole blocking off",
      g("recon_enabled") === 1 ? "Deep Recon re-checks final scores ≥ " + g("recon_min_score") : "Deep Recon off"
    ];
    if (gate > med) notes.push("Only the HIGH VirusTotal level (more than " + med + " detections) reaches the AI and e-mail.");
    if (ai && g("ai_max_deviation") > 0) {
      notes.push("The AI can lift a rule score of " + Math.max(1, g("email_min_score") - g("ai_max_deviation")) +
        " to the e-mail threshold, or lower one below it.");
    }
    return { steps: steps, notes: notes };
  }

  function stepValues(v) {
    var g = getter(v), on = function (k) { return g(k, 1) === 1; };
    var word = function (k) { return on(k) ? "on" : "off"; };
    return {
      1: "re-check after " + g("cache_ttl_days") + " days",
      2: g("vt_daily_limit") + " / day · AI from " + g("vt_gate_min_malicious"),
      3: "LOW ≤ " + g("vt_low_max") + " · MEDIUM ≤ " + g("vt_medium_max"),
      4: on("ai_enabled") ? String(v.ai_model || "Gemini").split("gemini-").join("") + " · ±" + g("ai_max_deviation") : "Off — rule score only",
      5: "score ≥ " + g("email_min_score"),
      6: on("pihole_block_enabled") ? "≥ " + g("pihole_block_min_vt_malicious") + " detections · score ≥ " + g("pihole_block_min_score") : "Off",
      7: on("recon_enabled") ? "score ≥ " + g("recon_min_score") + " · " + g("recon_daily_limit") + " scans a day" : "Off",
      8: "publish " + word("blocklist_publish_enabled") + " · AI " + word("blocklist_ai_enabled"),
      9: "warn at " + g("api_alert_threshold_pct") + "% · stop after " + g("failure_guard_threshold") + " fails",
      10: !on("sandbox_scan_enabled") ? "Off" : on("sandbox_urlscan_enabled") ? g("sandbox_urlscan_daily_limit") + " page scans a day" : "abuse.ch only"
    };
  }

  function stepCards(v) {
    var g = getter(v), values = stepValues(v), bad = {};
    if (dependencyChecks(v).errors.length) DATA.pihole_gate_keys.forEach(function (k) { bad[HELP[k].stage] = true; });
    return DATA.steps.map(function (n) {
      var master = DATA.step_master[n];
      return { n: n, value: values[n], status: bad[n] ? "conflict" : master && g(master, 1) !== 1 ? "off" : "on" };
    });
  }

  function vtScale(v) {
    var g = getter(v), low = g("vt_low_max"), med = g("vt_medium_max"), gate = g("vt_gate_min_malicious");
    var pihole = g("pihole_block_enabled") === 1 ? g("pihole_block_min_vt_malicious") : null;
    var top = Math.ceil(Math.trunc(Math.max(20, med + 5, gate + 3, (pihole || 0) + 3)) / 5) * 5;
    var pct = function (x) { return Math.round(10000 * x / top) / 100; };
    return { low: Math.trunc(low), medium: Math.trunc(med), gate: Math.trunc(gate), pihole: pihole === null ? null : Math.trunc(pihole),
      max: top, x_low: pct(low), x_medium: pct(med), x_gate: pct(gate), x_pihole: pihole === null ? null : pct(pihole) };
  }

  /* cur: the saved values, sent: the texts in the form. Returns what POST /settings/check returns. */
  function check(cur, sent) {
    var merged = Object.assign({}, cur), errors = [], diff = [], touched = [];
    var keys = Object.keys(cur), isText = function (k) { return typeof cur[k] === "string"; };
    keys.filter(function (k) { return !isText(k); }).forEach(function (k) {
      if (!has(sent, k)) return;
      var raw = sent[k].trim().replace(",", ".");
      if (!/^[+-]?(\d+\.?\d*|\.\d+)$/.test(raw)) { errors.push(label(k) + ": '" + raw + "' is not a number"); return; }
      merged[k] = Number(raw);
    });
    keys.filter(isText).forEach(function (k) {
      if (!has(sent, k) || sent[k].trim() === cur[k]) return;
      var raw = sent[k].trim();
      if (!raw || (HELP[k].pattern && !new RegExp(HELP[k].pattern).test(raw))) { errors.push(label(k) + ": '" + raw + "' is not a valid value"); return; }
      merged[k] = raw;
    });
    keys.filter(function (k) { return !isText(k); }).concat(keys.filter(isText)).forEach(function (k) {
      if (merged[k] === cur[k]) return;
      touched.push(k);
      diff.push({ key: k, label: label(k), old: String(cur[k]), new: String(merged[k]) });
    });
    errors = errors.concat(validate(merged));
    var now = dependencyChecks(merged), old = dependencyChecks(cur), warnings = now.warnings, known = old.warnings;
    now.errors.forEach(function (msg) {
      if (old.errors.indexOf(msg) >= 0 && !touched.some(function (k) { return DATA.pihole_gate_keys.indexOf(k) >= 0; })) {
        warnings.push("Existing conflict, please fix: " + msg);
        known.push("Existing conflict, please fix: " + msg);
      } else errors.push(msg);
    });
    return { errors: errors, warnings: warnings, new_warnings: warnings.filter(function (w) { return known.indexOf(w) < 0; }),
      diff: diff, summary: pathSummary(merged), steps: stepCards(merged), scale: vtScale(merged) };
  }
  window.demoCheck = check;

  // Pages that are not part of the demo.
  document.querySelectorAll("[data-not-in-demo]").forEach(function (a) { a.title = "Not part of the demo"; });
  document.addEventListener("click", function (e) { if (e.target.closest("[data-not-in-demo]")) e.preventDefault(); });
  // Nothing is saved here, so leaving the page needs no "unsaved changes" question.
  window.addEventListener("beforeunload", function (e) { e.stopImmediatePropagation(); });

  var form = document.getElementById("settings-form");
  if (!form) return;
  // The preview compares with checked domains, and the demo has none.
  document.querySelectorAll("[data-impact-button], #settings-impact").forEach(function (el) { el.remove(); });
  form.reset();
  var saved = {};
  form.querySelectorAll('[name^="v__"]').forEach(function (el) {
    var k = el.name.slice(3);
    saved[k] = HELP[k].text ? el.value : Number(el.value);
  });

  window.fetch = function (url, opt) {
    var sent = {};
    opt.body.forEach(function (value, name) { if (name.indexOf("v__") === 0) sent[name.slice(3)] = value; });
    var result = check(saved, sent);
    return Promise.resolve({ ok: true, json: function () { return Promise.resolve(result); } });
  };

  // app.js lets a reviewed form through to the server: keep the values in this page instead.
  document.addEventListener("submit", function (e) {
    if (e.target !== form || e.defaultPrevented) return;
    e.preventDefault();
    form.querySelectorAll('[name^="v__"]').forEach(function (el) {
      var k = el.name.slice(3);
      saved[k] = HELP[k].text ? el.value.trim() : Number(el.value);
    });
    var box = document.querySelector(".flashes") || document.querySelector("main").insertAdjacentElement("afterbegin", document.createElement("div"));
    box.className = "flashes";
    box.innerHTML = '<div class="flash ok" role="status">Saved in this demo page only. In the real UI the n8n workflow uses the new values from the next check.</div>';
    form.dispatchEvent(new Event("change"));   // hides the review and checks against the new values
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
})();

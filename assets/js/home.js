/* Home page: the scoring chart. */
(function () {
  "use strict";

  /* VirusTotal part of compute_threat_score() in config/postgres/db_ai_pipeline.sql
     and the limits that start an action. All of them are settings (ai_settings):
     vt_low_max, vt_medium_max, vt_gate_min_malicious, email_min_score,
     pihole_block_min_vt_malicious. */
  var LIMIT = { low: 3, medium: 9, gate: 5, mail: 3, block: 5 };
  var LEVEL = ["", "Clean", "Low risk", "Suspicious", "Malicious"];
  var TOUR = [0, 2, 4, 7, 10];   // the chart shows these by itself until somebody touches it

  function result(n) {
    var s = n === 0 ? 1 : n <= LIMIT.low ? 2 : n <= LIMIT.medium ? 3 : 4;
    return { score: s, ai: n >= LIMIT.gate, mail: n >= LIMIT.gate && s >= LIMIT.mail, block: n >= LIMIT.block };
  }

  function text(r) {
    if (r.block) return r.score === 4 ? "Clearly dangerous. It is blocked for every device at home." : "Looks dangerous. It is blocked and you hear about it.";
    return ["", "No warnings. The domain works as usual.", "A few warnings. It is only noted down.", "A bit suspicious. Noted down, not blocked yet."][r.score];
  }

  function chart() {
    var root = document.querySelector(".cs-score");
    if (!root) return;
    var input = root.querySelector("input"), bars = root.querySelector(".cs-score__bars");
    var axis = root.querySelector(".cs-score__axis"), area = root.querySelector(".cs-score__chart");
    var max = Number(input.max), timer;
    root.querySelector(".cs-score__gate").style.left = LIMIT.gate / (max + 1) * 100 + "%";
    for (var i = 0; i <= max; i++) {        // one number under every bar; the last one stands for "or more"
      var bar = bars.appendChild(document.createElement("i")), r = result(i);
      bar.style.height = r.score * 22 + "%";
      bar.className = "cs-s" + r.score;
      axis.appendChild(document.createElement("span")).textContent = i === max ? i + "+" : i;
    }

    function show(n) {
      var now = result(n);
      input.value = n;
      input.setAttribute("aria-valuetext", n + " warnings, " + LEVEL[now.score] + ". " + text(now));
      for (var k = 0; k <= max; k++) {
        bars.children[k].classList.toggle("cs-on", k === n);
        axis.children[k].classList.toggle("cs-on", k === n);
      }
      root.className = "cs-score cs-s" + now.score;
      root.querySelector(".cs-score__value b").textContent = now.score + "/5";
      root.querySelector(".cs-score__value span").textContent = LEVEL[now.score];
      root.querySelector(".cs-score__text").textContent = text(now);
      root.querySelectorAll("[data-out]").forEach(function (li) { li.classList.toggle("cs-yes", now[li.dataset.out]); });
    }

    function point(ev) {
      clearInterval(timer);
      var box = bars.getBoundingClientRect();
      show(Math.max(0, Math.min(max, Math.floor((ev.clientX - box.left) / box.width * (max + 1)))));
    }
    area.addEventListener("pointermove", point);
    area.addEventListener("pointerdown", point);
    input.addEventListener("input", function () { clearInterval(timer); show(Number(input.value)); });

    root.hidden = false;
    var step = TOUR.length - 1;
    show(TOUR[step]);
    if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      timer = setInterval(function () { step = (step + 1) % TOUR.length; show(TOUR[step]); }, 2200);
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", chart);
  else chart();
})();

/* Home page: the scoring chart. */
(function () {
  "use strict";

  /* The rules of compute_threat_score() in config/postgres/db_ai_pipeline.sql.
     Change them there: change them here. All limits are settings; `gate`
     (vt_gate_min_malicious) can be changed in the chart too. */
  var LIMIT = { low: 3, medium: 9, noise: 2, gate: 5, mail: 3, block: 5 };
  var LEVEL = ["", "Clean", "Low risk", "Suspicious", "Malicious", "Critical"];

  function score(n, flag) {
    var asked = n >= LIMIT.gate;              // below the gate only VirusTotal and Shodan are asked
    var tf = asked && flag.tf, uh = asked && flag.uh;
    var vt = n === 0 || (flag.trusted && n <= LIMIT.noise) ? 0 : n <= LIMIT.low ? 2 : n <= LIMIT.medium ? 3 : 4;
    var s = tf ? 5 : vt || 1;
    if (uh && s >= 3) s = Math.min(s + 1, 5);
    if (flag.trusted && !tf && s > 2) s = 2;  // "active malware" means a known malware family
    return { score: s, ai: asked, mail: asked && s >= LIMIT.mail, block: n >= LIMIT.block && !flag.trusted };
  }

  function chart() {
    var root = document.querySelector(".cs-score");
    if (!root) return;
    var input = root.querySelector("input"), bars = root.querySelector(".cs-score__bars");
    var area = root.querySelector(".cs-score__chart"), max = Number(input.max), flag = {}, timer;
    var axis = root.querySelector(".cs-score__axis");
    for (var i = 0; i <= max; i++) {        // one number under every bar; the last one stands for "or more"
      bars.appendChild(document.createElement("i"));
      axis.appendChild(document.createElement("span")).textContent = i === max ? i + "+" : i;
    }

    function note(n, r) {
      if (!r.ai && (flag.tf || flag.uh)) return "Below " + LIMIT.gate + " detections ThreatFox and URLhaus are not asked, so nothing changes.";
      if (!r.ai) return r.block ? "Enough detections for a block. The rules decide alone, no AI needed." : "The rules decide alone. No AI, no e-mail.";
      if (flag.trusted && r.score === 2) return "A trusted provider is capped at 2, so a shared address is not blocked.";
      return "The AI reviews the evidence and may move this score by one point.";
    }

    function draw() {
      var n = Number(input.value), now = score(n, flag);
      root.querySelector(".cs-score__gate").style.left = LIMIT.gate / (max + 1) * 100 + "%";
      root.querySelector(".cs-score__limit output").textContent = LIMIT.gate;
      Array.prototype.forEach.call(bars.children, function (bar, k) {
        var r = score(k, flag);
        bar.style.height = r.score * 20 + "%";
        bar.className = "cs-s" + r.score + (k === n ? " cs-on" : "");
        axis.children[k].className = k === n ? "cs-on" : "";
      });
      root.querySelector(".cs-score__value").className = "cs-score__value cs-s" + now.score;
      root.querySelector(".cs-score__value b").textContent = now.score + "/5";
      root.querySelector(".cs-score__value span").textContent = LEVEL[now.score];
      root.querySelectorAll("[data-out]").forEach(function (li) { li.classList.toggle("cs-yes", now[li.dataset.out]); });
      root.querySelector(".cs-score__note").textContent = n + (n === max ? " or more" : "") + (n === 1 ? " detection. " : " detections. ") + note(n, now);
      input.setAttribute("aria-valuetext", n + " detections, score " + now.score + " of 5, " + LEVEL[now.score]);
    }

    function point(ev) {
      clearInterval(timer);
      var box = bars.getBoundingClientRect();
      var n = Math.floor((ev.clientX - box.left) / box.width * (max + 1));
      input.value = Math.max(0, Math.min(max, n));
      draw();
    }
    area.addEventListener("pointermove", point);
    area.addEventListener("pointerdown", point);
    input.addEventListener("input", function () { clearInterval(timer); draw(); });
    root.querySelectorAll("[data-flag]").forEach(function (b) {
      b.addEventListener("click", function () {
        clearInterval(timer);
        flag[b.dataset.flag] = !flag[b.dataset.flag];
        b.setAttribute("aria-pressed", String(!!flag[b.dataset.flag]));
        draw();
      });
    });

    root.querySelectorAll("[data-gate]").forEach(function (b) {
      b.addEventListener("click", function () {
        clearInterval(timer);
        LIMIT.gate = Math.max(1, Math.min(max, LIMIT.gate + Number(b.dataset.gate)));
        draw();
      });
    });

    root.hidden = false;
    var goal = 10;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) input.value = goal;
    else timer = setInterval(function () {
      input.value = Number(input.value) + 1;
      draw();
      if (Number(input.value) >= goal) clearInterval(timer);
    }, 110);
    draw();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", chart);
  else chart();
})();

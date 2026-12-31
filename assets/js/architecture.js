/*
 * Animated diagrams for docs/architecture.md and docs/platforms.md.
 *
 * A page shows docs/assets/cyber_sentinel_flow.svg (or ..._vms_flow.svg) as an image (that is
 * also the fallback without JavaScript). This script replaces the image with
 * the same SVG inline, so its links and hover titles work, and plays the
 * scenarios stored in <metadata id="cs-flow-data">: data packets travel along
 * the arrows step by step, the active part is highlighted and a caption
 * explains each step. Source of the SVG and the scenarios:
 * tools/architecture/build_flow_svg.py and build_vms_svg.py. One per page.
 *
 * Motion: plays by itself while the diagram is on screen; respects
 * prefers-reduced-motion (then steps only on click, no moving packets).
 */
(function () {
  "use strict";

  var SPEED = 0.26;         // px per ms for a travelling packet
  var MIN_MS = 650, MAX_MS = 2400;
  var HOLD_MS = 1500;       // pause after a step's packets arrive
  var EMPTY_STEP_MS = 3200; // a step without arrows (caption only)
  var SCENARIO_GAP_MS = 1800;

  var reduceMotion = window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function el(tag, attrs, text) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text != null) e.textContent = text;
    return e;
  }

  function init() {
    var img = document.querySelector('img[src*="cyber_sentinel_"][src*="flow.svg"]');
    if (!img || !window.fetch || !window.DOMParser) return;
    // "no-cache" revalidates with the server (a cheap 304 when unchanged):
    // GitHub Pages sends max-age=600, and a stale cached SVG without
    // <metadata id="cs-flow-data"> would leave the static image (#103).
    fetch(img.getAttribute("src"), { cache: "no-cache" })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.text(); })
      .then(function (text) { build(img, text); })
      .catch(function () { /* keep the static image */ });
  }

  function build(img, text) {
    var doc = new DOMParser().parseFromString(text, "image/svg+xml");
    if (doc.getElementsByTagName("parsererror").length) return;
    var svg = document.importNode(doc.documentElement, true);
    var meta = svg.querySelector("#cs-flow-data");
    if (!meta) return;
    var data;
    try { data = JSON.parse(meta.textContent); } catch (e) { return; }
    svg.removeAttribute("width");
    svg.removeAttribute("height");

    // ---------- UI ----------
    var root = el("div", { "class": "cs-flow" + (reduceMotion ? "" : " cs-anim") });
    var bar = el("div", { "class": "cs-flow-bar", role: "toolbar", "aria-label": "Diagram scenarios" });
    var scButtons = data.scenarios.map(function (sc, i) {
      var b = el("button", { type: "button", "aria-pressed": "false", "data-sc": String(i) }, sc.title);
      b.addEventListener("click", function () { startScenario(i, true); });
      bar.appendChild(b);
      return b;
    });
    bar.appendChild(el("span", { "class": "cs-sep" }));
    var playBtn = el("button", { type: "button", "class": "cs-ctl", title: "Play / pause" });
    var stepBtn = el("button", { type: "button", "class": "cs-ctl", title: "Next step" }, "⏭ Step");
    var restartBtn = el("button", { type: "button", "class": "cs-ctl", title: "Restart this scenario" }, "↺ Restart");
    bar.appendChild(playBtn); bar.appendChild(stepBtn); bar.appendChild(restartBtn);
    var stage = el("div", { "class": "cs-flow-stage" });
    stage.appendChild(svg);
    var caption = el("p", { "class": "cs-flow-caption", "aria-live": "polite" });
    root.appendChild(bar); root.appendChild(stage); root.appendChild(caption);
    var holder = img.closest("a") || img;
    holder.parentNode.replaceChild(root, holder);

    var tokens = svg.querySelector(".cs-tokens");
    var nodes = {}, edges = {};
    Array.prototype.forEach.call(svg.querySelectorAll(".cs-node"), function (g) { nodes[g.getAttribute("data-node")] = g; });
    Array.prototype.forEach.call(svg.querySelectorAll(".cs-edge"), function (g) { edges[g.id.slice(2)] = g; });

    // ---------- state ----------
    var sc = 0, step = -1, playing = false, userPaused = false;
    var timer = null, gen = 0;

    function setPlayLabel() {
      playBtn.textContent = playing ? "⏸ Pause" : "▶ Play";
      playBtn.setAttribute("aria-pressed", playing ? "true" : "false");
    }

    function clearActive() {
      Object.keys(nodes).forEach(function (k) { nodes[k].classList.remove("cs-active"); });
      Object.keys(edges).forEach(function (k) { edges[k].classList.remove("cs-active"); });
    }

    function markScenario() {
      scButtons.forEach(function (b, i) { b.setAttribute("aria-pressed", i === sc ? "true" : "false"); });
    }

    function clearTokens() {
      gen++;
      while (tokens.firstChild) tokens.removeChild(tokens.firstChild);
    }

    // A packet travelling along an edge; returns its total duration in ms.
    function packet(eid, reverse, myGen) {
      var g = edges[eid];
      if (!g) return 0;
      var path = g.querySelector(".cs-line");
      var len = path.getTotalLength();
      var one = Math.max(MIN_MS, Math.min(MAX_MS, len / SPEED));
      var both = data.edges[eid] && data.edges[eid].both;   // request + answer
      var total = both ? one * 2 : one;
      if (reduceMotion) return 0;
      var color = g.getAttribute("data-color") || "#fff";
      var dot = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      dot.setAttribute("r", "5.5");
      dot.setAttribute("class", "cs-token");
      dot.setAttribute("fill", color);
      dot.style.color = color;
      tokens.appendChild(dot);
      var t0 = null;
      function frame(ts) {
        if (myGen !== gen) { if (dot.parentNode) dot.parentNode.removeChild(dot); return; }
        if (t0 === null) t0 = ts;
        var t = (ts - t0) / total;
        if (t >= 1) { if (dot.parentNode) dot.parentNode.removeChild(dot); return; }
        var f = both ? (t < 0.5 ? t * 2 : 2 - t * 2) : t;
        if (reverse) f = 1 - f;
        var p = path.getPointAtLength(f * len);
        dot.setAttribute("cx", p.x);
        dot.setAttribute("cy", p.y);
        window.requestAnimationFrame(frame);
      }
      window.requestAnimationFrame(frame);
      return total;
    }

    function runStep() {
      clearTimeout(timer);
      clearTokens();
      var s = data.scenarios[sc].steps[step];
      clearActive();
      svg.classList.add("cs-focus");
      s.nodes.forEach(function (n) { if (nodes[n]) nodes[n].classList.add("cs-active"); });
      s.edges.forEach(function (e) { if (edges[e]) edges[e].classList.add("cs-active"); });
      caption.innerHTML = "";
      caption.appendChild(el("strong", {}, data.scenarios[sc].title + " · " + (step + 1) + "/" +
        data.scenarios[sc].steps.length + " "));
      caption.appendChild(document.createTextNode(s.caption));
      var myGen = gen, longest = 0;
      s.edges.forEach(function (e) {
        longest = Math.max(longest, packet(e, s.reverse.indexOf(e) >= 0, myGen));
      });
      var wait = s.edges.length ? longest + HOLD_MS : EMPTY_STEP_MS;
      if (reduceMotion) wait = Math.max(wait, 3500);
      if (playing) timer = setTimeout(next, wait);
    }

    function next() {
      var steps = data.scenarios[sc].steps;
      if (step < steps.length - 1) { step++; runStep(); return; }
      // end of a scenario: continue with the next one after a short gap
      clearTimeout(timer);
      clearTokens();
      clearActive();
      svg.classList.remove("cs-focus");
      sc = (sc + 1) % data.scenarios.length;
      step = -1;
      markScenario();
      caption.textContent = "Next: " + data.scenarios[sc].title + " …";
      if (playing) timer = setTimeout(next, SCENARIO_GAP_MS);
    }

    function startScenario(i, byUser) {
      sc = i; step = -1;
      if (byUser) userPaused = false;
      playing = true;
      setPlayLabel();
      markScenario();
      next();
    }

    function pause(byUser) {
      playing = false;
      if (byUser) userPaused = true;
      clearTimeout(timer);
      setPlayLabel();
    }

    playBtn.addEventListener("click", function () {
      if (playing) { pause(true); return; }
      userPaused = false;
      playing = true; setPlayLabel(); next();
    });
    stepBtn.addEventListener("click", function () { pause(true); next(); });
    restartBtn.addEventListener("click", function () { startScenario(sc, true); });

    // ---------- hover: show a node's connections ----------
    Object.keys(nodes).forEach(function (id) {
      var g = nodes[id];
      g.addEventListener("mouseenter", function () {
        svg.classList.add("cs-hover");
        g.classList.add("cs-hl");
        Object.keys(edges).forEach(function (k) {
          var e = edges[k];
          if (e.getAttribute("data-from") === id || e.getAttribute("data-to") === id) {
            e.classList.add("cs-hl");
            var other = e.getAttribute("data-from") === id ? e.getAttribute("data-to") : e.getAttribute("data-from");
            if (nodes[other]) nodes[other].classList.add("cs-hl");
          }
        });
      });
      g.addEventListener("mouseleave", function () {
        svg.classList.remove("cs-hover");
        Array.prototype.forEach.call(svg.querySelectorAll(".cs-hl"), function (x) { x.classList.remove("cs-hl"); });
      });
    });

    // ---------- start ----------
    setPlayLabel();
    markScenario();
    // Deep link to one step: #flow-<scenario id>[-<step number>] (paused there).
    function fromHash() {
      var m = /^#flow-([a-z]+)(?:-(\d+))?$/.exec(window.location.hash || "");
      if (!m) return false;
      var i = data.scenarios.map(function (x) { return x.id; }).indexOf(m[1]);
      if (i < 0) return false;
      var n = Math.min(Math.max(parseInt(m[2] || "1", 10), 1), data.scenarios[i].steps.length);
      pause(true);
      sc = i; step = n - 2; markScenario(); next();
      root.scrollIntoView({ block: "start" });
      return true;
    }
    window.addEventListener("hashchange", fromHash);
    if (fromHash()) return;
    caption.textContent = reduceMotion
      ? "Pick a scenario or press Step to follow the data through the system."
      : "Watch the data flow, or pick a scenario. Hover a box to see its connections, click it for details.";
    if (reduceMotion) return;
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (en.isIntersecting && !playing && !userPaused) {
            playing = true; setPlayLabel();
            if (step < 0) startScenario(sc, false); else next();
          } else if (!en.isIntersecting && playing) {
            pause(false);
          }
        });
      }, { threshold: 0.3 }).observe(stage);
    } else {
      startScenario(0, false);
    }
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();

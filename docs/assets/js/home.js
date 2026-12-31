/* Home page: a click on a step of the pipeline shows what happens there. */
(function () {
  "use strict";
  function init() {
    var steps = document.querySelectorAll(".cs-step");
    var info = document.querySelector(".cs-pipe__info p");
    if (!steps.length || !info) return;
    steps.forEach(function (step) {
      step.addEventListener("click", function () {
        steps.forEach(function (s) { s.setAttribute("aria-pressed", String(s === step)); });
        info.querySelector("b").textContent = step.dataset.label;
        info.querySelector("span").textContent = step.dataset.text;
      });
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();

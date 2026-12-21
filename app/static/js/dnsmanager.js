// Confirmation prompts, declared in markup as data-confirm="…".
//
// Inline onsubmit/onclick handlers put template data into JavaScript, where
// HTML escaping does not protect it: the browser decodes &#x27; back into a
// quote before the handler runs. Reading the text from an attribute keeps it
// data, and lets the Content-Security-Policy forbid inline script altogether.
(function () {
  "use strict";

  document.addEventListener("submit", function (event) {
    var form = event.target;
    var submitter = event.submitter;
    var text = (submitter && submitter.getAttribute("data-confirm")) ||
               (form && form.getAttribute && form.getAttribute("data-confirm"));
    if (text && !window.confirm(text)) {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }, true);
})();

// <select data-autosubmit>: submit the form as soon as a value is picked.
// <select data-copy-to="id">: write the chosen value into another field.
//
// <select data-fallback-form="id" data-fallback-value="id">: without htmx,
// copy the chosen value into another form and submit that one — in a single
// handler, since splitting the copy and the submit sent an empty value.
(function () {
  "use strict";

  document.addEventListener("change", function (event) {
    var el = event.target;
    if (!el || !el.hasAttribute) {
      return;
    }
    if (el.hasAttribute("data-autosubmit") && el.form) {
      el.form.submit();
      return;
    }
    var copyTo = el.getAttribute("data-copy-to");
    if (copyTo && el.value) {
      var field = document.getElementById(copyTo);
      if (field) {
        field.value = el.value;
      }
      return;
    }
    var formId = el.getAttribute("data-fallback-form");
    if (formId && !window.htmx) {
      var target = document.getElementById(el.getAttribute("data-fallback-value"));
      if (target) {
        target.value = el.value;
      }
      document.getElementById(formId).submit();
    }
  });
})();

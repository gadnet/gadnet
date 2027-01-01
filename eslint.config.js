"use strict";

module.exports = [
  {
    files: ["router/api/static/js/**/*.js"],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: "script",
      globals: {
        window: "readonly",
        document: "readonly",
        navigator: "readonly",
        location: "readonly",
        fetch: "readonly",
        FormData: "readonly",
        URL: "readonly",
        URLSearchParams: "readonly",
        Headers: "readonly",
        Request: "readonly",
        Response: "readonly",
        AbortController: "readonly",
        Event: "readonly",
        CustomEvent: "readonly",
        self: "readonly",
        caches: "readonly",
        HTMLSecurity: "readonly",
        gadnet: "readonly",
      },
    },
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector:
            "AssignmentExpression[operator='='][left.type='MemberExpression'][left.property.name='innerHTML']:not([right.type='CallExpression'][right.callee.type='MemberExpression'][right.callee.object.name='HTMLSecurity'][right.callee.property.name='escapeHtml']):not([right.type='Literal'][right.value='']):not([right.type='TemplateLiteral'][right.expressions.length=0][right.quasis.0.value.raw=''])",
          message:
            "innerHTML assignment must go through HTMLSecurity.escapeHtml(...) or be an empty string (''). See SEC-HIGH-02 / audit-reports/application-security.md.",
        },
        {
          selector:
            "AssignmentExpression[operator='+='][left.type='MemberExpression'][left.property.name='innerHTML']",
          message:
            "innerHTML += is not allowed — use HTMLSecurity.escapeHtml(...) into a fresh assignment, or appendChild() with text nodes. See SEC-HIGH-02.",
        },
        {
          selector:
            "AssignmentExpression[left.type='MemberExpression'][left.property.name='outerHTML']",
          message:
            "outerHTML assignment is forbidden in admin JS (XSS surface). Re-render through the templating layer.",
        },
        {
          selector:
            "CallExpression[callee.type='MemberExpression'][callee.object.name='document'][callee.property.name=/^writeln?$/]",
          message:
            "document.write / document.writeln are forbidden (deprecated + XSS surface).",
        },
      ],

      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-script-url": "error",
    },
  },
  {
    files: ["router/api/static/js/vendor/**/*.js", "router/api/static/js/mock-data-service.js"],
    rules: {
      "no-restricted-syntax": "off",
    },
  },
];

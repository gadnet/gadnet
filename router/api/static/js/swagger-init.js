(function () {
    'use strict';
    var host = document.getElementById('swagger-ui');
    if (!host || typeof window.SwaggerUIBundle !== 'function') {
        return;
    }
    window.ui = window.SwaggerUIBundle({
        url: host.getAttribute('data-openapi-url') || '/openapi.json',
        dom_id: '#swagger-ui',
        layout: 'BaseLayout',
        deepLinking: true,
        showExtensions: true,
        showCommonExtensions: true,
        validatorUrl: null,
        presets: [window.SwaggerUIBundle.presets.apis]
    });
})();

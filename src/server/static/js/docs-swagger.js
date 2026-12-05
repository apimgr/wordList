"use strict";

const swaggerMount = document.querySelector("[data-swagger-ui]");
if (swaggerMount && window.SwaggerUIBundle && window.SwaggerUIStandalonePreset) {
  const normalizeHeadingLevels = () => {
    swaggerMount.querySelectorAll("h1.title").forEach((heading) => {
      if (heading.tagName !== "H1") return;
      const replacement = document.createElement("h2");
      for (const attribute of heading.attributes) replacement.setAttribute(attribute.name, attribute.value);
      replacement.replaceChildren(...heading.childNodes);
      heading.replaceWith(replacement);
    });
  };
  const headingObserver = new MutationObserver(normalizeHeadingLevels);
  headingObserver.observe(swaggerMount, { childList: true, subtree: true });
  window.SwaggerUIBundle({
    url: swaggerMount.dataset.spec,
    dom_id: "#swagger-ui",
    deepLinking: true,
    defaultModelsExpandDepth: -1,
    docExpansion: "none",
    presets: [window.SwaggerUIBundle.presets.apis, window.SwaggerUIStandalonePreset],
    layout: "StandaloneLayout",
    validatorUrl: null,
    onComplete: normalizeHeadingLevels,
  });
}


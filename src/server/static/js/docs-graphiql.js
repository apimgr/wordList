"use strict";

const graphiqlMount = document.querySelector("[data-graphiql]");
if (graphiqlMount) {
  const docsScriptURL = document.currentScript?.src || new URL(graphiqlMount.dataset.docsScript, window.location.origin).href;
  const graphiqlBundleURL = new URL("../vendor/graphiql/graphiql-vendor.mjs", docsScriptURL);
  import(graphiqlBundleURL.href).then(async ({ createElement, createRoot, GraphiQL, createGraphiQLFetcher, monaco }) => {
    globalThis.MonacoEnvironment = {
      getWorker(_moduleId, label) {
        const worker = label === "graphql" ? "graphql.worker.js" : label === "json" ? "json.worker.js" : "editor.worker.js";
        return new Worker(new URL(worker, graphiqlBundleURL));
      },
    };
    const themesURL = new URL("../graphql-themes.json", docsScriptURL);
    const response = await fetch(themesURL, { credentials: "same-origin" });
    if (!response.ok) throw new Error(`GraphiQL theme request failed: ${response.status}`);
    const themes = await response.json();
    monaco.editor.defineTheme("wordList-dark", themes.dark);
    monaco.editor.defineTheme("wordList-light", themes.light);
    const fetcher = createGraphiQLFetcher({ url: graphiqlMount.dataset.endpoint });
    const root = createRoot(graphiqlMount);
    const preference = document.documentElement;
    const selectedTheme = ["light", "dark"].includes(preference.dataset.theme) ? preference.dataset.theme : "dark";
    const values = new Map();
    const storage = {
      getItem: (key) => values.get(key) || null,
      setItem: (key, value) => values.set(key, value),
      removeItem: (key) => values.delete(key),
      clear: () => values.clear(),
      get length() { return values.size; },
    };
    const lightPreference = window.matchMedia("(prefers-color-scheme: light)");
    const syncTheme = () => {
      const selected = preference.dataset.theme || "dark";
      if (selected === "auto") {
        document.body.classList.remove("graphiql-light", "graphiql-dark");
        monaco.editor.setTheme(lightPreference.matches ? "wordList-light" : "wordList-dark");
        return;
      }
      document.body.classList.toggle("graphiql-light", selected === "light");
      document.body.classList.toggle("graphiql-dark", selected === "dark");
      monaco.editor.setTheme(selected === "light" ? "wordList-light" : "wordList-dark");
    };
    syncTheme();
    root.render(createElement(GraphiQL, {
      fetcher,
      defaultQuery: graphiqlMount.dataset.query || "{ count { count } stats { totalWords } }",
      defaultTheme: selectedTheme,
      storage,
    }));
    const labelEditors = () => {
      for (const editor of graphiqlMount.querySelectorAll("textarea:not([aria-label])")) {
		editor.setAttribute("aria-label", graphiqlMount.dataset.editorLabel);
      }
    };
    const editorObserver = new MutationObserver(labelEditors);
    editorObserver.observe(graphiqlMount, { childList: true, subtree: true });
    labelEditors();
    new MutationObserver(syncTheme).observe(preference, { attributes: true, attributeFilter: ["class", "data-theme"] });
    lightPreference.addEventListener("change", () => {
      if (preference.dataset.theme === "auto") syncTheme();
    });
  }).catch(() => { graphiqlMount.textContent = graphiqlMount.dataset.unavailableMessage; });
}

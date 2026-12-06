"use strict";

const pageRoot = document.documentElement;
const recoveryKey = "wordList_recovered";
const mainContent = document.getElementById("main-content");
const firstInvalidField = Array.from(document.querySelectorAll('[aria-invalid="true"]')).find((field) =>
  field instanceof HTMLElement && field.getClientRects().length > 0 && !field.matches('input[type="hidden"], [disabled]'),
);
const initialFocusTarget = firstInvalidField || mainContent?.querySelector("h1") || mainContent;
initialFocusTarget?.focus({ preventScroll: true });
const recoveryTimer = window.setTimeout(() => {
  let alreadyRecovered = false;
  try {
    alreadyRecovered = window.sessionStorage.getItem(recoveryKey) === "1";
  } catch {}

  if (alreadyRecovered) {
    const main = document.createElement("main");
    const heading = document.createElement("h1");
    const message = document.createElement("p");
    const reload = document.createElement("a");
    document.title = pageRoot.dataset.offlineTitle || document.title;
    main.className = "container container-sm public-content";
    heading.textContent = pageRoot.dataset.offlineHeading || "";
    message.textContent = pageRoot.dataset.offlineMessage || "";
    reload.className = "btn btn-primary";
    reload.href = window.location.href;
    reload.textContent = pageRoot.dataset.offlineReload || "";
    main.append(heading, message, reload);
    document.body.replaceChildren(main);
    return;
  }

  try {
    window.sessionStorage.setItem(recoveryKey, "1");
  } catch {}
  Promise.allSettled([
    "serviceWorker" in navigator ? navigator.serviceWorker.getRegistrations().then((registrations) => Promise.all(registrations.map((registration) => registration.unregister()))) : Promise.resolve(),
    "caches" in window ? caches.keys().then((keys) => Promise.all(keys.map((key) => caches.delete(key)))) : Promise.resolve(),
  ]).finally(() => window.location.reload());
}, 10_000);

const toastContainer = document.getElementById("toast-container");
const toastBody = toastContainer?.dataset ?? {};
const toastDuration = (value, fallback) => {
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed * 1000 : fallback;
};
const TOAST_DURATIONS = {
  success: toastDuration(toastBody.toastDuration, 3_000),
  info: toastDuration(toastBody.toastDuration, 3_000),
  warning: toastDuration(toastBody.toastWarningDuration, 5_000),
  error: 0,
};
const TOAST_ICONS = { success: "✓", error: "✗", warning: "⚠", info: "ℹ" };
const MAX_VISIBLE_TOASTS = 5;
const toastRecords = new Map();
const toastQueue = [];
let nextToastID = 1;

function showToast(message, type = "info") {
  if (!toastContainer) return "";
  if (!Object.hasOwn(TOAST_ICONS, type)) type = "info";
  const id = `toast-${nextToastID++}`;
  const record = { id, message: String(message), type, element: null, timer: 0, dismissTimer: 0, remaining: TOAST_DURATIONS[type], started: 0, dismissed: false };
  toastRecords.set(id, record);
  if (toastQueue.length > 0 || toastContainer.childElementCount >= MAX_VISIBLE_TOASTS) {
    toastQueue.push(record);
  } else {
    displayToast(record);
  }
  return id;
}

function displayToast(record) {
  const toast = document.createElement("div");
  toast.className = `toast toast-${record.type}`;
  toast.dataset.toastId = record.id;
  toast.setAttribute("role", record.type === "error" || record.type === "warning" ? "alert" : "status");
  toast.setAttribute("aria-live", record.type === "error" || record.type === "warning" ? "assertive" : "polite");

  const icon = document.createElement("span");
  icon.className = "toast-icon";
  icon.setAttribute("aria-hidden", "true");
  icon.textContent = TOAST_ICONS[record.type];

  const text = document.createElement("span");
  text.className = "toast-message";
  text.textContent = record.message;

  const dismiss = document.createElement("button");
  dismiss.className = "toast-close";
  dismiss.type = "button";
  dismiss.setAttribute("aria-label", toastBody.toastDismissLabel);
  dismiss.textContent = "×";
  dismiss.addEventListener("click", () => dismissToast(record.id));

  toast.append(icon, text, dismiss);
  toast.addEventListener("click", (event) => {
    if (event.target !== dismiss) dismissToast(record.id);
  });
  record.element = toast;
  if (record.remaining > 0) {
    const progress = document.createElement("div");
    progress.className = "toast-progress";
    progress.setAttribute("aria-hidden", "true");
    toast.append(progress);
    scheduleToastDismiss(record);
    toast.addEventListener("pointerenter", () => {
      if (!record.timer) return;
      window.clearTimeout(record.timer);
      record.timer = 0;
      record.remaining = Math.max(0, record.remaining - (performance.now() - record.started));
    });
    toast.addEventListener("pointerleave", () => {
      if (!record.dismissed && record.remaining > 0 && !record.timer) scheduleToastDismiss(record);
    });
  }
  toastContainer.prepend(toast);
}

function scheduleToastDismiss(record) {
  record.started = performance.now();
  const delay = Math.min(record.remaining, 2_147_483_647);
  record.timer = window.setTimeout(() => {
    record.timer = 0;
    record.remaining = Math.max(0, record.remaining - (performance.now() - record.started));
    if (record.remaining > 0) scheduleToastDismiss(record);
    else dismissToast(record.id);
  }, delay);
}

function dismissToast(id) {
  const record = toastRecords.get(id);
  if (!record || record.dismissed) return;
  record.dismissed = true;
  if (record.timer) window.clearTimeout(record.timer);
  toastQueue.splice(toastQueue.indexOf(record), toastQueue.includes(record) ? 1 : 0);
  if (!record.element) {
    toastRecords.delete(id);
    displayQueuedToasts();
    return;
  }
  record.element.classList.add("toast-dismissed");
  record.element.addEventListener("animationend", (event) => {
    if (event.animationName === "wordlist-toast-dismiss") finishToastRemoval(record);
  }, { once: true });
  const animationTime = getComputedStyle(record.element).animationDuration.split(",")[0].trim();
  const duration = Number.parseFloat(animationTime) * (animationTime.endsWith("ms") ? 1 : 1_000);
  record.dismissTimer = window.setTimeout(() => finishToastRemoval(record), (Number.isFinite(duration) ? duration : 250) + 50);
}

function finishToastRemoval(record) {
  if (record.dismissTimer) window.clearTimeout(record.dismissTimer);
  record.dismissTimer = 0;
  record.element?.remove();
  toastRecords.delete(record.id);
  displayQueuedToasts();
}

function dismissAllToasts() {
  for (const id of toastRecords.keys()) dismissToast(id);
  toastQueue.length = 0;
}

function displayQueuedToasts() {
  while (toastQueue.length > 0 && toastContainer.childElementCount < MAX_VISIBLE_TOASTS) {
    const record = toastQueue.shift();
    if (record && !record.dismissed) displayToast(record);
  }
}

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    const topmost = toastContainer?.firstElementChild?.dataset.toastId;
    if (topmost) dismissToast(topmost);
  }
});

document.querySelectorAll(".theme-toggle-form").forEach((form) => {
  form.addEventListener("submit", () => {
    const next = form.elements.theme.value;
    if (["dark", "light", "auto"].includes(next)) {
      document.documentElement.className = `theme-${next}`;
    }
  });
});

const navigationInput = document.getElementById("nav-toggle");
const navigationLinks = document.querySelector(".nav-links");
const navigationPanel = document.getElementById("nav-panel");

if (navigationInput && navigationLinks && navigationPanel) {
  const updateNavigation = () => {
    const desktop = window.matchMedia("(min-width: 768px)").matches;
    const overflow = desktop && navigationLinks.scrollWidth > navigationLinks.clientWidth;
    document.documentElement.classList.toggle("nav-collapsed", overflow);
  };
  const scheduleNavigationUpdate = () => window.requestAnimationFrame(updateNavigation);

  const panelFocusables = () => Array.from(navigationPanel.querySelectorAll(
    'a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])',
  ));

  const setNavigationState = () => {
    navigationInput.setAttribute("aria-expanded", String(navigationInput.checked));
    navigationPanel.inert = !navigationInput.checked;
    if (navigationInput.checked) {
      panelFocusables()[0]?.focus();
    } else {
      navigationInput.focus();
    }
  };

  navigationInput.addEventListener("change", setNavigationState);
  document.addEventListener("keydown", (event) => {
    if (!navigationInput.checked) return;
    if (event.key === "Escape") {
      event.preventDefault();
      navigationInput.checked = false;
      navigationInput.dispatchEvent(new Event("change", { bubbles: true }));
      return;
    }
    if (event.key !== "Tab") return;
    const focusables = panelFocusables();
    if (focusables.length === 0) {
      event.preventDefault();
      navigationInput.focus();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });

  navigationPanel.inert = true;
  navigationInput.setAttribute("aria-expanded", "false");
  updateNavigation();
  window.addEventListener("load", updateNavigation, { once: true });
  window.addEventListener("resize", scheduleNavigationUpdate);
  if (document.fonts?.ready) document.fonts.ready.then(scheduleNavigationUpdate);
  if ("ResizeObserver" in window) {
    const navigationObserver = new ResizeObserver(scheduleNavigationUpdate);
    navigationObserver.observe(navigationLinks);
    navigationObserver.observe(document.querySelector(".site-header"));
  }
}

const idleSubmitButtons = new WeakMap();
const submittingForms = new WeakMap();

function submitControls(form) {
  return Array.from(form.elements).filter((element) => element.type === "submit");
}

function setSubmitBusy(form, busy, submitter) {
  if (busy && form.dataset.submitting) return;
  if (busy) {
    const submitterName = submitter?.name || "";
    const hiddenSubmitterValue = submitterName ? document.createElement("input") : null;
    if (hiddenSubmitterValue) {
      hiddenSubmitterValue.type = "hidden";
      hiddenSubmitterValue.name = submitterName;
      hiddenSubmitterValue.value = submitter.value;
      form.append(hiddenSubmitterValue);
      submitter.removeAttribute("name");
    }
    submittingForms.set(form, { submitter, hiddenSubmitterValue, submitterName });
    submitControls(form).forEach((button) => {
      if (!button.dataset.loadingText) button.dataset.loadingText = pageRoot.dataset.loadingText || "";
      idleSubmitButtons.set(button, {
        children: Array.from(button.childNodes, (node) => node.cloneNode(true)),
        value: button instanceof HTMLInputElement ? button.value : "",
        width: button.style.width,
        ariaBusy: button.getAttribute("aria-busy"),
        ariaDisabled: button.getAttribute("aria-disabled"),
      });
      button.style.width = `${button.offsetWidth}px`;
      button.setAttribute("aria-busy", "true");
      button.setAttribute("aria-disabled", "true");
      if (button.dataset.loadingText) {
        if (button instanceof HTMLInputElement) button.value = button.dataset.loadingText;
        else button.textContent = button.dataset.loadingText;
      }
    });
    form.dataset.submitting = "true";
    return;
  }

  const previous = submittingForms.get(form);
  if (previous?.submitter && previous.submitterName) previous.submitter.name = previous.submitterName;
  previous?.hiddenSubmitterValue?.remove();
  submitControls(form).forEach((button) => {
    const idle = idleSubmitButtons.get(button);
    if (!idle) return;
    button.replaceChildren(...idle.children.map((node) => node.cloneNode(true)));
    if (button instanceof HTMLInputElement) button.value = idle.value;
    button.style.width = idle.width;
    if (idle.ariaBusy === null) button.removeAttribute("aria-busy");
    else button.setAttribute("aria-busy", idle.ariaBusy);
    if (idle.ariaDisabled === null) button.removeAttribute("aria-disabled");
    else button.setAttribute("aria-disabled", idle.ariaDisabled);
    idleSubmitButtons.delete(button);
  });
  form.removeAttribute("data-submitting");
  submittingForms.delete(form);
}

document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  if (form.method === "dialog") return;
  if (form.dataset.submitting) {
    event.preventDefault();
    return;
  }
  setSubmitBusy(form, true, event.submitter);
}, true);

window.addEventListener("pageshow", (event) => {
  if (!event.persisted) return;
  document.querySelectorAll("form[data-submitting]").forEach((form) => setSubmitBusy(form, false));
});

document.querySelectorAll("#cookie-consent form").forEach((form) => {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const banner = document.getElementById("cookie-consent");
    try {
      const response = await fetch(form.action, {
        method: form.method || "POST",
        body: new URLSearchParams(new FormData(form)),
        credentials: "same-origin",
        redirect: "follow",
      });
      if (!response.ok) throw new Error(`consent request failed: ${response.status}`);
      banner?.remove();
    } catch {
      HTMLFormElement.prototype.submit.call(form);
    } finally {
      setSubmitBusy(form, false);
    }
  });
});

const cookiePreferencesDialog = document.getElementById("cookie-preferences-modal");
document.querySelectorAll('[data-action="cookie-preferences"]').forEach((link) => {
  link.addEventListener("click", (event) => {
    if (typeof cookiePreferencesDialog?.showModal !== "function") return;
    event.preventDefault();
    cookiePreferencesDialog.showModal();
  });
});

document.querySelectorAll('[data-action="close-cookie-preferences"]').forEach((button) => {
  button.addEventListener("click", () => cookiePreferencesDialog?.close?.());
});

cookiePreferencesDialog?.querySelector("form")?.addEventListener("submit", async (event) => {
  const form = event.currentTarget;
  if (!(form instanceof HTMLFormElement)) return;
  event.preventDefault();
  try {
    const response = await fetch(form.action, {
      method: form.method || "POST",
      body: new URLSearchParams(new FormData(form)),
      credentials: "same-origin",
      redirect: "follow",
    });
    if (!response.ok) throw new Error(`consent preferences request failed: ${response.status}`);
    cookiePreferencesDialog.close();
    document.getElementById("cookie-consent")?.remove();
  } catch {
    HTMLFormElement.prototype.submit.call(form);
  } finally {
    setSubmitBusy(form, false);
  }
});

document.querySelectorAll(".site-banner-dismiss").forEach((form) => {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const banner = form.closest(".site-banner");
    try {
      const response = await fetch(form.action, {
        method: form.method || "POST",
        body: new URLSearchParams(new FormData(form)),
        credentials: "same-origin",
        redirect: "follow",
      });
      if (!response.ok) throw new Error(`announcement dismissal failed: ${response.status}`);
      banner?.remove();
    } catch {
      HTMLFormElement.prototype.submit.call(form);
    } finally {
      setSubmitBusy(form, false);
    }
  });
});

const installAction = document.querySelector("[data-install-action]");
let deferredInstallPrompt;

function isInstalledApp() {
  return window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
}

function hideInstallAction() {
  if (installAction) installAction.hidden = true;
  deferredInstallPrompt = undefined;
}

if (installAction) {
  window.addEventListener("beforeinstallprompt", (event) => {
    if (isInstalledApp()) return;
    event.preventDefault();
    deferredInstallPrompt = event;
    installAction.hidden = false;
  });

  installAction.addEventListener("click", async () => {
    if (!deferredInstallPrompt) return;
    try {
      await deferredInstallPrompt.prompt();
      await deferredInstallPrompt.userChoice;
    } finally {
      hideInstallAction();
    }
  });

  window.addEventListener("appinstalled", hideInstallAction);
}

if ("serviceWorker" in navigator && window.isSecureContext) {
  const baseURL = document.querySelector('meta[name="baseurl"]')?.content || "";
  const updateLabels = document.getElementById("banner-dock")?.dataset;
  const updateNotice = document.getElementById("update-notice");
  const updateNow = updateNotice?.querySelector("[data-update-now]");
  const updateLater = updateNotice?.querySelector("[data-update-later]");
  let acceptedUpdate = false;
  let updateReloaded = false;
  let updateReloadTimeout;

  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (!acceptedUpdate || updateReloaded) return;
    updateReloaded = true;
    window.clearTimeout(updateReloadTimeout);
    window.location.reload();
  });

  const showUpdate = (registration) => {
    if (!registration.waiting) return;
    if (!isInstalledApp()) {
      registration.waiting.postMessage({ type: "SKIP_WAITING" });
      return;
    }
    if (!navigator.serviceWorker.controller || !updateNotice) return;
    const updateMessage = updateNotice.querySelector(".site-banner-text");
    if (updateLabels?.updateAvailable && updateMessage) updateMessage.textContent = updateLabels.updateAvailable;
    if (updateLabels?.updateNow && updateNow) updateNow.textContent = updateLabels.updateNow;
    if (updateLabels?.updateLater && updateLater) updateLater.textContent = updateLabels.updateLater;
    updateNotice.hidden = false;
  };

  window.addEventListener("load", () => {
    const offlineVariant = document.querySelector('meta[name="offline-variant"]')?.content;
    if (offlineVariant && navigator.onLine) {
      navigator.serviceWorker.ready.then((registration) => {
        registration.active?.postMessage({ type: "OFFLINE_VARIANT", variant: offlineVariant, loadedAt: Date.now() });
      }).catch(() => {});
    }
    if ("caches" in window) {
      const page = document.documentElement;
      const offlineStrings = {
        lang: page.lang,
        dir: page.dir,
        title: page.dataset.offlineTitle,
        heading: page.dataset.offlineHeading,
        message: page.dataset.offlineMessage,
        unavailable_title: page.dataset.offlineUnavailableTitle,
        unavailable_heading: page.dataset.offlineUnavailableHeading,
        unavailable_message: page.dataset.offlineUnavailableMessage,
        reload: page.dataset.offlineReload,
      };
      const stringsURL = new URL(`${baseURL}/offline-strings.json`, window.location.origin).toString();
      caches.open("wordlist-offline-strings").then((cache) => cache.put(stringsURL, new Response(JSON.stringify(offlineStrings), {
        headers: { "Content-Type": "application/json" },
      }))).catch(() => {});
    }

    navigator.serviceWorker.register(`${baseURL}/sw.js`).then((registration) => {
      registration.addEventListener("updatefound", () => {
        const installing = registration.installing;
        installing?.addEventListener("statechange", () => {
          if (installing.state === "installed") showUpdate(registration);
        });
      });
      showUpdate(registration);
      const checkForUpdate = () => {
        if (document.visibilityState === "visible") registration.update().catch(() => {});
      };
      checkForUpdate();
      window.setInterval(checkForUpdate, 60 * 60 * 1000);

      updateNow?.addEventListener("click", async () => {
        acceptedUpdate = true;
        updateReloadTimeout = window.setTimeout(() => {
          if (updateReloaded) return;
          updateReloaded = true;
          window.location.reload();
        }, 5000);
        const currentRegistration = await navigator.serviceWorker.getRegistration(`${baseURL}/`).catch(() => registration);
        const waiting = currentRegistration?.waiting || registration.waiting;
        if (!waiting) {
          updateReloaded = true;
          window.clearTimeout(updateReloadTimeout);
          window.location.reload();
          return;
        }
        waiting.postMessage({ type: "SKIP_WAITING" });
      });

      updateLater?.addEventListener("click", () => {
        if (updateNotice) updateNotice.hidden = true;
      });
    }).catch(() => {});
  }, { once: true });
}

const offlineIndicator = document.getElementById("offline-indicator");
const syncOfflineState = () => {
  if (offlineIndicator) offlineIndicator.hidden = navigator.onLine;
};
window.addEventListener("online", syncOfflineState);
window.addEventListener("offline", syncOfflineState);
syncOfflineState();
window.clearTimeout(recoveryTimer);

document.addEventListener("click", async (event) => {
	const button = event.target.closest("[data-js-copy]");
	if (!button || !navigator.clipboard) return;
	const value = button.closest(".code-block, .section-card, li")?.querySelector(".copy-value");
	const text = button.hasAttribute("data-copy") ? button.dataset.copy : value?.textContent?.trim();
	if (!text) return;

  try {
		await navigator.clipboard.writeText(text);
		const icon = button.querySelector(".copy-icon");
		const label = button.querySelector(".copy-text");
		const restore = [];
		if (icon) {
			restore.push([icon, icon.textContent]);
			icon.textContent = "✓";
		}
		if (label) {
			restore.push([label, label.textContent]);
			label.textContent = button.dataset.copiedLabel;
		}
		if (!label) button.setAttribute("aria-live", "polite");
		button.classList.add("copied");
		window.setTimeout(() => {
			restore.forEach(([element, value]) => {
				element.textContent = value;
			});
			button.classList.remove("copied");
		}, 2000);
  } catch {
    button.focus();
  }
});

document.addEventListener("keydown", (event) => {
  if (event.key !== "Tab") return;
  const dialog = event.target instanceof Element ? event.target.closest("dialog[open]") : null;
  if (!dialog || !dialog.matches(":modal")) return;
  const focusable = Array.from(dialog.querySelectorAll(
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
  )).filter((element) => element.getClientRects().length > 0);
  if (focusable.length === 0) {
    event.preventDefault();
    dialog.focus();
    return;
  }
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  } else if (!dialog.contains(document.activeElement)) {
    event.preventDefault();
    (event.shiftKey ? last : first).focus();
  }
});

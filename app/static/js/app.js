/* TrustVault Client Security & API Helper (XSS-safe DOM manipulation + CSRF header injection) */

(function () {
  "use strict";

  function getCookie(name) {
    const prefix = name + "=";
    const parts = document.cookie.split(";");
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i].trim();
      if (part.startsWith(prefix)) {
        return decodeURIComponent(part.substring(prefix.length));
      }
    }
    return "";
  }

  function showToast(message, variant = "primary") {
    const container = document.getElementById("tv-toast-container");
    if (!container) return;

    const toastEl = document.createElement("div");
    toastEl.className = `toast align-items-center text-bg-${variant} border-0`;
    toastEl.setAttribute("role", "alert");
    toastEl.setAttribute("aria-live", "assertive");
    toastEl.setAttribute("aria-atomic", "true");

    const wrapper = document.createElement("div");
    wrapper.className = "d-flex";

    const body = document.createElement("div");
    body.className = "toast-body";
    body.textContent = message;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn-close btn-close-white me-2 m-auto";
    closeBtn.setAttribute("data-bs-dismiss", "toast");
    closeBtn.setAttribute("aria-label", "Close");

    wrapper.appendChild(body);
    wrapper.appendChild(closeBtn);
    toastEl.appendChild(wrapper);
    container.appendChild(toastEl);

    const toast = new bootstrap.Toast(toastEl, { delay: 4000 });
    toastEl.addEventListener("hidden.bs.toast", () => toastEl.remove());
    toast.show();
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      const csrf = getCookie("tv_csrf");
      if (csrf) {
        headers.set("X-CSRF-Token", csrf);
      }
    }
    if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const res = await fetch(url, {
      ...options,
      method,
      headers,
      credentials: "same-origin",
    });

    if (res.status === 401 && !url.startsWith("/auth/login") && !url.startsWith("/auth/register")) {
      window.location.href = "/login";
      throw new Error("Session expired. Redirecting to login.");
    }

    const contentType = res.headers.get("content-type") || "";
    const isJson = contentType.includes("application/json");
    const data = isJson ? await res.json() : await res.text();

    if (!res.ok) {
      const detail =
        typeof data === "object" && data !== null && data.detail
          ? Array.isArray(data.detail)
            ? data.detail.map((d) => d.msg || String(d)).join("; ")
            : String(data.detail)
          : `Request failed (${res.status})`;
      const err = new Error(detail);
      err.status = res.status;
      throw err;
    }

    return data;
  }

  function formatBytes(bytes) {
    if (bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(1024));
    return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  function formatDate(isoStr) {
    if (!isoStr) return "—";
    try {
      return new Date(isoStr).toLocaleString();
    } catch {
      return isoStr;
    }
  }

  function clearElement(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function createBadge(text, cls) {
    const span = document.createElement("span");
    span.className = `badge ${cls}`;
    span.textContent = text;
    return span;
  }

  function confirmAction({ title, message, confirmLabel = "Confirm", confirmClass = "btn-danger" }) {
    return new Promise((resolve) => {
      const modalEl = document.getElementById("tv-confirm-modal");
      if (!modalEl) {
        resolve(window.confirm(message));
        return;
      }
      document.getElementById("tv-confirm-title").textContent = title;
      document.getElementById("tv-confirm-message").textContent = message;
      const okBtn = document.getElementById("tv-confirm-ok");
      okBtn.textContent = confirmLabel;
      okBtn.className = `btn ${confirmClass}`;

      let resolved = false;
      const modal = bootstrap.Modal.getOrCreateInstance(modalEl);

      const cleanup = () => {
        okBtn.removeEventListener("click", onConfirm);
        modalEl.removeEventListener("hidden.bs.modal", onCancel);
      };

      const onConfirm = () => {
        resolved = true;
        cleanup();
        modal.hide();
        resolve(true);
      };

      const onCancel = () => {
        if (!resolved) {
          cleanup();
          resolve(false);
        }
      };

      okBtn.addEventListener("click", onConfirm);
      modalEl.addEventListener("hidden.bs.modal", onCancel);
      modal.show();
    });
  }

  async function openSecureViewer(docId, filename, contentType, canDownload) {
    const modalEl = document.getElementById("tv-viewer-modal");
    const bodyEl = document.getElementById("tv-viewer-body");
    const titleEl = document.getElementById("tv-viewer-title");
    const dlBtn = document.getElementById("tv-viewer-download-btn");
    const permNote = document.getElementById("tv-viewer-perm-note");

    if (!modalEl || !bodyEl) return;

    titleEl.textContent = filename;
    clearElement(bodyEl);
    const spinner = document.createElement("div");
    spinner.className = "text-center py-5 text-muted";
    spinner.textContent = "Verifying backend authorization and decrypting stream...";
    bodyEl.appendChild(spinner);

    if (canDownload) {
      dlBtn.classList.remove("d-none");
      dlBtn.href = `/documents/${encodeURIComponent(docId)}/download`;
      permNote.textContent = "Permission: Download Allowed";
    } else {
      dlBtn.classList.add("d-none");
      dlBtn.removeAttribute("href");
      permNote.textContent = "Permission: VIEW-ONLY (Download blocked by backend G3)";
    }

    const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    modal.show();

    try {
      const res = await fetch(`/documents/${encodeURIComponent(docId)}/view`, {
        method: "GET",
        credentials: "same-origin",
      });
      if (!res.ok) {
        let msg = `Access denied (${res.status})`;
        try {
          const errJson = await res.json();
          if (errJson.detail) msg = errJson.detail;
        } catch {}
        throw new Error(msg);
      }

      const ct = (res.headers.get("content-type") || contentType || "").toLowerCase();
      clearElement(bodyEl);

      if (ct.startsWith("text/") || ct.includes("json")) {
        const text = await res.text();
        const pre = document.createElement("pre");
        pre.className = "tv-viewer-box mb-0";
        pre.textContent = text;
        bodyEl.appendChild(pre);
      } else if (ct.startsWith("image/")) {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const img = document.createElement("img");
        img.src = url;
        img.alt = filename;
        img.className = "img-fluid rounded border d-block mx-auto";
        img.style.maxHeight = "65vh";
        modalEl.addEventListener("hidden.bs.modal", () => URL.revokeObjectURL(url), { once: true });
        bodyEl.appendChild(img);
      } else if (ct.includes("pdf")) {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const iframe = document.createElement("iframe");
        iframe.src = url;
        iframe.title = filename;
        iframe.style.width = "100%";
        iframe.style.height = "68vh";
        iframe.style.border = "0";
        modalEl.addEventListener("hidden.bs.modal", () => URL.revokeObjectURL(url), { once: true });
        bodyEl.appendChild(iframe);
      } else {
        const p = document.createElement("p");
        p.className = "text-muted mb-0";
        p.textContent = "Inline preview is unavailable for this media type.";
        bodyEl.appendChild(p);
      }
    } catch (err) {
      clearElement(bodyEl);
      const alertDiv = document.createElement("div");
      alertDiv.className = "alert alert-danger mb-0";
      alertDiv.textContent = err.message || "Failed to load document.";
      bodyEl.appendChild(alertDiv);
    }
  }

  // Logout button binding
  document.addEventListener("DOMContentLoaded", () => {
    const logoutBtns = document.querySelectorAll("[data-tv-logout]");
    logoutBtns.forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await apiFetch("/auth/logout", { method: "POST" });
          window.location.href = "/login";
        } catch (err) {
          showToast(err.message || "Logout failed", "danger");
        }
      });
    });
  });

  window.TrustVault = {
    apiFetch,
    showToast,
    formatBytes,
    formatDate,
    clearElement,
    createBadge,
    confirmAction,
    openSecureViewer,
  };
})();

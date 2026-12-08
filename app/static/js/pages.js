/* TrustVault Page Controllers */

(function () {
  "use strict";

  const {
    refreshIcons,
    apiFetch,
    showToast,
    formatBytes,
    formatDate,
    clearElement,
    createBadge,
    createPermissionBadge,
    createFileTypeLabel,
    createDocChip,
    confirmAction,
    openSecureViewer,
  } = window.TrustVault;

  function showFormAlert(elId, message, type = "danger") {
    const el = document.getElementById(elId);
    if (!el) return;
    el.className = `tv-alert tv-alert-${type}`;
    el.textContent = message;
  }

  function actionBadgeClass(action) {
    if (action === "ACCESS_DENIED" || action === "LOGIN_FAILURE") return "tv-badge-revoked";
    if (action === "DOCUMENT_REVOKE" || action === "DOCUMENT_DELETE") return "tv-badge-gold";
    if (action === "DOCUMENT_SHARE" || action === "DOCUMENT_UPLOAD") return "tv-badge-view";
    if (action === "LOGIN_SUCCESS" || action === "USER_REGISTER") return "tv-badge-owner";
    return "tv-badge-muted";
  }

  function bindPasswordToggle(inputId, btnId) {
    const input = document.getElementById(inputId);
    const btn = document.getElementById(btnId);
    if (!input || !btn) return;
    btn.addEventListener("click", () => {
      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      clearElement(btn);
      const icon = document.createElement("i");
      icon.setAttribute("data-lucide", showing ? "eye" : "eye-off");
      icon.setAttribute("width", "18");
      icon.setAttribute("height", "18");
      btn.appendChild(icon);
      refreshIcons();
    });
  }

  function initLanding() {
    const navbar = document.getElementById("tv-landing-navbar");
    const mobileBtn = document.getElementById("tv-mobile-nav-btn");
    const mobileDrawer = document.getElementById("tv-mobile-drawer");
    const navLinks = document.querySelectorAll(".tv-nav-pill[data-tv-section]");

    if (navbar) {
      const onScroll = () => {
        navbar.classList.toggle("is-scrolled", window.scrollY > 24);
      };
      onScroll();
      window.addEventListener("scroll", onScroll, { passive: true });
    }

    if (mobileBtn && mobileDrawer) {
      const setDrawerOpen = (open) => {
        mobileDrawer.classList.toggle("is-open", open);
        mobileBtn.setAttribute("aria-expanded", open ? "true" : "false");
        clearElement(mobileBtn);
        const icon = document.createElement("i");
        icon.setAttribute("data-lucide", open ? "x" : "menu");
        icon.setAttribute("width", "20");
        icon.setAttribute("height", "20");
        mobileBtn.appendChild(icon);
        refreshIcons();
      };

      mobileBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        setDrawerOpen(!mobileDrawer.classList.contains("is-open"));
      });
      mobileDrawer.querySelectorAll("a").forEach((a) => {
        a.addEventListener("click", () => setDrawerOpen(false));
      });
      document.addEventListener("click", (e) => {
        if (
          mobileDrawer.classList.contains("is-open") &&
          !mobileDrawer.contains(e.target) &&
          !mobileBtn.contains(e.target)
        ) {
          setDrawerOpen(false);
        }
      });
      document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && mobileDrawer.classList.contains("is-open")) {
          setDrawerOpen(false);
        }
      });
    }

    if (navLinks.length && "IntersectionObserver" in window) {
      const sections = ["home", "features", "security", "how-it-works"]
        .map((id) => document.getElementById(id))
        .filter(Boolean);
      const observer = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              navLinks.forEach((link) => {
                link.classList.toggle(
                  "active",
                  link.getAttribute("data-tv-section") === entry.target.id
                );
              });
            }
          });
        },
        { rootMargin: "-40% 0px -50% 0px" }
      );
      sections.forEach((s) => observer.observe(s));
    }
  }

  function initRegister() {
    bindPasswordToggle("reg-password", "reg-toggle-pw");

    const pwInput = document.getElementById("reg-password");
    const barsWrap = document.getElementById("reg-strength-bars");
    const strengthLabel = document.getElementById("reg-strength-label");

    if (pwInput && barsWrap && strengthLabel) {
      const bars = barsWrap.querySelectorAll(".tv-strength-bar");
      pwInput.addEventListener("input", () => {
        const val = pwInput.value;
        let score = 0;
        if (val.length >= 10) score += 1;
        if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score += 1;
        if (/\d/.test(val)) score += 1;
        if (/[^A-Za-z0-9]/.test(val) || val.length >= 14) score += 1;

        const colors = ["#294432", "#E66B67", "#E6B85C", "#A5E66B", "#00D47A"];
        const labels = [
          "Requires at least 10 characters with uppercase, lowercase, and a digit.",
          "Weak — add uppercase, lowercase, digits, and length (10+).",
          "Fair — closer; verify all complexity requirements are met.",
          "Good — meets TrustVault security policy.",
          "Strong — high-entropy Argon2id-ready password.",
        ];
        bars.forEach((bar, idx) => {
          bar.style.backgroundColor = idx < score ? colors[score] : "var(--tv-border)";
        });
        strengthLabel.textContent = labels[score];
        strengthLabel.style.color = score >= 3 ? "var(--tv-accent-secondary)" : score > 0 ? colors[score] : "var(--tv-text-secondary)";
      });
    }

    const form = document.getElementById("register-form");
    if (!form) return;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("reg-submit-btn");
      const username = document.getElementById("reg-username").value.trim();
      const email = document.getElementById("reg-email").value.trim();
      const password = document.getElementById("reg-password").value;
      const confirm_password = document.getElementById("reg-confirm").value;

      if (password !== confirm_password) {
        showFormAlert("register-alert", "Passwords do not match.");
        return;
      }

      btn.disabled = true;
      btn.textContent = "Creating Account...";
      try {
        await apiFetch("/auth/register", {
          method: "POST",
          body: JSON.stringify({ username, email, password, confirm_password }),
        });
        showFormAlert("register-alert", "Account created! Redirecting to sign in...", "success");
        setTimeout(() => {
          window.location.href = "/login";
        }, 900);
      } catch (err) {
        showFormAlert("register-alert", err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "Create Account";
      }
    });
  }

  function initLogin() {
    bindPasswordToggle("login-password", "login-toggle-pw");

    const form = document.getElementById("login-form");
    if (!form) return;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("login-submit-btn");
      const email = document.getElementById("login-email").value.trim();
      const password = document.getElementById("login-password").value;

      btn.disabled = true;
      btn.textContent = "Authenticating...";
      try {
        await apiFetch("/auth/login", {
          method: "POST",
          body: JSON.stringify({ email, password }),
        });
        window.location.href = "/dashboard";
      } catch (err) {
        showFormAlert("login-alert", err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "Sign In to TrustVault";
      }
    });
  }

  async function initDashboard() {
    try {
      const [owned, shared, activity] = await Promise.all([
        apiFetch("/documents/owned"),
        apiFetch("/documents/shared-with-me"),
        apiFetch("/audit/my-activity?limit=12"),
      ]);

      document.getElementById("stat-owned").textContent = String(owned.length);
      document.getElementById("stat-received").textContent = String(shared.length);

      const storageSummaryEl = document.getElementById("dash-storage-summary");
      if (storageSummaryEl) {
        const totalBytes = owned.reduce((acc, doc) => acc + (Number(doc.file_size) || 0), 0);
        storageSummaryEl.textContent = `${owned.length} file${owned.length === 1 ? "" : "s"} (${formatBytes(totalBytes)})`;
      }

      let activePermissions = 0;
      let sharedDocCount = 0;
      let viewGrants = 0;
      let downloadGrants = 0;
      const permCalls = owned.slice(0, 20).map((doc) => apiFetch(`/documents/${doc.id}/permissions`));
      const permLists = await Promise.all(permCalls);
      permLists.forEach((list) => {
        const activeList = list.filter((p) => p.is_active);
        if (activeList.length > 0) sharedDocCount += 1;
        activePermissions += activeList.length;
        activeList.forEach((p) => {
          if (p.permission_level === "DOWNLOAD") downloadGrants += 1;
          else viewGrants += 1;
        });
      });
      document.getElementById("stat-shared-outbound").textContent = String(sharedDocCount);
      document.getElementById("stat-active-shares").textContent = String(activePermissions);

      const privateCount = Math.max(0, owned.length - sharedDocCount);
      const totalLegendEl = document.getElementById("dash-chart-total");
      if (totalLegendEl) {
        totalLegendEl.textContent = `${activePermissions} active grant${activePermissions === 1 ? "" : "s"}`;
        document.getElementById("dash-legend-private").textContent = String(privateCount);
        document.getElementById("dash-legend-view").textContent = String(viewGrants);
        document.getElementById("dash-legend-download").textContent = String(downloadGrants);
        const totalSegments = privateCount + viewGrants + downloadGrants;
        const innerW = 358;
        const privBar = document.getElementById("dash-bar-private");
        const viewBar = document.getElementById("dash-bar-view");
        const dlBar = document.getElementById("dash-bar-download");
        if (totalSegments > 0) {
          const wPriv = Math.round((privateCount / totalSegments) * innerW);
          const wView = Math.round((viewGrants / totalSegments) * innerW);
          const wDl = Math.max(0, innerW - wPriv - wView);
          privBar.setAttribute("x", "1");
          privBar.setAttribute("width", String(wPriv));
          viewBar.setAttribute("x", String(1 + wPriv));
          viewBar.setAttribute("width", String(wView));
          dlBar.setAttribute("x", String(1 + wPriv + wView));
          dlBar.setAttribute("width", String(wDl));
        } else {
          privBar.setAttribute("width", "0");
          viewBar.setAttribute("width", "0");
          dlBar.setAttribute("width", "0");
        }
      }

      const badge = document.getElementById("dash-chain-badge");
      if (activity.chain_valid) {
        badge.className = "tv-badge tv-badge-view";
        badge.textContent = "Chain Verified";
      } else {
        badge.className = "tv-badge tv-badge-revoked";
        badge.textContent = "Tamper Alert";
      }

      // Recent activity table
      const tbody = document.getElementById("dash-activity-body");
      clearElement(tbody);
      if (!activity.events.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.className = "text-center py-4";
        td.style.color = "var(--tv-text-secondary)";
        td.textContent = "No audit events recorded yet.";
        tr.appendChild(td);
        tbody.appendChild(tr);
      } else {
        activity.events.slice(0, 7).forEach((ev) => {
          const tr = document.createElement("tr");

          const tdAct = document.createElement("td");
          tdAct.setAttribute("data-label", "Action");
          tdAct.appendChild(createBadge(ev.action, actionBadgeClass(ev.action)));

          const tdDoc = document.createElement("td");
          tdDoc.setAttribute("data-label", "Document");
          tdDoc.textContent = ev.document_name || (ev.document_id ? ev.document_id.slice(0, 8) : "—");

          const tdTs = document.createElement("td");
          tdTs.setAttribute("data-label", "Timestamp");
          tdTs.style.color = "var(--tv-text-secondary)";
          tdTs.textContent = formatDate(ev.timestamp);

          const tdHash = document.createElement("td");
          tdHash.setAttribute("data-label", "Chain Hash");
          const code = document.createElement("span");
          code.className = "tv-hash-mono";
          code.title = ev.current_hash;
          code.textContent = ev.current_hash.slice(0, 8) + "…";
          tdHash.appendChild(code);

          tr.append(tdAct, tdDoc, tdTs, tdHash);
          tbody.appendChild(tr);
        });
      }

      // Recently uploaded documents
      const uploadsBody = document.getElementById("dash-recent-uploads");
      clearElement(uploadsBody);
      if (!owned.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 3;
        td.className = "text-center py-4";
        td.style.color = "var(--tv-text-secondary)";
        td.textContent = "No documents uploaded yet.";
        tr.appendChild(td);
        uploadsBody.appendChild(tr);
      } else {
        owned.slice(0, 5).forEach((doc) => {
          const tr = document.createElement("tr");
          const tdName = document.createElement("td");
          tdName.setAttribute("data-label", "File");
          tdName.appendChild(createDocChip(doc.original_filename, doc.content_type));
          const tdSize = document.createElement("td");
          tdSize.setAttribute("data-label", "Size");
          tdSize.textContent = formatBytes(doc.file_size);
          const tdDate = document.createElement("td");
          tdDate.setAttribute("data-label", "Uploaded");
          tdDate.style.color = "var(--tv-text-secondary)";
          tdDate.textContent = formatDate(doc.created_at);
          tr.append(tdName, tdSize, tdDate);
          uploadsBody.appendChild(tr);
        });
      }

      // Recent sharing activity
      const sharesBody = document.getElementById("dash-recent-shares");
      clearElement(sharesBody);
      const shareEvents = activity.events.filter(
        (ev) => ev.action === "DOCUMENT_SHARE" || ev.action === "DOCUMENT_REVOKE"
      );
      if (!shareEvents.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 3;
        td.className = "text-center py-4";
        td.style.color = "var(--tv-text-secondary)";
        td.textContent = "No sharing activity recorded yet.";
        tr.appendChild(td);
        sharesBody.appendChild(tr);
      } else {
        shareEvents.slice(0, 5).forEach((ev) => {
          const tr = document.createElement("tr");
          const tdEv = document.createElement("td");
          tdEv.setAttribute("data-label", "Event");
          tdEv.appendChild(
            ev.action === "DOCUMENT_SHARE"
              ? createBadge("SHARED", "tv-badge-view")
              : createBadge("REVOKED", "tv-badge-revoked")
          );
          const tdDoc = document.createElement("td");
          tdDoc.setAttribute("data-label", "Document");
          tdDoc.textContent = ev.document_name || "—";
          const tdTs = document.createElement("td");
          tdTs.setAttribute("data-label", "When");
          tdTs.style.color = "var(--tv-text-secondary)";
          tdTs.textContent = formatDate(ev.timestamp);
          tr.append(tdEv, tdDoc, tdTs);
          sharesBody.appendChild(tr);
        });
      }

      refreshIcons();
    } catch (err) {
      showToast(err.message || "Failed to load dashboard.", "danger");
    }
  }

  async function initMyDocuments() {
    const tbody = document.getElementById("my-docs-body");
    if (!tbody) return;

    async function load() {
      try {
        const docs = await apiFetch("/documents/owned");
        clearElement(tbody);
        if (!docs.length) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 6;
          td.className = "text-center py-5";
          td.style.color = "var(--tv-text-secondary)";
          td.textContent = "You have not uploaded any documents yet.";
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }

        docs.forEach((doc) => {
          const tr = document.createElement("tr");

          const tdName = document.createElement("td");
          tdName.setAttribute("data-label", "Document Name");
          tdName.appendChild(createDocChip(doc.original_filename, doc.content_type));

          const tdType = document.createElement("td");
          tdType.setAttribute("data-label", "File Type");
          tdType.appendChild(createBadge(createFileTypeLabel(doc.original_filename, doc.content_type), "tv-badge-muted"));

          const tdSize = document.createElement("td");
          tdSize.setAttribute("data-label", "Size");
          tdSize.textContent = formatBytes(doc.file_size);

          const tdOwner = document.createElement("td");
          tdOwner.setAttribute("data-label", "Owner");
          tdOwner.appendChild(createPermissionBadge("OWNER"));

          const tdDate = document.createElement("td");
          tdDate.className = "small";
          tdDate.setAttribute("data-label", "Upload Date");
          tdDate.style.color = "var(--tv-text-secondary)";
          tdDate.textContent = formatDate(doc.created_at);

          const tdActions = document.createElement("td");
          tdActions.setAttribute("data-label", "Actions");
          tdActions.className = "text-end tv-table-actions";

          const btnGroup = document.createElement("div");
          btnGroup.className = "tv-table-btn-group";

          const viewBtn = document.createElement("button");
          viewBtn.type = "button";
          viewBtn.className = "tv-btn tv-btn-ghost tv-btn-sm";
          viewBtn.textContent = "View";
          viewBtn.addEventListener("click", () =>
            openSecureViewer(doc.id, doc.original_filename, doc.content_type, true)
          );

          const dlLink = document.createElement("a");
          dlLink.className = "tv-btn tv-btn-gold tv-btn-sm";
          dlLink.href = `/documents/${encodeURIComponent(doc.id)}/download`;
          dlLink.textContent = "Download";

          const shareLink = document.createElement("a");
          shareLink.className = "tv-btn tv-btn-primary tv-btn-sm";
          shareLink.href = `/share?doc=${encodeURIComponent(doc.id)}`;
          shareLink.textContent = "Share";

          const manageLink = document.createElement("a");
          manageLink.className = "tv-btn tv-btn-ghost tv-btn-sm";
          manageLink.href = `/manage-access?doc=${encodeURIComponent(doc.id)}`;
          manageLink.textContent = "Access";

          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "tv-btn tv-btn-danger tv-btn-sm";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", async () => {
            const ok = await confirmAction({
              title: "Delete Confidential Document",
              message: `Permanently delete "${doc.original_filename}" and revoke all active shares?`,
              confirmLabel: "Delete Document",
              confirmClass: "tv-btn tv-btn-danger tv-btn-sm",
            });
            if (!ok) return;
            try {
              await apiFetch(`/documents/${encodeURIComponent(doc.id)}`, { method: "DELETE" });
              showToast("Document deleted and all shares revoked.", "success");
              load();
            } catch (err) {
              showToast(err.message, "danger");
            }
          });

          btnGroup.append(viewBtn, dlLink, shareLink, manageLink, delBtn);
          tdActions.appendChild(btnGroup);
          tr.append(tdName, tdType, tdSize, tdOwner, tdDate, tdActions);
          tbody.appendChild(tr);
        });
        refreshIcons();
      } catch (err) {
        showToast(err.message, "danger");
      }
    }

    load();
  }

  function initUpload() {
    const form = document.getElementById("upload-form");
    const dropzone = document.getElementById("upload-dropzone");
    const input = document.getElementById("upload-file-input");
    const label = document.getElementById("upload-filename-label");
    const submitBtn = document.getElementById("upload-submit-btn");
    const progWrap = document.getElementById("upload-progress-wrap");
    const progBar = document.getElementById("upload-progress-bar");
    if (!form || !input) return;

    const allowedExt = [".pdf", ".png", ".jpg", ".jpeg", ".txt", ".md", ".csv", ".json"];
    const maxBytes = 10 * 1024 * 1024;
    let selectedFile = null;

    function handleFile(file) {
      if (!file) return;
      const lower = file.name.toLowerCase();
      const validExt = allowedExt.some((ext) => lower.endsWith(ext));
      if (!validExt) {
        showFormAlert("upload-alert", `Unsupported file type. Allowed: ${allowedExt.join(", ")}`);
        submitBtn.disabled = true;
        return;
      }
      if (file.size === 0 || file.size > maxBytes) {
        showFormAlert("upload-alert", "File must be between 1 byte and 10 MB.");
        submitBtn.disabled = true;
        return;
      }
      selectedFile = file;
      label.textContent = `${file.name} (${formatBytes(file.size)})`;
      document.getElementById("upload-alert").className = "d-none";
      submitBtn.disabled = false;
    }

    dropzone.addEventListener("click", () => input.click());
    input.addEventListener("change", () => handleFile(input.files[0]));
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
    });

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!selectedFile) return;

      const fd = new FormData();
      fd.append("file", selectedFile);

      const csrfMatch = document.cookie.match(/(?:^|;\s*)tv_csrf=([^;]+)/);
      const csrfToken = csrfMatch ? decodeURIComponent(csrfMatch[1]) : "";

      const xhr = new XMLHttpRequest();
      xhr.open("POST", "/documents/upload", true);
      xhr.withCredentials = true;
      if (csrfToken) xhr.setRequestHeader("X-CSRF-Token", csrfToken);

      progWrap.classList.remove("d-none");
      progBar.style.width = "0%";
      submitBtn.disabled = true;

      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable) {
          const pct = Math.round((ev.loaded / ev.total) * 100);
          progBar.style.width = `${pct}%`;
        }
      };

      xhr.onload = () => {
        submitBtn.disabled = false;
        if (xhr.status >= 200 && xhr.status < 300) {
          progBar.style.width = "100%";
          showFormAlert("upload-alert", "Document stored securely in private storage!", "success");
          showToast("Document uploaded privately.", "success");
          selectedFile = null;
          input.value = "";
          label.textContent = "Click or drag a confidential document here";
          submitBtn.disabled = true;
        } else {
          let detail = `Upload failed (${xhr.status})`;
          try {
            const parsed = JSON.parse(xhr.responseText);
            if (parsed.detail) detail = parsed.detail;
          } catch {}
          showFormAlert("upload-alert", detail, "danger");
        }
      };

      xhr.onerror = () => {
        submitBtn.disabled = false;
        showFormAlert("upload-alert", "Network error during upload.", "danger");
      };

      xhr.send(fd);
    });
  }

  async function initSharedWithMe() {
    const tbody = document.getElementById("shared-docs-body");
    if (!tbody) return;
    try {
      const items = await apiFetch("/documents/shared-with-me");
      clearElement(tbody);
      if (!items.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.className = "text-center py-5";
        td.style.color = "var(--tv-text-secondary)";
        td.textContent = "No documents are currently shared with you.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      items.forEach((item) => {
        const tr = document.createElement("tr");

        const tdName = document.createElement("td");
        tdName.setAttribute("data-label", "Document Name");
        tdName.appendChild(createDocChip(item.original_filename, item.content_type));

        const tdType = document.createElement("td");
        tdType.setAttribute("data-label", "File Type");
        tdType.appendChild(createBadge(createFileTypeLabel(item.original_filename, item.content_type), "tv-badge-muted"));

        const tdBy = document.createElement("td");
        tdBy.setAttribute("data-label", "Shared By");
        tdBy.textContent = `${item.owner_username} (${item.owner_email})`;

        const tdPerm = document.createElement("td");
        tdPerm.setAttribute("data-label", "Permission");
        tdPerm.appendChild(createPermissionBadge(item.permission_level));

        const tdDate = document.createElement("td");
        tdDate.className = "small";
        tdDate.setAttribute("data-label", "Shared Date");
        tdDate.style.color = "var(--tv-text-secondary)";
        tdDate.textContent = formatDate(item.shared_at);

        const tdActions = document.createElement("td");
        tdActions.setAttribute("data-label", "Actions");
        tdActions.className = "text-end tv-table-actions";

        const btnGroup = document.createElement("div");
        btnGroup.className = "tv-table-btn-group";

        const canDownload = item.permission_level === "DOWNLOAD";
        const viewBtn = document.createElement("button");
        viewBtn.type = "button";
        viewBtn.className = "tv-btn tv-btn-ghost tv-btn-sm";
        viewBtn.textContent = "View";
        viewBtn.addEventListener("click", () =>
          openSecureViewer(item.document_id, item.original_filename, item.content_type, canDownload)
        );
        btnGroup.appendChild(viewBtn);

        if (canDownload) {
          const dlLink = document.createElement("a");
          dlLink.className = "tv-btn tv-btn-gold tv-btn-sm";
          dlLink.href = `/documents/${encodeURIComponent(item.document_id)}/download`;
          dlLink.textContent = "Download";
          btnGroup.appendChild(dlLink);
        }

        tdActions.appendChild(btnGroup);
        tr.append(tdName, tdType, tdBy, tdPerm, tdDate, tdActions);
        tbody.appendChild(tr);
      });
      refreshIcons();
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function initSharePage() {
    const docSelect = document.getElementById("share-doc-select");
    const searchInput = document.getElementById("share-recipient-search");
    const searchBtn = document.getElementById("share-search-btn");
    const resultsBox = document.getElementById("share-search-results");
    const form = document.getElementById("share-form");
    if (!form) return;

    const params = new URLSearchParams(window.location.search);
    const preselect = params.get("doc");

    try {
      const docs = await apiFetch("/documents/owned");
      clearElement(docSelect);
      if (!docs.length) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No owned documents found — upload one first";
        docSelect.appendChild(opt);
      } else {
        docs.forEach((d) => {
          const opt = document.createElement("option");
          opt.value = d.id;
          opt.textContent = `${d.original_filename} (${formatBytes(d.file_size)})`;
          if (preselect && preselect === d.id) opt.selected = true;
          docSelect.appendChild(opt);
        });
      }
    } catch (err) {
      showToast(err.message, "danger");
    }

    async function runSearch() {
      const q = searchInput.value.trim();
      clearElement(resultsBox);
      resultsBox.className = "";
      if (q.length < 2) return;
      try {
        const users = await apiFetch(`/users/search?q=${encodeURIComponent(q)}`);
        resultsBox.className = "tv-search-list";
        if (!users.length) {
          const empty = document.createElement("div");
          empty.className = "p-3 small";
          empty.style.color = "var(--tv-text-secondary)";
          empty.textContent = "No matching registered users found.";
          resultsBox.appendChild(empty);
          return;
        }
        users.forEach((u) => {
          const item = document.createElement("button");
          item.type = "button";
          item.className = "tv-search-item";
          const left = document.createElement("span");
          left.textContent = `${u.username} — ${u.email}`;
          const right = createBadge("Select", "tv-badge-view");
          item.append(left, right);
          item.addEventListener("click", () => {
            searchInput.value = u.email;
            clearElement(resultsBox);
            resultsBox.className = "";
          });
          resultsBox.appendChild(item);
        });
      } catch (err) {
        showToast(err.message, "danger");
      }
    }

    searchBtn.addEventListener("click", runSearch);
    searchInput.addEventListener("input", () => {
      if (searchInput.value.trim().length >= 2) runSearch();
      else {
        clearElement(resultsBox);
        resultsBox.className = "";
      }
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const docId = docSelect.value;
      const recipient_email = searchInput.value.trim();
      const permission_level = document.getElementById("share-permission-select").value;
      if (!docId) {
        showFormAlert("share-alert", "Please select a document.");
        return;
      }

      const btn = document.getElementById("share-submit-btn");
      btn.disabled = true;
      try {
        await apiFetch(`/documents/${encodeURIComponent(docId)}/share`, {
          method: "POST",
          body: JSON.stringify({ recipient_email, permission_level }),
        });
        showFormAlert("share-alert", `Shared with ${recipient_email} (${permission_level}).`, "success");
        showToast("Document permission granted.", "success");
      } catch (err) {
        showFormAlert("share-alert", err.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });
  }

  async function initManageAccess() {
    const docSelect = document.getElementById("manage-doc-select");
    const tbody = document.getElementById("manage-perms-body");
    if (!docSelect || !tbody) return;

    const params = new URLSearchParams(window.location.search);
    const preselect = params.get("doc");

    async function loadPermissions(docId) {
      clearElement(tbody);
      if (!docId) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.className = "text-center py-5";
        td.style.color = "var(--tv-text-secondary)";
        td.textContent = "Select a document to view permissions.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      try {
        const perms = await apiFetch(`/documents/${encodeURIComponent(docId)}/permissions`);
        clearElement(tbody);
        if (!perms.length) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 6;
          td.className = "text-center py-5";
          td.style.color = "var(--tv-text-secondary)";
          td.textContent = "This document is private (no shares granted).";
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }

        perms.forEach((p) => {
          const tr = document.createElement("tr");

          const tdUser = document.createElement("td");
          tdUser.className = "fw-semibold";
          tdUser.setAttribute("data-label", "Recipient");
          tdUser.textContent = p.recipient_username;

          const tdEmail = document.createElement("td");
          tdEmail.setAttribute("data-label", "Email");
          tdEmail.textContent = p.recipient_email;

          const tdLevel = document.createElement("td");
          tdLevel.setAttribute("data-label", "Permission");
          tdLevel.appendChild(createPermissionBadge(p.permission_level));

          const tdStatus = document.createElement("td");
          tdStatus.setAttribute("data-label", "Status");
          tdStatus.appendChild(
            p.is_active
              ? createBadge("ACTIVE", "tv-badge-view")
              : createBadge("REVOKED", "tv-badge-revoked")
          );

          const tdTime = document.createElement("td");
          tdTime.className = "small";
          tdTime.style.color = "var(--tv-text-secondary)";
          tdTime.setAttribute("data-label", "Granted / Revoked");
          tdTime.textContent = p.is_active ? formatDate(p.created_at) : `Revoked ${formatDate(p.revoked_at)}`;

          const tdAction = document.createElement("td");
          tdAction.setAttribute("data-label", "Action");
          tdAction.className = "text-end tv-table-actions";
          if (p.is_active) {
            const btnGroup = document.createElement("div");
            btnGroup.className = "tv-table-btn-group";

            const nextLevel = p.permission_level === "VIEW" ? "DOWNLOAD" : "VIEW";
            const updBtn = document.createElement("button");
            updBtn.type = "button";
            updBtn.className = "tv-btn tv-btn-ghost tv-btn-sm";
            updBtn.textContent = `Switch to ${nextLevel}`;
            updBtn.addEventListener("click", async () => {
              const ok = await confirmAction({
                title: "Update Permission Level",
                message: `Change ${p.recipient_email}'s access from ${p.permission_level} to ${nextLevel}?`,
                confirmLabel: `Set ${nextLevel}`,
                confirmClass: "tv-btn tv-btn-primary tv-btn-sm",
              });
              if (!ok) return;
              try {
                await apiFetch(
                  `/documents/${encodeURIComponent(docId)}/permissions/${encodeURIComponent(p.id)}`,
                  {
                    method: "PATCH",
                    body: JSON.stringify({ permission_level: nextLevel }),
                  }
                );
                showToast(`Permission updated to ${nextLevel}.`, "success");
                loadPermissions(docId);
              } catch (err) {
                showToast(err.message, "danger");
              }
            });

            const revBtn = document.createElement("button");
            revBtn.type = "button";
            revBtn.className = "tv-btn tv-btn-danger tv-btn-sm";
            revBtn.textContent = "Revoke Access";
            revBtn.addEventListener("click", async () => {
              const ok = await confirmAction({
                title: "Revoke Document Access",
                message: `Immediately revoke ${p.recipient_email}'s access? Subsequent requests will fail instantly.`,
                confirmLabel: "Revoke Immediately",
                confirmClass: "tv-btn tv-btn-danger tv-btn-sm",
              });
              if (!ok) return;
              try {
                await apiFetch(
                  `/documents/${encodeURIComponent(docId)}/permissions/${encodeURIComponent(p.id)}`,
                  { method: "DELETE" }
                );
                showToast("Access revoked immediately.", "success");
                loadPermissions(docId);
              } catch (err) {
                showToast(err.message, "danger");
              }
            });
            btnGroup.append(updBtn, revBtn);
            tdAction.appendChild(btnGroup);
          } else {
            tdAction.appendChild(createBadge("Revoked", "tv-badge-revoked"));
          }

          tr.append(tdUser, tdEmail, tdLevel, tdStatus, tdTime, tdAction);
          tbody.appendChild(tr);
        });
      } catch (err) {
        showToast(err.message, "danger");
      }
    }

    try {
      const docs = await apiFetch("/documents/owned");
      clearElement(docSelect);
      if (!docs.length) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No owned documents";
        docSelect.appendChild(opt);
        loadPermissions("");
      } else {
        docs.forEach((d) => {
          const opt = document.createElement("option");
          opt.value = d.id;
          opt.textContent = d.original_filename;
          if (preselect && preselect === d.id) opt.selected = true;
          docSelect.appendChild(opt);
        });
        loadPermissions(docSelect.value);
      }
      docSelect.addEventListener("change", () => loadPermissions(docSelect.value));
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function initAuditLogs() {
    const actionSelect = document.getElementById("audit-action-filter");
    const searchInput = document.getElementById("audit-search-input");
    const statusBadge = document.getElementById("audit-chain-status");
    const tbody = document.getElementById("audit-logs-body");
    if (!tbody) return;

    let cachedEvents = [];

    function renderRows() {
      const q = searchInput.value.trim().toLowerCase();
      clearElement(tbody);
      const filtered = cachedEvents.filter((ev) => {
        if (!q) return true;
        const hay = `${ev.actor_email || ""} ${ev.actor_username || ""} ${ev.action} ${ev.document_name || ""} ${ev.current_hash}`.toLowerCase();
        return hay.includes(q);
      });

      if (!filtered.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.className = "text-center py-5";
        td.style.color = "var(--tv-text-secondary)";
        td.textContent = "No matching audit records.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      filtered.forEach((ev) => {
        const tr = document.createElement("tr");

        const tdId = document.createElement("td");
        tdId.setAttribute("data-label", "#");
        tdId.textContent = String(ev.id);

        const tdActor = document.createElement("td");
        tdActor.setAttribute("data-label", "Actor");
        tdActor.textContent = ev.actor_email || ev.actor_id || "Anonymous";

        const tdAction = document.createElement("td");
        tdAction.setAttribute("data-label", "Action");
        tdAction.appendChild(createBadge(ev.action, actionBadgeClass(ev.action)));

        const tdDoc = document.createElement("td");
        tdDoc.setAttribute("data-label", "Document");
        tdDoc.textContent = ev.document_name || (ev.document_id ? ev.document_id.slice(0, 8) : "—");

        const tdTime = document.createElement("td");
        tdTime.setAttribute("data-label", "Timestamp (UTC)");
        tdTime.style.color = "var(--tv-text-secondary)";
        tdTime.textContent = formatDate(ev.timestamp);

        const tdHash = document.createElement("td");
        tdHash.setAttribute("data-label", "Chain Digest");
        const hashSpan = document.createElement("span");
        hashSpan.className = "tv-hash-mono";
        hashSpan.title = `prev: ${ev.previous_hash}\ncurr: ${ev.current_hash}`;
        hashSpan.textContent = ev.current_hash.slice(0, 16) + "…";
        tdHash.appendChild(hashSpan);

        tr.append(tdId, tdActor, tdAction, tdDoc, tdTime, tdHash);
        tbody.appendChild(tr);
      });
    }

    async function load() {
      try {
        const action = actionSelect.value;
        const url = action
          ? `/audit/my-activity?action=${encodeURIComponent(action)}&limit=150`
          : "/audit/my-activity?limit=150";
        const data = await apiFetch(url);
        cachedEvents = data.events || [];
        if (data.chain_valid) {
          statusBadge.className = "tv-badge tv-badge-view";
          statusBadge.textContent = "SHA-256 Chain VALID";
        } else {
          statusBadge.className = "tv-badge tv-badge-revoked";
          statusBadge.textContent = "TAMPER DETECTED";
        }
        renderRows();
      } catch (err) {
        showToast(err.message, "danger");
      }
    }

    actionSelect.addEventListener("change", load);
    searchInput.addEventListener("input", renderRows);
    load();
  }

  async function initAdminDashboard() {
    const verifyBtn = document.getElementById("admin-verify-btn");
    const reportEl = document.getElementById("admin-verify-report");
    if (!verifyBtn) return;

    function updateIntegrityUI(integrity) {
      const badge = document.getElementById("admin-chain-badge");
      if (integrity.valid) {
        badge.className = "tv-badge tv-badge-view";
        badge.textContent = `VALID (${integrity.checked_records} rows)`;
      } else {
        badge.className = "tv-badge tv-badge-revoked";
        badge.textContent = "TAMPERED";
      }
    }

    try {
      const [overview, users] = await Promise.all([
        apiFetch("/admin/overview"),
        apiFetch("/admin/users"),
      ]);

      document.getElementById("admin-total-users").textContent = String(overview.total_users);
      document.getElementById("admin-total-docs").textContent = String(overview.total_documents);
      document.getElementById("admin-total-perms").textContent = `${overview.active_permissions}/${overview.total_permissions}`;
      updateIntegrityUI(overview.integrity);

      const usersBody = document.getElementById("admin-users-body");
      clearElement(usersBody);
      users.forEach((u) => {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td");
        td1.setAttribute("data-label", "Username");
        td1.textContent = u.username;
        const td2 = document.createElement("td");
        td2.setAttribute("data-label", "Email");
        td2.textContent = u.email;
        const td3 = document.createElement("td");
        td3.setAttribute("data-label", "Role");
        td3.appendChild(createBadge(u.role, u.role === "ADMIN" ? "tv-badge-gold" : "tv-badge-view"));
        tr.append(td1, td2, td3);
        usersBody.appendChild(tr);
      });

      const auditBody = document.getElementById("admin-audit-body");
      clearElement(auditBody);
      overview.recent_events.forEach((ev) => {
        const tr = document.createElement("tr");
        const tdId = document.createElement("td");
        tdId.setAttribute("data-label", "ID");
        tdId.textContent = String(ev.id);
        const tdActor = document.createElement("td");
        tdActor.setAttribute("data-label", "Actor");
        tdActor.textContent = ev.actor_email || "System";
        const tdAction = document.createElement("td");
        tdAction.setAttribute("data-label", "Action");
        tdAction.appendChild(createBadge(ev.action, actionBadgeClass(ev.action)));
        const tdTs = document.createElement("td");
        tdTs.setAttribute("data-label", "Time");
        tdTs.style.color = "var(--tv-text-secondary)";
        tdTs.textContent = formatDate(ev.timestamp);
        const tdDigest = document.createElement("td");
        tdDigest.setAttribute("data-label", "Hash");
        const span = document.createElement("span");
        span.className = "tv-hash-mono";
        span.textContent = ev.current_hash.slice(0, 12) + "…";
        tdDigest.appendChild(span);
        tr.append(tdId, tdActor, tdAction, tdTs, tdDigest);
        auditBody.appendChild(tr);
      });
    } catch (err) {
      showToast(err.message, "danger");
    }

    verifyBtn.addEventListener("click", async () => {
      verifyBtn.disabled = true;
      try {
        const result = await apiFetch("/admin/audit/verify");
        updateIntegrityUI(result);
        reportEl.className = `tv-alert ${result.valid ? "tv-alert-success" : "tv-alert-danger"} mb-4`;
        reportEl.textContent = result.valid
          ? `Verification passed: ${result.checked_records}/${result.total_records} records intact. Head hash: ${result.head_hash}`
          : `Verification FAILED at ID ${result.broken_at_id}: ${result.error}`;
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        verifyBtn.disabled = false;
      }
    });
  }

  function initMobileNavDrawer() {
    const mobileNav = document.getElementById("tvMobileNav");
    if (!mobileNav || !window.bootstrap || !window.bootstrap.Offcanvas) return;
    mobileNav.querySelectorAll("a.tv-sidebar-link").forEach((link) => {
      link.addEventListener("click", () => {
        const instance = window.bootstrap.Offcanvas.getInstance(mobileNav);
        if (instance) instance.hide();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initMobileNavDrawer();
    const page = document.body.dataset.page;
    switch (page) {
      case "landing":
        initLanding();
        break;
      case "register":
        initRegister();
        break;
      case "login":
        initLogin();
        break;
      case "dashboard":
        initDashboard();
        break;
      case "my-documents":
        initMyDocuments();
        break;
      case "upload":
        initUpload();
        break;
      case "shared-with-me":
        initSharedWithMe();
        break;
      case "share":
        initSharePage();
        break;
      case "manage-access":
        initManageAccess();
        break;
      case "audit-logs":
        initAuditLogs();
        break;
      case "admin-dashboard":
        initAdminDashboard();
        break;
      default:
        break;
    }
  });
})();
